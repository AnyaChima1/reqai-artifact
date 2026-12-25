"""Dispatch service core: the only component allowed to hold an actuator
binding (PLAN.md WS2, ADR 0010, ADR 0017).

An envelope is executed only if every check passes, in this order:
  1. well-formed, known action
  2. Ed25519 signature verifies against the signer's public key
  3. manifest_hash equals this dispatcher's own site manifest hash
  4. verdict is "allow" (or "ungoverned" when this dispatcher was started
     for a declared baseline strategy with accept_ungoverned=True)
  5. for "allow": policy_version equals the version recomputed from the
     whole live module set of grid.governance on this dispatcher's
     governance replica (read with the OPA read token by this dispatcher's
     policy-state watcher thread, every governance.policy_watch_interval_s,
     never on this call); a missing, unstamped, multi-module or different
     version fails closed, and so does a watcher state older than
     governance.policy_watch_max_age_s or never read
  6. for "allow": the live version is in the accepted set, i.e. signed and
     registered on the ledger by the policy authority and not revoked
     (policy_hub.AcceptedVersions, refreshed on a background thread, never
     on this call); a version never checked is rejected
  7. a reintegration carries an approval id checked by the signer
     (approval_id and approval_checked), under either verdict ("allow" or
     "ungoverned"; round-3 review, finding 8: the check used to apply only
     to "allow", so an ungoverned envelope reintegrated with no approval),
     unless this dispatcher was started for the declared approval ablation
     (accept_unapproved_reintegration)
  8. the envelope is fresh (age within authority.max_envelope_age_s, at
     most authority.max_clock_skew_s in the future), was signed after this
     dispatcher started (so a restart, which empties the replay set, cannot
     re-accept an envelope issued before it), and its cycle_id was never
     seen before
  9. a reintegration is refused (superseded_by_isolation) when an isolation
     of the same actuation target signed at or after it has reached the
     binding (the dispatcher race, open on dsn-core-r15). The target is the
     binding's `target_key(node_id)` when it has one (several node ids can
     drive one switch), else the node id; a mapping that fails refuses the
     reintegration (target_unknown). An isolation records its signing time
     under the dispatcher's short state lock before its binding call and
     never waits for a reintegration. A reintegration is checked on arrival
     and again by the binding itself, under the binding's own write lock,
     immediately before the write (the `precheck` argument of `apply`); an
     isolation's write takes the same lock, so no isolation can land
     between that check and the write. For a binding whose `apply` takes
     no `precheck`, both actions take a per-target dispatcher lock across
     the check and the binding call instead, so there an isolation may wait
     for one reintegration's binding call. The record is in memory: after a
     restart, check 8 already refuses every envelope signed before the start

A binding that raises is recorded as `binding_error` with the decision id
and answered with a structured reply; a binding that returns
`applied: false` (a command-guard veto, a failed state write) is answered
`ok: false, reason: binding_not_applied` with its reason. The envelope is
spent either way.

Outcome reports (round-3 review, finding 4). Dispatch tells the signer
what became of each envelope it verified, so the signer's guard state
follows what was executed rather than what was signed: "executed" after
the binding applied (sent from a background thread, after the reply), and
"not executed" for a binding error, a binding that did not apply, and a
rejection after the signature check of a fresh envelope this dispatcher
had not seen (verdict, policy version, approval). A "not executed" report
is sent before the reply (bounded by authority.report_timeout_s, then
retried in the background), and the envelope's cycle id is spent first, so
an envelope reported as not executed can never execute later. A replay, a
stale envelope, or one signed before this dispatcher started is not
reported: another dispatcher instance may have executed it. The report
goes to `signer_socket` (or DAAISA_SIGNER_SOCKET, or the manifest's
authority.signer_socket) and is signed with dispatch's own Ed25519 report
key (`report_key`; --report-key-file, created 0600, and its public half
published with --report-pubkey-out for the signer's
--dispatch-report-pubkey-file). The signer accepts only reports that
verify against that key.

Peers (finding 9): with authority.*_uids declared, only agent and signer
uids may connect (authority.PeerPolicy).

Actuator bindings map (node_id, action) to the concrete write. Three exist:
`RecordingBinding` here (tests and timing runs), the HELICS relay binding
in simulation/network_harness/actuator_relay.py, and the GOOSE binding in
hil/dispatch_binding.py. No other module may import an actuation
primitive; agents/core/test_authority_static.py enforces this.
"""
from __future__ import annotations

import argparse
import json
import os
import queue
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Protocol


sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agents.core import authority, decisions, reqai  # noqa: E402
from agents.core.governance import make_policy_watcher, opa_session  # noqa: E402
from agents.core.manifest import SiteManifest, load_manifest, set_active_manifest  # noqa: E402
from agents.core.realtime import background_thread  # noqa: E402
from agents.response.dispatch import transport  # noqa: E402


class ActuatorBinding(Protocol):
    name: str

    def apply(self, node_id: str, action: str, envelope: dict) -> dict: ...


class RecordingBinding:
    """Records every executed action (in memory and optionally to a JSON
    lines file) instead of touching a plant."""
    name = "recording"

    def __init__(self, path: str | None = None):
        self.path = path
        self.applied: list[dict] = []
        self._lock = threading.Lock()

    def apply(self, node_id: str, action: str, envelope: dict, precheck=None) -> dict:
        rec = {"node_id": node_id, "action": action, "decision_id": envelope.get("decision_id"),
               "t_wall": time.time(), "t_perf": time.perf_counter()}
        with self._lock:
            if precheck is not None and not precheck():       # dispatch check 9, under the write lock
                return {"binding": self.name, "applied": False, "reason": "superseded_by_isolation"}
            self.applied.append(rec)
            if self.path:
                with open(self.path, "a") as f:
                    f.write(json.dumps(rec) + "\n")
        return {"binding": self.name, "applied": True}


def _owner_only_writable(path: str) -> bool:
    """Neither the file nor its directory is writable by group or others
    (a sticky directory still lets others create files, so it does not count)."""
    try:
        st, dst = os.stat(path), os.stat(os.path.dirname(os.path.abspath(path)))
    except OSError:
        return False
    return not (st.st_mode & 0o022) and not (dst.st_mode & 0o022)


class DispatchCore:
    def __init__(self, manifest: SiteManifest, public_key, binding: ActuatorBinding,
                 accept_ungoverned: bool = False, policy_endpoints: list[str] | None = None,
                 pubkey_path: str | None = None, identity_pubkey_hex: str | None = None,
                 accept_unapproved_reintegration: bool = False, accepted_versions=None,
                 signer_socket: str | None = None, report_fn=None, report_key=None, policy_watcher=None):
        authority.check_timeouts(manifest)
        self.manifest = manifest
        # WS18 (sites with a [reqai] section): declared action classes, the
        # placement each must carry, and for a class enforced on the ledger
        # dispatch's own read of the committed verdict from 2f+1 validators
        # (agents/core/decisions.py, ADR 0019). DSN sites: ACTIONS, no check.
        self.actions = authority.actions_for(manifest)
        self.reqai = reqai.enabled(manifest)
        if self.reqai:
            reqai.check_manifest(manifest)
            self.reqai_strategy = reqai.strategy(manifest)
            self.reqai_q = reqai.quorum(manifest)
            self.quorum_checks: list[dict] = []
        # finding 4: outcome reports to the signer (report_fn: an in-process
        # stand-in for the socket, used by tests)
        self.signer_socket = signer_socket
        self.report_fn = report_fn
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.report_key = report_key or Ed25519PrivateKey.generate()
        self.report_timeout_s = float(manifest.get("authority.report_timeout_s", 0.25))
        self._reports: queue.Queue = queue.Queue(maxsize=10000)
        self._report_thread: threading.Thread | None = None
        self._report_stop = threading.Event()
        self.report_counters = {"sent": 0, "failed": 0, "dropped": 0}
        self.public_key = public_key
        # Key rotation (dsn-core-r1/r2): a restarted signer publishes a new
        # session key. Rules, after three security reviews:
        #   - with a signer identity (explicit identity_pubkey_hex, else trust
        #     on first use of the certificate in the file at start), a rotated
        #     key needs a certificate from that identity issued LATER than the
        #     one in use (no rollback to an older certified key);
        #   - an identity given explicitly is never replaced by the file's;
        #   - if the file at start cannot be parsed, rotation is disabled (fail
        #     closed, no fallback to a weaker rule);
        #   - without any identity, a rotation is accepted only if the file's
        #     owner is unchanged and it is not group/world-writable; this cannot
        #     stop a party running as the signer's own user (ADR 0010).
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        self.pubkey_path = pubkey_path
        self._pubkey_mtime = None
        self._file_owner = None
        self._cert_issued_at = None
        self._rotation_disabled = False
        self._pinned_identity = (Ed25519PublicKey.from_public_bytes(bytes.fromhex(identity_pubkey_hex))
                                 if identity_pubkey_hex else None)
        if pubkey_path and os.path.exists(pubkey_path):
            st = os.stat(pubkey_path)
            self._pubkey_mtime, self._file_owner = st.st_mtime, st.st_uid
            try:
                _, cert = authority.read_published_key(pubkey_path)
            except (OSError, ValueError, KeyError):
                self._rotation_disabled = True
                cert = None
            if cert is not None:
                ident = Ed25519PublicKey.from_public_bytes(bytes.fromhex(cert["identity_pubkey"]))
                if self._pinned_identity is None:
                    # trust on first use only from a file nobody but its owner can
                    # write or replace (security review); otherwise rotation is off
                    # and the identity must be configured explicitly
                    if _owner_only_writable(pubkey_path):
                        self._pinned_identity = ident
                    else:
                        self._rotation_disabled = True
                elif authority.verify_key_certificate(self._pinned_identity, cert) is None:
                    self._rotation_disabled = True       # file disagrees with the configured identity
                self._cert_issued_at = float(cert["issued_at"])
            elif self._pinned_identity is not None:
                self._rotation_disabled = True           # identity configured but file not certified
            elif not _owner_only_writable(pubkey_path):
                self._rotation_disabled = True           # no identity and a replaceable file: no rotation
        # Security review of dsn-core-r3: the key loaded at start-up must meet
        # the same bar as a rotated one, or nothing is trusted (fail closed).
        self.untrusted_reason = None
        if pubkey_path:
            try:
                start_key, start_cert = authority.read_published_key(pubkey_path)
            except (OSError, ValueError, KeyError):
                start_key, start_cert = None, None
            if self._pinned_identity is not None and identity_pubkey_hex:
                certified = authority.verify_key_certificate(self._pinned_identity, start_cert) if start_cert else None
                if certified is None or certified.public_bytes_raw() != public_key.public_bytes_raw():
                    self.untrusted_reason = "start_key_not_certified_by_configured_identity"
            elif not _owner_only_writable(pubkey_path):
                self.untrusted_reason = "start_key_file_replaceable_and_no_identity_configured"
            elif start_key is None or start_key.public_bytes_raw() != public_key.public_bytes_raw():
                self.untrusted_reason = "start_key_does_not_match_file"
        self.key_rotations = 0
        self.key_rotation_refusals = 0
        self.binding = binding
        self.accept_ungoverned = accept_ungoverned
        # Declared approval ablation only (--accept-unapproved-reintegration),
        # the counterpart of the signer's --no-approval-check.
        self.accept_unapproved_reintegration = accept_unapproved_reintegration
        self.policy_endpoints = policy_endpoints or manifest.governance_endpoints
        self.policy_timeout_s = float(manifest.get("governance.per_attempt_timeout_s", 1.0))
        self.declared_modules = manifest.get("governance.policy_modules")
        self.max_age_s = float(manifest.get("authority.max_envelope_age_s", 5.0))
        self.max_skew_s = float(manifest.get("authority.max_clock_skew_s", 1.0))
        # A cycle id is remembered for prune_s after arrival. An envelope stays
        # acceptable for at most max_age_s + max_skew_s after it arrives, so
        # pruning earlier than that would reopen a replay window.
        self.prune_s = 4 * self.max_age_s
        if self.max_age_s <= 0 or self.max_skew_s < 0 or self.prune_s <= self.max_age_s + self.max_skew_s:
            raise ValueError(f"site {manifest.name}: authority.max_envelope_age_s={self.max_age_s} and "
                             f"max_clock_skew_s={self.max_skew_s} leave no replay margin (prune after {self.prune_s}s)")
        # The replay set is in memory; instead of persisting it, an envelope
        # signed before this dispatcher started is refused, so a restart
        # cannot accept a replay of an earlier one.
        self.started_at = time.time()
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()
        # check 9: per actuation target, the signing time of the last
        # isolation that reached the binding (and, for a binding without a
        # precheck parameter, a lock taken by both actions)
        self._last_isolation_ts: dict[str, float] = {}
        self._target_locks: dict[str, threading.Lock] = {}
        self._session = opa_session(manifest, "read")
        # ADR 0017 (round-3 performance fix): the live module set is read and
        # verified by this dispatcher's own watcher thread every
        # governance.policy_watch_interval_s; handle() only reads its last
        # state, and rejects when it is older than policy_watch_max_age_s
        self._own_watcher = policy_watcher is None
        self.policy_watcher = policy_watcher or make_policy_watcher(manifest, self.policy_endpoints, self._session)
        self.counters = {"accepted": 0, "rejected": 0, "binding_errors": 0}
        self.peer_policy = None
        self.rejections: dict[str, int] = {}
        self.decisions: list[dict] = []
        # ADR 0017: versions signed and registered by the policy authority
        if accepted_versions is None:
            from agents.core import policy_hub
            policy_hub.bootstrap_policy(manifest)          # dev/test sites only; a no-op otherwise
            accepted_versions = policy_hub.AcceptedVersions(
                policy_hub.policy_authority_public_key(manifest), policy_hub.policy_ledger_rpc(manifest),
                float(manifest.get("governance.accepted_refresh_s", 2.0)), live_versions=self._live_versions_set)
            accepted_versions.refresh_once()               # start-up, before the first envelope
            accepted_versions.start()
        self.accepted = accepted_versions

    def close(self) -> None:
        stop = getattr(self.accepted, "stop", None)
        if stop is not None:
            stop()
        if self._own_watcher:
            self.policy_watcher.stop()
        self._report_stop.set()

    # --- outcome reports (finding 4) ------------------------------------------
    def _report_target(self) -> str:
        return (self.signer_socket or os.environ.get("DAAISA_SIGNER_SOCKET")
                or self.manifest.runtime_path("authority.signer_socket"))

    def _send_report(self, msg: dict) -> bool:
        try:
            if self.report_fn is not None:
                reply = self.report_fn(msg)
            else:
                reply = transport.request(self._report_target(), msg, timeout_s=self.report_timeout_s)
        except (OSError, ConnectionError, ValueError):
            return False
        ok = isinstance(reply, dict) and reply.get("ok") is True
        with self._lock:
            self.report_counters["sent" if ok else "failed"] += 1
        return ok

    def _report_loop(self) -> None:
        while not self._report_stop.is_set():
            try:
                msg, attempts = self._reports.get(timeout=0.2)
            except queue.Empty:
                continue
            if self._send_report(msg):
                continue
            if attempts < 5:
                time.sleep(min(0.05 * 2 ** attempts, 1.0))
                self._enqueue_report(msg, attempts + 1)
            else:
                with self._lock:
                    self.report_counters["dropped"] += 1

    def _enqueue_report(self, msg: dict, attempts: int = 0) -> None:
        if self._report_thread is None:
            with self._lock:
                if self._report_thread is None:
                    self._report_thread = background_thread(self._report_loop, name="dispatch-reports")
                    self._report_thread.start()
        try:
            self._reports.put_nowait((msg, attempts))
        except queue.Full:
            with self._lock:
                self.report_counters["dropped"] += 1

    def _report(self, envelope: dict, signature: str, executed: bool, reason: str) -> None:
        msg = authority.make_report(self.report_key, envelope, signature, executed=executed, reason=reason)
        if executed:
            self._enqueue_report(msg)              # after the reply: off the reflex path
        elif not self._send_report(msg):
            self._enqueue_report(msg, 1)

    def _spend_unexecuted(self, envelope: dict) -> bool:
        """Spends the cycle id of a fresh envelope this dispatcher has not
        seen, so it can never execute later; True when it did (the outcome
        is then known: not executed)."""
        try:
            ts = float(envelope.get("timestamp", 0.0))
        except (TypeError, ValueError):
            return False
        now = time.time()
        if not (-self.max_skew_s <= now - ts <= self.max_age_s) or ts < self.started_at:
            return False
        cycle_id = envelope.get("cycle_id")
        if not cycle_id:
            return False
        with self._lock:
            if cycle_id in self._seen:
                return False
            self._seen[cycle_id] = now
        return True

    def _reject_unexecuted(self, reason: str, envelope: dict, signature: str, detail: str | None = None) -> dict:
        out = self._reject(reason, envelope, detail)
        if self._spend_unexecuted(envelope):
            self._report(envelope, signature, False, reason)
        return out

    def _maybe_reload_key(self) -> bool:
        if not self.pubkey_path or not os.path.exists(self.pubkey_path):
            return False
        st = os.stat(self.pubkey_path)
        if st.st_mtime == self._pubkey_mtime:
            return False
        if self._rotation_disabled:
            return self._refuse_rotation()
        try:
            key, cert = authority.read_published_key(self.pubkey_path)
        except (OSError, ValueError, KeyError):
            return self._refuse_rotation()
        if self._pinned_identity is not None:
            # certified by the pinned identity, and newer than the key in use
            if cert is None or authority.verify_key_certificate(self._pinned_identity, cert) is None:
                return self._refuse_rotation()
            if self._cert_issued_at is not None and float(cert["issued_at"]) <= self._cert_issued_at:
                return self._refuse_rotation()
            self._cert_issued_at = float(cert["issued_at"])
        else:
            # no identity configured: accept only an unchanged, safe owner (this
            # cannot stop a party running as the signer's own user; see ADR 0010)
            if st.st_uid != self._file_owner or st.st_mode & 0o022:
                return self._refuse_rotation()
        self.public_key, self._pubkey_mtime = key, st.st_mtime
        self.key_rotations += 1
        return True

    def _refuse_rotation(self) -> bool:
        self.key_rotation_refusals += 1
        return False

    def _live_version(self) -> tuple[str | None, str | None]:
        """(version, None) of the first replica whose module set the watcher
        verified at most policy_watch_max_age_s ago, else (None, the last
        problem: unverified, stale, unreachable, several modules,
        unstamped). Reads the watcher's state; no OPA call."""
        return self.policy_watcher.live_version()

    def _live_versions_set(self) -> set:
        return self.policy_watcher.live_versions()

    def _reject(self, reason: str, envelope: dict | None, detail: str | None = None) -> dict:
        with self._lock:
            self.counters["rejected"] += 1
            self.rejections[reason] = self.rejections.get(reason, 0) + 1
            self.decisions.append({"ok": False, "reason": reason, "detail": detail,
                                   "decision_id": (envelope or {}).get("decision_id"), "t_wall": time.time()})
        out = {"ok": False, "reason": reason}
        if detail:
            out["detail"] = detail
        return out

    def handle(self, req: dict) -> dict:
        envelope = req.get("envelope")
        signature = req.get("signature")
        if req.get("op") != "dispatch" or not isinstance(envelope, dict) or not isinstance(signature, str):
            return self._reject("malformed", None)
        if envelope.get("action") not in self.actions or envelope.get("v") != 2:
            return self._reject("malformed", envelope)
        if self.untrusted_reason:
            return self._reject("untrusted_signer_key", envelope)
        if not authority.verify(self.public_key, envelope, signature):
            if not (self._maybe_reload_key() and authority.verify(self.public_key, envelope, signature)):
                return self._reject("bad_signature", envelope)
        if envelope.get("manifest_hash") != self.manifest.manifest_hash:
            return self._reject("manifest_mismatch", envelope)
        verdict = envelope.get("verdict")
        if verdict == "ungoverned":
            if not self.accept_ungoverned:
                return self._reject_unexecuted("ungoverned_not_accepted", envelope, signature)
        elif verdict == "allow":
            live, problem = self._live_version()
            if live is None:
                return self._reject_unexecuted("policy_version_unavailable", envelope, signature, problem)
            if envelope.get("policy_version") != live:
                return self._reject_unexecuted("policy_version_mismatch", envelope, signature)
            problem = self.accepted.check(live)
            if problem:
                return self._reject_unexecuted("policy_version_not_accepted", envelope, signature, problem)
        else:
            return self._reject_unexecuted("verdict_not_allow", envelope, signature)
        if self.reqai and verdict == "allow":
            refusal = self._reqai_check(envelope)
            if refusal is not None:
                return self._reject_unexecuted(refusal[0], envelope, signature, refusal[1])
        # finding 8: under either verdict, unless the declared ablation is on
        if envelope["action"] == "reintegrate_node" \
                and not (envelope.get("approval_id") and envelope.get("approval_checked") is True) \
                and not self.accept_unapproved_reintegration:
            return self._reject_unexecuted("reintegration_without_approval", envelope, signature)
        now = time.time()
        try:
            ts = float(envelope.get("timestamp", 0.0))
        except (TypeError, ValueError):
            return self._reject("malformed", envelope)
        age = now - ts
        if not (age <= self.max_age_s and age >= -self.max_skew_s):
            return self._reject("stale_or_future", envelope)
        if ts < self.started_at:
            # signer and dispatch share one host clock (the transport is a Unix
            # socket), so an envelope stamped before this start predates it
            return self._reject("signed_before_dispatch_start", envelope)
        cycle_id = envelope.get("cycle_id")
        with self._lock:
            for cid, t in list(self._seen.items()):
                if now - t > self.prune_s:
                    del self._seen[cid]
            if not cycle_id or cycle_id in self._seen:
                replay = True
            else:
                replay = False
                self._seen[cycle_id] = now
        if replay:
            return self._reject("replay", envelope)
        target = self._target(envelope["node_id"])
        if envelope["action"] == "isolate_node":
            # recorded before the binding call, so any reintegration whose
            # final check runs after this point sees it; never waits
            key = target if target is not None else str(envelope["node_id"])
            if self._supports_precheck():
                with self._lock:
                    self._last_isolation_ts[key] = max(ts, self._last_isolation_ts.get(key, ts))
                return self._execute(envelope, signature)
            with self._lock:
                tlock = self._target_locks.setdefault(key, threading.Lock())
            with tlock:
                with self._lock:
                    self._last_isolation_ts[key] = max(ts, self._last_isolation_ts.get(key, ts))
                return self._execute(envelope, signature)
        if target is None:
            out = self._reject("target_unknown", envelope)
            self._report(envelope, signature, False, "target_unknown")
            return out
        if not self._still_valid(target, ts):
            out = self._reject("superseded_by_isolation", envelope)
            self._report(envelope, signature, False, "superseded_by_isolation")
            return out
        precheck = lambda: self._still_valid(target, ts)           # noqa: E731
        if self._supports_precheck():
            # the binding runs the final check under its own write lock,
            # immediately before the write; an isolation's write takes the
            # same lock, so none can land between the check and the write
            return self._execute(envelope, signature, precheck=precheck)
        # a binding without that support: check and write under a per-target
        # lock that isolations of the target also take (they may then wait
        # for one reintegration's binding call)
        with self._lock:
            tlock = self._target_locks.setdefault(target, threading.Lock())
        with tlock:
            if not precheck():
                out = self._reject("superseded_by_isolation", envelope)
                self._report(envelope, signature, False, "superseded_by_isolation")
                return out
            return self._execute(envelope, signature)

    def _reqai_check(self, envelope: dict) -> tuple[str, str | None] | None:
        """WS18 (AR-02, AR-03, AR-17): the envelope's placement is the one the
        manifest derives for its class; a class with no placement never
        executes; a class enforced on the ledger executes only when this
        service's own read finds the same committed record on 2f+1
        validators, the record is about this envelope's request (site,
        decision, asset, class, command, manifest) and its verdict is
        "allow" under the envelope's policy version. The signer's signature
        alone does not execute such a class. Returns (reason, detail) to
        refuse, else None."""
        action = envelope["action"]
        if reqai.placement(self.manifest, action) == "none":
            return "prohibited_action_class", None
        # AR-01 applies at the final gate even when the signer already checked.
        node = envelope.get("node_id")
        if not isinstance(node, str) or self.manifest.criticality(node) not in reqai.DECLARED_TIERS:
            return "undeclared_criticality", None
        if not reqai.supports_action(self.manifest, node, action):
            return "unsupported_asset_action", None
        expected = reqai.enforcement(self.manifest, action)
        if envelope.get("placement") != expected:
            return "placement_mismatch", f"{envelope.get('placement')!r} != {expected!r}"
        if envelope.get("command") != reqai.normalize_command(action, envelope.get("command")):
            return "command_not_normalized", None
        if expected != "ledger":
            return None
        decision_id = str(envelope.get("decision_id"))
        try:
            q = decisions.read_committed(self.manifest, decision_id)
        except Exception as e:
            return "ledger_quorum_unavailable", f"{type(e).__name__}: {e}"
        rec = q["record"] or {}
        with self._lock:
            self.quorum_checks.append({"decision_id": decision_id, "ok": q["ok"], "verdict": rec.get("verdict"),
                                       "count": q["count"]})
            del self.quorum_checks[:-5000]
        if not q["ok"]:
            return "no_ledger_quorum", f"{q['count']}/{q['need']} of {q['answers']} answers, {q['absent']} absent"
        problem = decisions.record_problem(self.manifest, rec, decision_id=decision_id,
                                           node_id=str(envelope.get("node_id")), action=action,
                                           command=envelope.get("command"))
        if problem:
            return "ledger_record_mismatch", problem
        if rec.get("verdict") != "allow":
            return "ledger_verdict_not_allow", str(rec.get("verdict"))
        if rec.get("policy_version") != envelope.get("policy_version"):
            return "ledger_policy_version_mismatch", None
        return None

    def _still_valid(self, target: str, ts: float) -> bool:
        """No isolation of the target signed at or after ts has reached the
        binding."""
        with self._lock:
            return self._last_isolation_ts.get(target, float("-inf")) < ts

    def _supports_precheck(self) -> bool:
        import inspect
        try:
            return "precheck" in inspect.signature(self.binding.apply).parameters
        except (TypeError, ValueError):
            return False

    def _target(self, node_id) -> str | None:
        """The binding's actuation target for node_id (several node ids can
        drive one switch), else the node id; None when the binding's mapping
        fails."""
        key = getattr(self.binding, "target_key", None)
        if key is None:
            return str(node_id)
        try:
            return str(key(node_id))
        except Exception:
            return None

    def _execute(self, envelope: dict, signature: str, precheck=None) -> dict:
        """The binding call and its outcome."""
        try:
            if precheck is not None:
                result = self.binding.apply(envelope["node_id"], envelope["action"], envelope, precheck=precheck)
            else:
                result = self.binding.apply(envelope["node_id"], envelope["action"], envelope)
        except Exception as e:
            # the envelope is spent (its cycle id stays in the replay set):
            # a binding failure is recorded, never retried with the same envelope
            detail = f"{type(e).__name__}: {e}"
            with self._lock:
                self.counters["binding_errors"] += 1
                self.decisions.append({"ok": False, "reason": "binding_error", "detail": detail,
                                       "decision_id": envelope.get("decision_id"), "action": envelope["action"],
                                       "node_id": envelope["node_id"], "t_wall": time.time()})
            self._report(envelope, signature, False, "binding_error")
            return {"ok": False, "reason": "binding_error", "detail": detail,
                    "decision_id": envelope.get("decision_id")}
        if isinstance(result, dict) and result.get("applied") is False:
            # the binding ran but did not apply the action (a command-guard
            # veto, a failed state write): not executed, and said so
            reason = str(result.get("reason") or "not_applied")
            # check 9 run by the binding under its write lock
            outcome = "superseded_by_isolation" if reason == "superseded_by_isolation" else "binding_not_applied"
            with self._lock:
                self.counters["not_applied"] = self.counters.get("not_applied", 0) + 1
                if outcome == "superseded_by_isolation":
                    self.rejections[outcome] = self.rejections.get(outcome, 0) + 1
                self.decisions.append({"ok": False, "reason": outcome, "detail": reason,
                                       "decision_id": envelope.get("decision_id"), "action": envelope["action"],
                                       "node_id": envelope["node_id"], "t_wall": time.time()})
            self._report(envelope, signature, False, outcome)
            return {"ok": False, "reason": outcome, "detail": reason, "binding": result,
                    "decision_id": envelope.get("decision_id")}
        with self._lock:
            self.counters["accepted"] += 1
            self.decisions.append({"ok": True, "decision_id": envelope.get("decision_id"),
                                   "action": envelope["action"], "node_id": envelope["node_id"],
                                   "t_wall": time.time()})
        self._report(envelope, signature, True, "executed")
        return {"ok": True, "reason": "executed", "binding": result}


def serve(core: DispatchCore, socket_path: str, ready: threading.Event | None = None,
          stop: threading.Event | None = None, isolated_core: int | None = None,
          peers: authority.PeerPolicy | None = None) -> None:
    """peers defaults to the manifest's declared uids (authority.PeerPolicy):
    only agent and signer uids may connect when any are declared."""
    peers = peers or authority.PeerPolicy(core.manifest, "dispatch")
    core.peer_policy = peers
    if peers.warning:
        print(peers.warning, file=sys.stderr, flush=True)
    if os.path.exists(socket_path):
        os.unlink(socket_path)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(socket_path)
    os.chmod(socket_path, 0o660)
    server.listen(128)
    server.settimeout(0.2)
    if ready is not None:
        ready.set()

    def _handle(conn: socket.socket) -> None:
        if isolated_core is not None:
            from agents.core.realtime import pin_sched_fifo
            pin_sched_fifo(isolated_core, priority=79)
        uid = authority.peer_uid(conn)
        if not peers.connection_allowed(uid):
            conn.close()
            return
        try:
            while True:
                req = transport.recv_json(conn)
                if req is None:
                    return
                if not peers.op_allowed(uid, req.get("op") if isinstance(req, dict) else None):
                    transport.send_json(conn, core._reject("peer_not_permitted", None))
                    continue
                try:
                    reply = core.handle(req) if isinstance(req, dict) else core._reject("malformed", None)
                except Exception as e:          # never leave a request unanswered
                    reply = core._reject("internal_error", req.get("envelope") if isinstance(req, dict) else None,
                                         f"{type(e).__name__}: {e}")
                transport.send_json(conn, reply)
        except (OSError, ValueError):
            return
        finally:
            conn.close()

    try:
        while stop is None or not stop.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            conn.settimeout(None)
            threading.Thread(target=_handle, args=(conn,), daemon=True).start()
    finally:
        server.close()


def wait_for_pubkey(path: str, timeout_s: float = 30.0):
    """Waits until the published key parses (the signer writes it
    atomically, so a parse failure means not yet written or not a key)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        if os.path.exists(path):
            try:
                return authority.load_public_key(path)
            except (OSError, ValueError, KeyError) as e:
                last = e
        time.sleep(0.05)
    raise TimeoutError(f"signer public key not found or not parsable at {path}: {last}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--site", required=True)
    ap.add_argument("--socket-path", default=None)
    ap.add_argument("--pubkey-file", default=None)
    ap.add_argument("--record", default=None, help="JSON-lines file for the recording binding")
    ap.add_argument("--accept-ungoverned", action="store_true")
    ap.add_argument("--isolated-core", type=int, default=None)
    ap.add_argument("--signer-identity-pubkey", default=os.environ.get("DAAISA_SIGNER_IDENTITY_PUBKEY"),
                    help="Pinned signer identity (hex); the start key and rotated session keys must be "
                         "certified by it")
    ap.add_argument("--accept-unapproved-reintegration", action="store_true",
                    help="Declared approval ablation only (pairs with the signer's --no-approval-check).")
    ap.add_argument("--report-key-file", default=None,
                    help="Persistent report signing key (created 0600 if absent; default: in memory)")
    ap.add_argument("--report-pubkey-out", default=None,
                    help="Publish the report public key here (the signer's --dispatch-report-pubkey-file)")
    ap.add_argument("--signer-socket", default=None,
                    help="Where outcome reports go (default DAAISA_SIGNER_SOCKET, else authority.signer_socket)")
    args = ap.parse_args()
    manifest = load_manifest(args.site)
    set_active_manifest(manifest)
    if manifest.get("actuator.binding") != "recording":
        print(f"site {manifest.name} declares binding {manifest.get('actuator.binding')!r}; this entry "
              f"point serves only the recording binding (HELICS: actuator_relay.py, GOOSE: "
              f"hil/dispatch_binding.py)", file=sys.stderr)
        return 2
    report_key = None
    if args.report_key_file:
        from agents.core.signer import load_identity_key
        report_key = load_identity_key(args.report_key_file)
    if args.report_pubkey_out:
        from agents.core.signer import write_public_file
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        report_key = report_key or Ed25519PrivateKey.generate()
        write_public_file(args.report_pubkey_out, report_key.public_key().public_bytes_raw().hex())
    public_key = wait_for_pubkey(args.pubkey_file or manifest.runtime_path("authority.signer_pubkey_file"))
    core = DispatchCore(manifest, public_key, RecordingBinding(args.record), accept_ungoverned=args.accept_ungoverned,
                        pubkey_path=args.pubkey_file or manifest.runtime_path("authority.signer_pubkey_file"),
                        identity_pubkey_hex=args.signer_identity_pubkey,
                        accept_unapproved_reintegration=args.accept_unapproved_reintegration,
                        signer_socket=args.signer_socket, report_key=report_key)
    socket_path = args.socket_path or manifest.runtime_path("authority.dispatch_socket")
    print(f"dispatch ready site={manifest.name} binding=recording socket={socket_path} "
          f"identity_pinned={bool(args.signer_identity_pubkey)} untrusted={core.untrusted_reason}", flush=True)
    serve(core, socket_path, isolated_core=args.isolated_core)
    return 0


if __name__ == "__main__":
    sys.exit(main())
