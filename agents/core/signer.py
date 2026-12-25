"""Signer service: the only holder of the actuation signing key (PLAN.md WS2,
ADR 0010). See agents/core/authority.py for the three-process model.

The private key is generated in memory at start-up and never written to
disk; only the public key is written (to the manifest's
authority.signer_pubkey_file, or --pubkey-out), for the dispatch service.

Policy inputs the signer derives itself instead of trusting the caller:
- criticality: from the site manifest (an undeclared node escalates);
- recent_repeat: from its own record of signed isolations per node,
  compared on the plant time carried in the request, which must not move
  backwards for a node (both kept across a restart within one plant run,
  see Signer.__init__);
- detector identity: an isolation must name a detector id the manifest
  declares (detector.measurement, the per-node families, or
  detector.allowed_detector_ids), the calibration hash the manifest pins,
  and, for the forecaster, the manifest's model hash; an agent running an
  undeclared detector, or omitting its identity, is denied.

Policy integrity on an allow (ADR 0017): one OPA request, the decision,
which carries the policy's declared version; the version must equal the
live module set's as the governance client's watcher thread last verified
it (fresh within governance.policy_watch_max_age_s) and be in the accepted
set (signed, registered, not revoked), which a refresher thread keeps;
otherwise the request escalates.

Approval delay clock (round-3 review, finding 3): the signer refuses to
start with authority.approval_delay_clock = "plant" on a site without
authority.allow_scripted_operator (approvals.check_delay_clock), refuses a
min_plant_delay_s token on a wall-clock site, and on the plant clock
refuses a non-isolation request whose plant time runs ahead of its own
record of the node's last signed request by more than
governance.max_plant_rate x the wall time since then
(approvals.plant_rate_problem); each such refusal is kept in
`plant_rate_refusals` and counted.

State changes (watermark, repeat-guard history, last isolation time) are
applied only once a request is signed, so a refused request (a bad token,
a deny, an undeclared detector) moves nothing (round-3 review). A
reintegration token decided before the node's last signed isolation (on
the signer's clock, with authority.approval_clock_skew_s) is refused: a
new isolation invalidates every earlier approval.

One node at a time (round-3 review, finding 4). Every request for a node
holds that node's lock from the first read of its guard state, through the
policy query and signing, to the state update, so two concurrent requests
for one node cannot both decide on the same snapshot.

Execution outcomes (round-3 review, finding 4). Signing is unchanged, and
the guard state a signed request moves is provisional until dispatch
reports the outcome on this socket (`dispatch_report`, carrying the
envelope and this signer's own signature on it, so only an envelope this
signer issued can be named). A report that the envelope was not executed
(a dispatch rejection after signature and freshness checks, a binding
error, a binding that did not apply) restores the node's previous values,
unless a later signed request has moved them since; so a failed isolation
neither makes the next attempt a repeat nor invalidates approvals. A report
of execution settles the entry. An envelope with no report keeps its state
(fail safe: an outcome nobody reported is treated as executed). Spent
approval ids stay spent either way. A report counts only when it is signed
with dispatch's own report key, which the signer is configured with
(`dispatch_report_key`: --dispatch-report-pubkey-file, or the manifest's
authority.dispatch_report_pubkey), and, when peer uids are declared, comes
from a dispatch uid; any other report is refused (`report_unauthenticated`)
and moves nothing, so the envelope keeps counting as executed.

Peers (round-3 review, finding 9): with authority.*_uids declared, only
agent uids may authorize, only dispatch uids may report outcomes
(authority.PeerPolicy).

Run: python -m agents.core.signer --site cosim-ieee13 [--ungoverned]
"""
from __future__ import annotations

import argparse
import json
import math
import os
import signal
import socket
import sys
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agents.core import approvals, authority, decisions, reqai  # noqa: E402
from agents.core.governance import GovernanceClient  # noqa: E402
from agents.core.manifest import SiteManifest, load_manifest, set_active_manifest  # noqa: E402
from agents.core.realtime import background_thread  # noqa: E402
from agents.response.dispatch import transport  # noqa: E402


class Signer:
    def __init__(self, manifest: SiteManifest, governance: GovernanceClient | None = None,
                 ungoverned: bool = False, private_key: Ed25519PrivateKey | None = None,
                 approval_public_key=None, approval_check: bool = True, state_path: str | None = None,
                 run_id: str | None = None, dispatch_report_key=None):
        authority.check_timeouts(manifest)
        # dispatch's report public key (an Ed25519PublicKey, or a watcher of
        # its file); without one no outcome report is accepted
        if isinstance(dispatch_report_key, approvals.ApprovalKeyWatcher):
            self.report_keys = dispatch_report_key
        else:
            pinned = manifest.get("authority.dispatch_report_pubkey")
            if dispatch_report_key is None and pinned:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
                dispatch_report_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned))
            self.report_keys = approvals.ApprovalKeyWatcher(None, key=dispatch_report_key)
        # a deployment site may not measure approval delays on the agent's
        # own plant clock (raises at start-up)
        self.delay_clock = approvals.check_delay_clock(manifest)
        self.max_plant_rate = approvals.max_plant_rate(manifest)
        self.approval_skew_s = approvals.approval_clock_skew(manifest)
        self.manifest = manifest
        self.ungoverned = ungoverned or manifest.get("governance.mode") == "ungoverned"
        if governance is None:
            # Integrity work runs off the reflex path (ADR 0017, round-3
            # performance fix): the client's policy-state watcher re-reads
            # the module set on its own thread, and the accepted set (signed,
            # registered, not revoked) is refreshed by another; an allow
            # reads both and makes one OPA call, the decision.
            accepted = None
            governance = GovernanceClient(
                manifest.governance_endpoints, float(manifest.get("governance.per_attempt_timeout_s", 1.0)),
                manifest, verify_policy_set=not self.ungoverned)
            if not self.ungoverned and governance.policy_watcher is not None:
                from agents.core import policy_hub
                try:
                    policy_hub.bootstrap_policy(manifest)      # dev/test sites only; a no-op otherwise
                except Exception as e:                         # acceptance then fails closed
                    print(f"signer: policy bootstrap failed: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
                accepted = policy_hub.shared_accepted_versions(manifest, governance.policy_watcher.live_versions)
            governance.accepted = accepted
        self.governance = governance
        self.private_key = private_key or Ed25519PrivateKey.generate()
        self.repeat_guard_s = float(manifest.get("governance.repeat_guard_s", 900.0))
        self._lock = threading.RLock()
        self._node_locks: dict[str, threading.Lock] = {}
        # cycle id -> the guard values a signed envelope set and the ones it
        # replaced, until dispatch reports its outcome
        self._provisional: dict[str, dict] = {}
        self.outcomes: list[dict] = []
        self.peer_policy = None
        self._last_signed_isolate: dict[str, float] = {}
        self._last_plant_time: dict[str, float] = {}
        # wall time at which each node's plant-time watermark was last set by a
        # signed request (the reference of the plant-rate bound)
        self._last_plant_wall: dict[str, float] = {}
        self.plant_rate_refusals: list[dict] = []
        # wall time of each node's last signed isolation: an approval token
        # issued before it is stale (kept across run ids: wall time does not
        # restart with a plant run)
        self._last_isolation_wall: dict[str, float] = {}
        self.allowed_detector_ids = declared_detector_ids(manifest)
        self.counters = {"signed": 0, "refused": 0, "plant_rate_refused": 0, "executed_reported": 0,
                         "not_executed_reported": 0, "rolled_back": 0, "reports_refused": 0}
        # WS18 (sites with a [reqai] section): declared action classes, and
        # for a class enforced on the ledger the verdict the ledger
        # application committed (agents/core/decisions.py, ADR 0019)
        self.actions = authority.actions_for(manifest)
        self.reqai = reqai.enabled(manifest)
        if self.reqai:
            reqai.check_manifest(manifest)
            self.reqai_strategy = reqai.strategy(manifest)
            self.reqai_timeout_s = float(manifest.get("reqai.verdict_timeout_s", 4.0))
            self._reqai_writer = None
            self.quorum_log: list[dict] = []
        # Operator approval authority's public key (agents/core/approvals.py),
        # or a watcher that reloads it from its file when it changes.
        # approval_check=False is a declared ablation only (--no-approval-check).
        if isinstance(approval_public_key, approvals.ApprovalKeyWatcher):
            self.approval_keys = approval_public_key
        else:
            self.approval_keys = approvals.ApprovalKeyWatcher(None, key=approval_public_key)
        self.approval_check = approval_check
        # Spent approval ids survive a signer restart (security review: an
        # in-memory set let a spent token be replayed after a restart, until
        # it expired). Each spend is fsynced before the envelope is signed.
        # The repeat-guard history and plant-time watermark survive a restart
        # within the same plant run (run_id, supplied by the launcher, never by
        # the agent): a background thread snapshots them every
        # governance.state_snapshot_s, so no fsync sits on the reflex path. A
        # SIGTERM writes a final snapshot; a SIGKILL loses at most one interval
        # (ADR 0010). Another run id starts the guard empty, since plant time
        # restarts with a new plant run.
        self.state_path = state_path
        self.run_id = run_id
        self.snapshot_s = float(manifest.get("governance.state_snapshot_s", 0.1))
        self._write_lock = threading.Lock()
        self._dirty = False
        state = load_state(state_path) if state_path else _empty_state()
        self._used_approvals: dict[str, float] = state["spent_approvals"]
        self._last_isolation_wall.update(state.get("isolation_wall") or {})
        self.guard_restored = bool(run_id is not None and state.get("run_id") == run_id)
        if self.guard_restored:
            self._last_signed_isolate.update(state["guard"]["last_signed_isolate"])
            self._last_plant_time.update(state["guard"]["last_plant_time"])
            walls = state["guard"].get("last_plant_wall") or {}
            # a watermark restored without its wall time is dated now: the
            # bound then allows less plant advance, never more
            now = time.time()
            self._last_plant_wall.update({n: min(float(walls.get(n, now)), now) for n in self._last_plant_time})

    @property
    def approval_public_key(self):
        return self.approval_keys.current()

    @approval_public_key.setter
    def approval_public_key(self, key) -> None:
        self.approval_keys = approvals.ApprovalKeyWatcher(None, key=key)

    def _node_lock(self, node_id: str) -> threading.Lock:
        with self._lock:
            lock = self._node_locks.get(node_id)
            if lock is None:
                lock = self._node_locks[node_id] = threading.Lock()
            return lock

    @property
    def persists_guard(self) -> bool:
        return bool(self.state_path and self.run_id is not None)

    def persist(self) -> None:
        """Write spent approvals (and, within a plant run, the guard state)
        atomically and durably. Raises OSError if the write fails."""
        with self._write_lock:
            with self._lock:
                snap = {"spent_approvals": dict(self._used_approvals), "run_id": self.run_id,
                        "isolation_wall": dict(self._last_isolation_wall)}
                if self.persists_guard:
                    snap["guard"] = {"last_signed_isolate": dict(self._last_signed_isolate),
                                     "last_plant_time": dict(self._last_plant_time),
                                     "last_plant_wall": dict(self._last_plant_wall)}
                self._dirty = False
            try:
                save_state(self.state_path, snap)
            except OSError:
                with self._lock:
                    self._dirty = True
                raise

    def start_snapshots(self, stop: threading.Event | None = None) -> threading.Event:
        """Background state snapshots (a no-op without a state file)."""
        stop = stop or threading.Event()
        if not self.state_path:
            return stop

        def loop():
            while not stop.wait(self.snapshot_s):
                if self._dirty:
                    try:
                        self.persist()
                    except OSError as e:
                        print(f"signer: guard snapshot failed: {e}", file=sys.stderr, flush=True)
        background_thread(loop, name="signer-snapshot").start()
        return stop

    def public_key_hex(self) -> str:
        return self.private_key.public_key().public_bytes_raw().hex()

    def _identity_problem(self, req: dict, action: str) -> str | None:
        want_cal = self.manifest.calibration_hash
        if want_cal is not None and req.get("calibration_hash") not in (None, want_cal):
            return "calibration_hash_mismatch"
        if want_cal is not None and req.get("calibration_hash") is None:
            return "calibration_hash_missing"
        got_model = req.get("model_hash")
        detector_id = req.get("detector_id")
        if action == "isolate_node":
            # an isolation is a detector's claim: the detector must be declared
            if not detector_id:
                return "detector_id_missing"
            if detector_id not in self.allowed_detector_ids:
                return "detector_id_undeclared"
            if detector_id in MODEL_DETECTORS:
                if self.manifest.model_hash is None:
                    return "model_undeclared"
                if got_model is None:
                    return "model_hash_missing"
        if got_model is not None and got_model != self.manifest.model_hash:
            return "model_hash_mismatch"
        return None

    def handle(self, req: dict) -> dict:
        op = req.get("op") if isinstance(req, dict) else None
        if op == "dispatch_report":
            return self.handle_report(req)
        if op == "isolation_state":
            node_id = str(req.get("node_id"))
            with self._lock:
                last = self._last_isolation_wall.get(node_id)
            return {"ok": True, "node_id": node_id, "last_isolation_wall": last, "now": time.time()}
        if op != "authorize":
            return {"decision": {"verdict": "deny", "reason": "unknown_op"}, "envelope": None, "signature": None}
        node_id = str(req.get("node_id"))
        with self._node_lock(node_id):
            return self._authorize(req, node_id)

    # guard fields an envelope moves, by name
    def _guard_maps(self) -> dict[str, dict]:
        return {"last_signed_isolate": self._last_signed_isolate, "last_plant_time": self._last_plant_time,
                "last_plant_wall": self._last_plant_wall, "last_isolation_wall": self._last_isolation_wall}

    def handle_report(self, req: dict) -> dict:
        """Dispatch's report of an envelope's outcome. Settles (executed) or
        rolls back (not executed) the guard values that envelope set."""
        envelope, signature = req.get("envelope"), req.get("signature")
        if not isinstance(envelope, dict) or not isinstance(signature, str) \
                or not authority.verify(self.private_key.public_key(), envelope, signature):
            with self._lock:
                self.counters["reports_refused"] += 1
            return {"ok": False, "reason": "report_not_for_this_signer"}
        if not authority.verify_report(self.report_keys.current(), req):
            # unauthenticated: refused, nothing moves (the envelope keeps
            # counting as executed)
            with self._lock:
                self.counters["reports_refused"] += 1
            return {"ok": False, "reason": "report_unauthenticated"}
        cycle_id, node_id = envelope.get("cycle_id"), str(envelope.get("node_id"))
        executed = req.get("executed") is True
        with self._node_lock(node_id):
            with self._lock:
                rec = self._provisional.pop(cycle_id, None)
                self.counters["executed_reported" if executed else "not_executed_reported"] += 1
                outcome = {"cycle_id": cycle_id, "decision_id": envelope.get("decision_id"), "node_id": node_id,
                           "action": envelope.get("action"), "executed": executed,
                           "reason": str(req.get("reason") or ""), "t_wall": time.time(),
                           "pending": rec is not None, "restored": []}
                if rec is not None and not executed:
                    maps = self._guard_maps()
                    for name, new_value in rec["new"].items():
                        current = maps[name].get(node_id)
                        if current != new_value:
                            continue                  # a later signed request moved it: keep that
                        prev = rec["prev"][name]
                        if prev is None:
                            maps[name].pop(node_id, None)
                        else:
                            maps[name][node_id] = prev
                        outcome["restored"].append(name)
                    if outcome["restored"]:
                        self.counters["rolled_back"] += 1
                        self._dirty = True
                self.outcomes.append(outcome)
                del self.outcomes[:-1000]
        return {"ok": True, "settled": rec is not None, "restored": outcome["restored"]}

    def _authorize(self, req: dict, node_id: str) -> dict:
        action = req.get("action")
        decision_id = req.get("decision_id")
        if action not in self.actions or not decision_id:
            return self._refuse(node_id, action, "malformed_request")
        if self.reqai and not reqai.supports_action(self.manifest, node_id, action):
            return self._refuse(node_id, action, "unsupported_asset_action")
        problem = self._identity_problem(req, action)
        if problem:
            return self._refuse(node_id, action, problem)
        plant_time = req.get("plant_time_s")
        if plant_time is not None:
            try:
                plant_time = float(plant_time)
            except (TypeError, ValueError):
                return self._refuse(node_id, action, "plant_time_invalid")
            if not math.isfinite(plant_time) or plant_time < 0:
                # security review (r9): an infinite or huge plant time would
                # lift the watermark for good and, with durable guard state,
                # outlive a restart
                return self._refuse(node_id, action, "plant_time_invalid")
        if plant_time is None and not self.ungoverned:
            # Security review fix: omitting plant time used to skip the repeat
            # guard entirely; every governed request must carry it.
            return self._refuse(node_id, action, "plant_time_missing")
        # Read the guard state (this node's lock is held from here to the
        # state update, except while a ledger-placed class waits for its
        # committed verdict, _reqai_enforce); nothing is written until the
        # request is signed.
        regressed, guard_reset = False, None
        with self._lock:
            last_seen = self._last_plant_time.get(node_id)
            if plant_time is not None and last_seen is not None and plant_time < last_seen:
                if last_seen - plant_time > self.repeat_guard_s:
                    # The stored state is ahead of the plant by more than the
                    # guard window: a new plant run, or a poisoned value. It
                    # can no longer say anything about this plant time, so the
                    # node's guard starts again once this request is signed
                    # (recorded in the decision). This loses nothing an
                    # attacker lacks already: a caller that forges plant time
                    # can skip the guard by dating forward. The guard exists
                    # for detector flapping.
                    guard_reset = "state_ahead_of_plant_time"
                elif action == "isolate_node":
                    # inside the window: never deny the fail-safe action on a
                    # timestamp; treat it as a repeat, which policy escalates
                    # to a human
                    regressed = True
                else:
                    return self._refuse(node_id, action, "plant_time_regression")
            last_iso = None if guard_reset else self._last_signed_isolate.get(node_id)
            last_iso_wall = self._last_isolation_wall.get(node_id)
            ref_plant = None if guard_reset else self._last_plant_time.get(node_id)
            ref_wall = None if guard_reset else self._last_plant_wall.get(node_id)
        if (self.delay_clock == "plant" and not self.ungoverned and action != "isolate_node"
                and plant_time is not None):
            # plant time is the agent's claim: on the plant clock it may not
            # run ahead of wall time faster than the declared plant rate
            # (isolations exempt: never refuse the fail-safe on a timestamp)
            jump = approvals.plant_rate_problem(plant_time, ref_plant, ref_wall, time.time(), self.max_plant_rate)
            if jump is not None:
                record = {"node_id": node_id, "action": action, "decision_id": decision_id,
                          "plant_time_s": plant_time, "t_wall": time.time(), **jump}
                with self._lock:
                    self.counters["plant_rate_refused"] += 1
                    self.plant_rate_refusals.append(record)
                    del self.plant_rate_refusals[:-1000]
                print(f"signer: refused {action} on {node_id}: plant time advanced {jump['plant_advance_s']:.1f}s "
                      f"in {jump['wall_elapsed_s']:.1f}s of wall time (max_plant_rate {self.max_plant_rate})",
                      file=sys.stderr, flush=True)
                out = self._refuse(node_id, action, "plant_time_rate_exceeded")
                out["decision"]["plant_rate"] = jump
                return out
        recent_repeat = (action == "isolate_node" and plant_time is not None
                         and (regressed or (last_iso is not None and plant_time - last_iso < self.repeat_guard_s)))
        approval_id = None
        if action == "reintegrate_node" and not self.ungoverned and self.approval_check:
            # Security review fix: an agent-supplied approval id used to be
            # accepted as-is. The token must be signed by the approval authority,
            # match node and incident, be current, postdate the node's last
            # signed isolation, and is accepted once.
            key = self.approval_public_key
            if key is None:
                return self._refuse(node_id, action, "approval_key_unusable" if self.approval_keys.problem
                                    else "approval_authority_unconfigured")
            token = req.get("approval_token")
            if isinstance(token, dict) and token.get("min_plant_delay_s") is not None \
                    and self.delay_clock != "plant":
                # a plant-clock delay on a wall-clock site: the base would be the
                # agent's own claim of plant time
                return self._refuse(node_id, action, "approval_plant_clock_not_permitted")
            # finding 2: decided_at (when the human decided, not when the
            # token was collected) against this signer's own record of the
            # node's last signed isolation, with the declared clock skew
            problem = approvals.verify_token(key, token, node_id=node_id,
                                             incident_id=req.get("incident_id"), plant_time_s=plant_time,
                                             last_isolation_plant_s=last_iso, last_isolation_wall_s=last_iso_wall,
                                             clock_skew_s=self.approval_skew_s,
                                             max_ttl_s=self.manifest.get("recovery.approval_token_ttl_s")
                                             if self.reqai else None)
            if problem:
                return self._refuse(node_id, action, problem)
            # Security review fix: reserve the approval id atomically here (it
            # used to be checked here and recorded only after signing, so two
            # concurrent requests could both spend one token). A refusal
            # further down does not release it: a token is spent on first use.
            with self._lock:
                if token["approval_id"] in self._used_approvals:
                    return self._refuse(node_id, action, "approval_token_reused")
                self._used_approvals[token["approval_id"]] = float(token.get("expires_at", 0))
            if self.state_path:
                try:
                    self.persist()
                except OSError:
                    # not durably spent, so not used: refuse rather than sign
                    with self._lock:
                        del self._used_approvals[token["approval_id"]]
                    return self._refuse(node_id, action, "signer_state_unwritable")
            approval_id = token["approval_id"]

        if self.ungoverned:
            decision = {"verdict": "ungoverned", "policy_version": None, "endpoint": None,
                        "criticality": self.manifest.criticality(node_id), "reason": "declared_baseline",
                        "recent_repeat": recent_repeat}
            verdict, policy_version = "ungoverned", None
        else:
            try:
                confidence = float(req.get("threat_confidence", 0.0))
            except (TypeError, ValueError):
                return self._refuse(node_id, action, "threat_confidence_invalid")
            if not math.isfinite(confidence):
                # a non-finite score is an anomaly (ADR 0013), never a number
                # the policy can compare: pass the top of the score range
                confidence = 1.0
            if self.reqai:
                d = self.governance.decide(action, node_id, confidence, recent_repeat=recent_repeat,
                                           command=req.get("command"))
            else:
                d = self.governance.decide(action, node_id, confidence, recent_repeat=recent_repeat)
            decision = d.as_record()
            decision["recent_repeat"] = recent_repeat
            verdict, policy_version = d.verdict, d.policy_version
            if verdict == "allow" and not policy_version:
                decision["verdict"] = verdict = "escalate"
                decision["reason"] = "policy_version_missing"
            if self.reqai:
                verdict, policy_version = self._reqai_enforce(req, node_id, action, confidence, decision,
                                                              verdict, policy_version, d)

        if regressed:
            decision["plant_time_regression"] = True
        if guard_reset:
            decision["guard_reset"] = guard_reset
        if verdict not in authority.SIGNED_VERDICTS:
            with self._lock:
                self.counters["refused"] += 1
            return {"decision": decision, "envelope": None, "signature": None}

        extra = None
        if self.reqai:
            extra = {"placement": reqai.enforcement(self.manifest, action),
                     "command": reqai.normalize_command(action, req.get("command"))}
        envelope = authority.build_envelope(
            decision_id=decision_id, node_id=node_id, action=action, verdict=verdict,
            policy_version=policy_version, manifest_hash=self.manifest.manifest_hash,
            approval_id=approval_id, plant_time_s=plant_time, extra=extra)
        envelope["approval_checked"] = bool(action != "reintegrate_node" or (self.approval_check and not self.ungoverned))
        signature = authority.sign(self.private_key, envelope)
        with self._lock:
            # fully accepted: now, and only now, the guard state moves
            # (provisionally, until dispatch reports the outcome)
            self.counters["signed"] += 1
            maps = self._guard_maps()
            before = {name: m.get(node_id) for name, m in maps.items()}
            if guard_reset:
                self._last_plant_time.pop(node_id, None)
                self._last_plant_wall.pop(node_id, None)
                self._last_signed_isolate.pop(node_id, None)
            if plant_time is not None and not regressed:
                if plant_time >= self._last_plant_time.get(node_id, plant_time):
                    self._last_plant_wall[node_id] = time.time()
                self._last_plant_time[node_id] = max(plant_time, self._last_plant_time.get(node_id, plant_time))
            if action == "isolate_node":
                self._last_isolation_wall[node_id] = envelope["timestamp"]
                if plant_time is not None and not regressed:
                    self._last_signed_isolate[node_id] = plant_time
            after = {name: m.get(node_id) for name, m in maps.items()}
            changed = {name for name in maps if after[name] != before[name]}
            if changed:
                self._provisional[envelope["cycle_id"]] = {
                    "node_id": node_id, "t_wall": time.time(),
                    "prev": {n: before[n] for n in changed}, "new": {n: after[n] for n in changed}}
                self._prune_provisional()
            self._dirty = True
        return {"decision": decision, "envelope": envelope, "signature": signature}

    def _reqai_enforce(self, req: dict, node_id: str, action: str, confidence: float, decision: dict,
                       verdict: str, policy_version, d) -> tuple[str, str | None]:
        """WS18 placement (AR-15 to AR-19). A class enforced locally keeps
        the local engine's verdict. A class enforced on the ledger takes the
        verdict the ledger application committed for this request, whatever
        the local engine said: the signer submits the request, signed with
        the site's `decide` writer key, and reads the record back from 2f+1
        validators. With no committed verdict before verdict_timeout_s the
        proposal escalates; a verdict that commits later authorizes nothing,
        because no envelope was signed for it. Under the single_engine
        baseline the local verdict stands for every class (AR-24)."""
        declared = reqai.placement(self.manifest, action)
        where = reqai.enforcement(self.manifest, action)
        decision["placement"] = where
        decision["strategy"] = self.reqai_strategy
        if d.placement is not None and d.placement != declared and verdict == "allow":
            decision["verdict"], decision["reason"] = "escalate", "placement_mismatch"
            return "escalate", policy_version
        if where != "ledger":
            return verdict, policy_version
        decision["local_verdict"] = verdict
        if not policy_version:
            # the request names the policy version it asks under
            decision["verdict"], decision["reason"] = "escalate", "policy_version_missing"
            return "escalate", None
        # Invariant 1: the wait for the ledger is not spent under this node's
        # lock, or an isolation of the same node would queue behind it for up
        # to verdict_timeout_s. The lock is given up for the wait and taken
        # again. The guards above were checked on the node's state before
        # the wait, so a verdict that arrives after that state moved (an
        # isolation, or any other request signed or rolled back for the
        # node meanwhile) authorizes nothing.
        lock = self._node_lock(node_id)
        with self._lock:
            before = self._node_guard_state(node_id)
            if self._reqai_writer is None:
                self._reqai_writer = decisions.writer(self.manifest)
        lock.release()
        try:
            q = decisions.decide(self.manifest, self._reqai_writer, decision_id=str(req.get("decision_id")),
                                 node_id=node_id, action=action, command=req.get("command"),
                                 threat_confidence=confidence, policy_version=policy_version,
                                 timeout_s=self.reqai_timeout_s)
        except (OSError, ValueError, RuntimeError) as e:
            q = None
            unavailable = type(e).__name__
        finally:
            lock.acquire()
        if q is None:
            decision["verdict"], decision["reason"] = "escalate", f"ledger_decision_unavailable: {unavailable}"
            return "escalate", policy_version
        decision["quorum"] = {k: q.get(k) for k in ("ok", "verdict", "tier", "count", "latency_s", "timed_out",
                                                    "reason", "code")}
        with self._lock:
            self.quorum_log.append({"decision_id": str(req.get("decision_id")), **decision["quorum"]})
            del self.quorum_log[:-5000]
        if not q["ok"]:
            decision["verdict"], decision["reason"] = "escalate", "no_ledger_quorum"
            return "escalate", policy_version
        decision["verdict"], decision["policy_version"] = q["verdict"], q["policy_version"]
        if q["verdict"] == "allow" and q["policy_version"] != policy_version:
            decision["verdict"], decision["reason"] = "escalate", "ledger_policy_version_mismatch"
            return "escalate", policy_version
        with self._lock:
            after = self._node_guard_state(node_id)
        if q["verdict"] == "allow" and after != before:
            decision["verdict"] = "escalate"
            decision["reason"] = ("isolated_during_ledger_wait" if after[0] != before[0]
                                  else "node_state_changed_during_ledger_wait")
            return "escalate", policy_version
        return q["verdict"], q["policy_version"]

    def _node_guard_state(self, node_id) -> tuple:
        """Everything the guards read for one node (called under _lock);
        the isolation time first."""
        return (self._last_isolation_wall.get(node_id), self._last_signed_isolate.get(node_id),
                self._last_plant_time.get(node_id), self._last_plant_wall.get(node_id))

    def _prune_provisional(self) -> None:
        """An envelope dispatch can no longer accept, with no report, keeps
        its state for good (fail safe); its undo record is dropped."""
        horizon = 4 * (float(self.manifest.get("authority.max_envelope_age_s", 5.0))
                       + float(self.manifest.get("authority.max_clock_skew_s", 1.0))) + 60.0
        cutoff = time.time() - horizon
        for cid in [c for c, r in self._provisional.items() if r["t_wall"] < cutoff]:
            del self._provisional[cid]

    def _refuse(self, node_id, action, reason: str) -> dict:
        with self._lock:
            self.counters["refused"] += 1
        return {"decision": {"verdict": "deny", "node_id": node_id, "action": action, "reason": reason},
                "envelope": None, "signature": None}


MODEL_DETECTORS = ("stackedgru",)


def declared_detector_ids(manifest: SiteManifest) -> set[str]:
    """Detector ids an isolation may name on this site: the explicit
    detector.allowed_detector_ids, else what the declared families produce."""
    explicit = manifest.get("detector.allowed_detector_ids")
    if explicit:
        return set(explicit)
    ids = set()
    family = manifest.get("detector.measurement")
    if family in ("zscore", "hybrid"):
        ids.add("zscore")
    if family == "hybrid" and manifest.model_hash is not None:
        ids.add("stackedgru")
    if "band" in (manifest.get("detector.node_family") or {}).values():
        ids.add("band_rule")
    if manifest.get("detector.protocol") == "goose_rules":
        ids.update({"goose_rules_l1", "goose_rules_l2"})
    return ids


def _empty_state() -> dict:
    return {"spent_approvals": {}, "run_id": None, "isolation_wall": {},
            "guard": {"last_signed_isolate": {}, "last_plant_time": {}, "last_plant_wall": {}}}


def load_state(path: str) -> dict:
    """Signer state: spent approval ids -> token expiry, and the guard state
    of the plant run that wrote it. A missing file is an empty state; a file
    not owned by this user, readable by others, a symlink, or unparsable
    refuses start-up (fail closed)."""
    try:
        text, _ = authority.read_checked_file(path, "signer state", owners=(os.getuid(),), forbid_bits=0o077,
                                              max_bytes=64 << 20)
    except FileNotFoundError:
        return _empty_state()
    data = json.loads(text)
    guard = data.get("guard") or {}
    return {"spent_approvals": {str(k): float(v) for k, v in data["spent_approvals"].items()},
            "run_id": data.get("run_id"),
            "isolation_wall": {str(k): float(v) for k, v in (data.get("isolation_wall") or {}).items()},
            "guard": {name: {str(k): float(v) for k, v in (guard.get(name) or {}).items()}
                      for name in ("last_signed_isolate", "last_plant_time", "last_plant_wall")}}


def load_spent(path: str) -> dict[str, float]:
    return load_state(path)["spent_approvals"]


def save_state(path: str, state: dict) -> None:
    """Atomic, durable write; expired approval ids are pruned (an expired
    token is refused for expiry anyway)."""
    now = time.time()
    state = dict(state, spent_approvals={k: exp for k, exp in state["spent_approvals"].items()
                                         if not (exp and exp < now)})
    d = os.path.dirname(os.path.abspath(path))
    tmp = os.path.join(d, f".signer_state.{os.getpid()}.{time.time_ns()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(state, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    dfd = os.open(d, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def load_identity_key(path: str) -> Ed25519PrivateKey:
    """Loads, or creates with mode 0600, the signer identity key. Refuses a
    symlink, or a file that is not owned by this user or is readable by
    anyone else."""
    if os.path.lexists(path):
        text, _ = authority.read_checked_file(path, "identity key", owners=(os.getuid(),), forbid_bits=0o077)
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(text.strip()))
    key = Ed25519PrivateKey.generate()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key.private_bytes_raw().hex())
    return key


def write_public_file(path: str, text: str) -> None:
    """Atomic publish (temp file + rename, mode 0644): a reader sees the old
    key or the new one, never a partial write."""
    d = os.path.dirname(os.path.abspath(path))
    tmp = os.path.join(d, f".signer_pub.{os.getpid()}.{time.time_ns()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


# ops outside the decision path (served off the isolated core)
OFF_PATH_OPS = ("dispatch_report", "isolation_state")


def _bind(path: str, mode: int = 0o660) -> socket.socket:
    if os.path.exists(path):
        os.unlink(path)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    os.chmod(path, mode)
    server.listen(128)
    return server


def serve(signer: Signer, socket_path: str, ready: threading.Event | None = None,
          stop: threading.Event | None = None, isolated_core: int | None = None,
          peers: authority.PeerPolicy | None = None) -> None:
    """peers defaults to the manifest's declared uids (authority.PeerPolicy):
    a connection from an undeclared uid is closed unanswered, and each op is
    checked against the uids allowed to use it."""
    peers = peers or authority.PeerPolicy(signer.manifest, "signer")
    signer.peer_policy = peers
    if peers.warning:
        print(peers.warning, file=sys.stderr, flush=True)
    server = _bind(socket_path)
    server.settimeout(0.2)
    if ready is not None:
        ready.set()

    def _handle(conn: socket.socket) -> None:
        # Decision requests are served at SCHED_FIFO on the reflex's isolated
        # core; outcome reports and state lookups (OFF_PATH_OPS) on the
        # housekeeping cores at SCHED_OTHER. Served at FIFO, dispatch's report
        # stream kept the core busy while an authorize waited on OPA, which
        # shares that core at SCHED_OTHER: E1 isolated back-to-back on
        # dsn-core-r11 stalled the signer for 4 s at a time.
        from agents.core.realtime import pin_sched_fifo, to_housekeeping
        realtime = False

        def placement(op) -> None:
            nonlocal realtime
            if isolated_core is None:
                return
            if op in OFF_PATH_OPS:
                if realtime:
                    to_housekeeping()
                    realtime = False
            elif not realtime:
                pin_sched_fifo(isolated_core, priority=79)
                realtime = True
        uid = authority.peer_uid(conn)
        if not peers.connection_allowed(uid):
            conn.close()
            return
        try:
            while True:
                req = transport.recv_json(conn)
                if req is None:
                    return
                op = req.get("op") if isinstance(req, dict) else None
                placement(op)
                if not peers.op_allowed(uid, op):
                    transport.send_json(conn, {"decision": {"verdict": "deny", "reason": "peer_not_permitted"},
                                               "envelope": None, "signature": None, "ok": False})
                    continue
                try:
                    reply = signer.handle(req)
                except Exception as e:          # never leave a request unanswered
                    reply = {"decision": {"verdict": "deny", "reason": f"signer_error: {type(e).__name__}"},
                             "envelope": None, "signature": None}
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


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--site", required=True)
    ap.add_argument("--socket-path", default=None)
    ap.add_argument("--pubkey-out", default=None)
    ap.add_argument("--ungoverned", action="store_true",
                    help="Declared baseline strategies only: sign without a policy query. "
                         "Every envelope carries verdict 'ungoverned'; the dispatch service "
                         "accepts it only when started with --accept-ungoverned.")
    ap.add_argument("--isolated-core", type=int, default=None)
    ap.add_argument("--approval-pubkey-file", default=None,
                    help="Approval authority public key (default: the manifest's authority.approval_pubkey_file).")
    ap.add_argument("--identity-key", default=None,
                    help="Persistent signer identity key (created 0600 if absent). The session key is "
                         "published with a certificate from it, so dispatch can follow a restart's new "
                         "key without trusting whoever can write the published file.")
    ap.add_argument("--dispatch-report-pubkey-file", default=None,
                    help="Dispatch's report public key (hex; dispatch --report-pubkey-out). Without it, or "
                         "authority.dispatch_report_pubkey, no outcome report is accepted.")
    ap.add_argument("--no-approval-check", action="store_true",
                    help="Declared approval ablation only: governed reintegration without an operator token. "
                         "Every such envelope carries approval_checked=false.")
    ap.add_argument("--state-file", default=None,
                    help="Spent approval ids and guard state (default: signer_state.json in the private "
                         "runtime dir); must survive a signer restart")
    ap.add_argument("--run-id", default=None,
                    help="Plant run this signer serves, set by the launcher. The repeat-guard history and "
                         "plant-time watermark are restored after a restart only for the same run id; "
                         "without one they are kept in memory.")
    args = ap.parse_args()
    manifest = load_manifest(args.site)
    set_active_manifest(manifest)
    socket_path = args.socket_path or manifest.runtime_path("authority.signer_socket")
    state_file = args.state_file or os.path.join(os.path.dirname(socket_path), "signer_state.json")
    approval_path = args.approval_pubkey_file or manifest.runtime_path("authority.approval_pubkey_file")
    pinned = manifest.get("authority.approval_pubkey")
    # finding 10: reloaded when the file changes (same checks, same owner)
    approval_key = approvals.ApprovalKeyWatcher(approval_path, pinned_hex=pinned)
    if approval_key.problem and os.path.lexists(approval_path):
        # a file that is there but fails the checks refuses start-up, as before
        raise PermissionError(approval_key.problem)
    report_key = (approvals.ApprovalKeyWatcher(args.dispatch_report_pubkey_file,
                                               pinned_hex=manifest.get("authority.dispatch_report_pubkey"))
                  if args.dispatch_report_pubkey_file else None)
    signer = Signer(manifest, ungoverned=args.ungoverned, approval_public_key=approval_key,
                    dispatch_report_key=report_key,
                    approval_check=not args.no_approval_check, state_path=state_file, run_id=args.run_id)
    pubkey_out = args.pubkey_out or manifest.runtime_path("authority.signer_pubkey_file")
    published = signer.public_key_hex()
    if args.identity_key:
        published = json.dumps(authority.make_key_certificate(load_identity_key(args.identity_key), published))
    write_public_file(pubkey_out, published)
    print(f"signer ready site={manifest.name} socket={socket_path} ungoverned={signer.ungoverned} "
          f"approval_check={signer.approval_check} approval_key={'yes' if approval_key.key else 'no'} "
          f"run_id={signer.run_id} guard_restored={signer.guard_restored} "
          f"identity={'yes' if args.identity_key else 'no'}", flush=True)

    def _terminate(signum, frame):
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, _terminate)
    stop = signer.start_snapshots()
    try:
        serve(signer, socket_path, isolated_core=args.isolated_core)
    finally:
        stop.set()
        if signer.state_path:
            try:
                signer.persist()      # final snapshot on SIGTERM
            except OSError as e:
                print(f"signer: final state snapshot failed: {e}", file=sys.stderr, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
