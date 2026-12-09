"""Decentralized policy distribution and the accepted-version set (PLAN.md
WS9, DP7; Invariant 2; ADR 0017).

A policy authority (the operator's governance process) signs a stamped
policy text with its own Ed25519 key and registers the version on the BFT
ledger with a signed registration record (key
`policy.<authority pubkey>.<version>`). It can later revoke a version with
a signed revocation record (`policy.revoked.<authority pubkey>.<version>`).
The ledger write itself is signed by the site's policy writer key
(agents/core/ledger.py, ADR 0016) and co-signed by the authority; the
policy writer's scopes are `policy.{authority}.*` and
`policy.revoked.{authority}.*`, so the ledger app accepts a write at an
authority's key only with that authority's co-signature. Nobody else can
occupy the authority's registration or revocation key, and a revocation
cannot be blocked by pre-writing it. Readers check the record's own
signature and the key's provenance: a key held by anyone else is reported
(`registration_key_squatted`, `revocation_key_squatted`) and the version is
not accepted (fail closed; for the revocation key, when a quorum of
endpoints shows it, see below).

Several ledger RPC endpoints may be configured (comma-separated). A
revocation's absence is then concluded only when a majority of the
configured endpoints (one answer per node, ledger.quorum_answers) answered
with an empty revocation key; a validly signed revocation on any node
revokes. A record at the revocation key that is not a valid revocation
by the authority is a disputed answer: it raises an alert
(`dispute_alerts`, the `policy_ledger_dispute` event) and withdraws
acceptance only when a majority of the configured endpoints shows one, so
one lying node cannot deny a version. With one endpoint the reader relies
on that node for both.

Two consumers:
- a site's sync loop pulls the newest bundle from any reachable peer,
  verifies (1) the authority's signature on the bundle, (2) the stamped
  version equals the content hash, (3) a registration signed by the
  authority and no revocation, and only then installs it into its local
  OPA sidecar with the writer token. A refused bundle leaves the sidecar on
  its last valid policy, and a failed install restores the module that was
  live before it. The running bundle and its issued_at are persisted
  (governance.policy_sync_state_file): issued_at is the rollback floor, so
  a restart cannot be rolled back to an older, still-registered bundle, and
  the sync compares with what the local OPA runs now, so after an OPA
  restart (which loads the boot policy) the newer bundle is installed
  again;
- the dispatch service keeps an `AcceptedVersions` cache: a background
  thread looks up the live version's registration and revocation on the
  ledger, and dispatch rejects an "allow" whose live version is not in the
  accepted set. The lookup never runs on the dispatch call itself
  (Invariant 1); a version never checked is rejected (fail closed) and the
  miss wakes the refresher (rate-limited), so the next decision finds the
  answer: the rejection reason `policy_version_not_yet_verified` is
  retryable (`AcceptedVersions.retry_after_s`). An acceptance older than
  `max_stale_s` (no successful ledger read since) is no longer accepted
  (`policy_acceptance_stale`), so a revocation that cannot be read does not
  keep a version accepted for ever.

Resource caps: a bundle (and a peer POST) is at most MAX_BUNDLE_BYTES, a
store keeps at most MAX_STORED_BUNDLES, the accepted set tracks at most
MAX_TRACKED_VERSIONS versions and checks at most that many per refresh.

Peer server: `PolicyPeer` serves GET /bundle/latest and GET /bundle/<version>
over HTTP from its local store, and POST /bundle to accept a signed bundle
(checked the same way before it is stored).

Development and test sites (`governance.policy_bootstrap = true`) hold a
local authority key (`governance.policy_authority_key_file`, 0600, in the
private runtime directory) and `bootstrap_policy()` signs and registers the
repository policy at start-up. A deployment site pins the authority's
public key (`governance.policy_authority_pubkey`) and never holds the
private key. Command line:

  python -m agents.core.policy_hub bootstrap --site replay
  python -m agents.core.policy_hub serve --site cosim-ieee13 --port 8190 [--peers URL,...]
  python -m agents.core.policy_hub sync --site cosim-ieee13 --peers URL,... [--once]
  python -m agents.core.policy_hub register --site S --key-file K --policy FILE
  python -m agents.core.policy_hub revoke --site S --key-file K --version V
"""
from __future__ import annotations

import argparse
import http.server
import json
import os
import sys
import threading
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from agents.core import ledger
from agents.core.governance import (compute_policy_version, declared_policy_version, governance_modules,
                                    live_modules, live_policy_state, opa_session, read_secret_file)
from agents.core.manifest import REPO_ROOT, SiteManifest
from agents.core.realtime import background_thread

LEDGER_PREFIX = "policy"
REVOKED_PREFIX = "policy.revoked"   # the policy writer's scope: policy.revoked.{authority}.* (ADR 0016)
DEFAULT_POLICY_ID = "policies/policy.rego"
MAX_BUNDLE_BYTES = 1 << 20
MAX_POLICY_TEXT_BYTES = 512 * 1024
MAX_STORED_BUNDLES = 32
MAX_TRACKED_VERSIONS = 64
DEFAULT_MAX_STALE_S = 60.0
MIN_WAKE_INTERVAL_S = 0.05
_VERSION_RE = __import__("re").compile(r"^[0-9a-f]{64}$")


def _payload(version: str, text: str, issued_at: float) -> bytes:
    return json.dumps({"version": version, "text": text, "issued_at": issued_at}, sort_keys=True,
                      separators=(",", ":")).encode()


def _record_bytes(kind: str, version: str, t: float, reason: str | None = None) -> bytes:
    body = {"kind": kind, "version": version, "t": t}
    if reason is not None:
        body["reason"] = reason
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def _pubhex(key: Ed25519PublicKey) -> str:
    return key.public_bytes_raw().hex()


def registration_key(authority_key: Ed25519PublicKey, version: str) -> str:
    return f"{LEDGER_PREFIX}.{_pubhex(authority_key)}.{version}"


def revocation_key(authority_key: Ed25519PublicKey, version: str) -> str:
    return f"{REVOKED_PREFIX}.{_pubhex(authority_key)}.{version}"


class PolicyAuthority:
    def __init__(self, private_key: Ed25519PrivateKey | None = None):
        self.private_key = private_key or Ed25519PrivateKey.generate()

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self.private_key.public_key()

    def sign_bundle(self, stamped_text: str) -> dict:
        version = declared_policy_version(stamped_text)
        if version is None or version != compute_policy_version(stamped_text):
            raise ValueError("policy text is not stamped (agents.core.governance.stamp_policy)")
        issued = time.time()
        sig = self.private_key.sign(_payload(version, stamped_text, issued)).hex()
        return {"version": version, "text": stamped_text, "issued_at": issued, "signature": sig}

    def register_version(self, ledger_rpc: str, version: str, issued_at: float | None = None) -> dict:
        """Commits a signed registration of `version` (also used for a
        declared multi-module set, whose version has no single text)."""
        issued_at = time.time() if issued_at is None else float(issued_at)
        value = {"kind": "policy_registration", "version": version, "issued_at": issued_at,
                 "authority_pubkey": _pubhex(self.public_key),
                 "signature": self.private_key.sign(_record_bytes("policy_registration", version, issued_at)).hex()}
        return ledger.commit(ledger_rpc, registration_key(self.public_key, version), value,
                             role="policy", authority=self.private_key)

    def register(self, ledger_rpc: str, bundle: dict) -> dict:
        return self.register_version(ledger_rpc, bundle["version"], bundle["issued_at"])

    def revoke(self, ledger_rpc: str, version: str, reason: str = "revoked by policy authority") -> dict:
        t = time.time()
        value = {"kind": "policy_revocation", "version": version, "revoked_at": t, "reason": reason,
                 "authority_pubkey": _pubhex(self.public_key),
                 "signature": self.private_key.sign(_record_bytes("policy_revocation", version, t, reason)).hex()}
        return ledger.commit(ledger_rpc, revocation_key(self.public_key, version), value,
                             role="policy", authority=self.private_key)


def _read_node(endpoint: str, version: str, authority_key: Ed25519PublicKey) -> dict:
    """One node's view of a version: the registration and revocation
    records and their provenance."""
    out = {}
    for name, key in (("reg", registration_key(authority_key, version)),
                      ("rev", revocation_key(authority_key, version))):
        value = ledger.query(endpoint, key)
        out[name] = value
        out[name + "_prov"] = ledger.query_provenance(endpoint, key) if value is not None else None
    return out


def _revocation_problem(rev, prov, version: str, authority_key: Ed25519PublicKey) -> str | None:
    """One node's revocation key, judged alone: None when it holds no
    record, "revoked_version" when it holds a revocation of `version` that
    the authority signed (a node cannot forge one, so one node showing it
    is enough, whoever wrote it), "revocation_key_squatted" when another
    writer or authority holds the key, and "revocation_record_invalid"
    when the record does not verify. The last two are disputed answers:
    registration_status() acts on them only when a quorum of endpoints
    gives one (a single node cannot deny a version by inventing a record)."""
    if rev is None:
        return None
    try:
        if not isinstance(rev, dict) or rev.get("version") not in (None, version):
            raise ValueError("not a revocation of this version")
        authority_key.verify(bytes.fromhex(rev["signature"]),
                             _record_bytes("policy_revocation", version, rev["revoked_at"], rev.get("reason")))
        return "revoked_version"
    except (InvalidSignature, KeyError, ValueError, TypeError, AttributeError):
        pass
    if ledger.expected_writer(prov, authority_pubkey=_pubhex(authority_key)) is not None:
        return "revocation_key_squatted"
    return "revocation_record_invalid"


# Disputed ledger answers (a node showing a record at a revocation key that
# is not a valid revocation by the authority). Each is a warning for the
# operator: either the node lies or the chain holds a foreign record.
DISPUTE_ALERTS_MAX = 256
dispute_alerts: list[dict] = []
_alerts_lock = threading.Lock()


def _alert_dispute(version: str, disputed: list[str], answered: int, quorum: int, decided: bool) -> None:
    alert = {"t": time.time(), "version": version, "disputed": disputed, "answered": answered,
             "quorum": quorum, "decided": decided}
    with _alerts_lock:
        dispute_alerts.append(alert)
        del dispute_alerts[:-DISPUTE_ALERTS_MAX]
    print(f"policy_hub ALERT: {len(disputed)} of {answered} ledger endpoints show an invalid or foreign record at "
          f"the revocation key of {version[:12]} ({', '.join(sorted(set(disputed)))}); "
          f"{'a quorum agrees, not accepted' if decided else 'no quorum, judged by the other endpoints'}",
          file=sys.stderr, flush=True)
    try:
        from agents.core import events
        events.emit("policy_ledger_dispute", **alert)
    except Exception:
        pass


def _registration_problem(reg, prov, version: str, authority_key: Ed25519PublicKey) -> str | None:
    if not reg:
        return "unregistered_version"
    if ledger.expected_writer(prov, authority_pubkey=_pubhex(authority_key)) is not None:
        return "registration_key_squatted"
    if not isinstance(reg, dict) or reg.get("authority_pubkey") != _pubhex(authority_key) or \
            reg.get("version") != version:
        return "registered_by_other_authority"
    try:
        authority_key.verify(bytes.fromhex(reg["signature"]),
                             _record_bytes("policy_registration", version, reg["issued_at"]))
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return "bad_registration_signature"
    return None


def registration_status(version: str, authority_key: Ed25519PublicKey, ledger_rpc
                        ) -> tuple[dict | None, str | None]:
    """(registration, None) when `version` is registered by the authority
    with a valid signature and not revoked by it, else (None, reason). A
    reason starting with "ledger_unreachable" means nothing was learned.

    `ledger_rpc` may name several endpoints (comma-separated or a list):
    every one is asked (ledger.quorum_answers: one answer per node and
    chain, the quorum a majority of the configured endpoints).
    - A revocation signed by the authority, shown by any node, revokes: a
      node cannot forge one.
    - An invalid or foreign record at the revocation key is a disputed
      answer: it raises an alert and is judged by the quorum. When a quorum
      of endpoints shows such a record the chain holds it, the authority's
      own revocation is blocked, and the version is not accepted (fail
      closed). When fewer do, the version is judged on the other answers.
    - "Not revoked" needs a quorum of endpoints answering with an empty
      revocation key; without it nothing is learned
      ("ledger_unreachable: ..."), and an earlier acceptance lapses after
      AcceptedVersions.max_stale_s."""
    if not ledger.endpoints(ledger_rpc):
        return None, "no_ledger_to_check_registration"
    if not isinstance(version, str) or not _VERSION_RE.match(version):
        return None, "malformed_version"
    answers, excluded, errors, quorum = ledger.quorum_answers_detail(ledger_rpc, _read_node, version, authority_key)
    # a signed revocation proves itself, whichever endpoint showed it
    for a in excluded:
        if _revocation_problem(a["rev"], a["rev_prov"], version, authority_key) == "revoked_version":
            return None, "revoked_version"
    clean, disputed = [], []
    for a in answers:
        problem = _revocation_problem(a["rev"], a["rev_prov"], version, authority_key)
        if problem == "revoked_version":
            return None, problem
        (disputed if problem else clean).append(problem or a)
    if disputed:
        _alert_dispute(version, disputed, len(answers), quorum, decided=len(disputed) >= quorum)
        if len(disputed) >= quorum:
            return None, ("revocation_key_squatted" if "revocation_key_squatted" in disputed
                          else "revocation_record_invalid")
    if len(clean) < quorum:
        return None, (f"ledger_unreachable: {len(clean)} of {len(ledger.endpoints(ledger_rpc))} endpoints showed no "
                      f"revocation ({len(disputed)} disputed, {len(errors)} without an answer), {quorum} needed: "
                      f"{'; '.join(errors)[:300]}")
    problems = []
    for a in answers:
        problem = _registration_problem(a["reg"], a["reg_prov"], version, authority_key)
        if problem is None:
            return a["reg"], None
        problems.append(problem)
    # a node that lags may not have the registration yet; report the most
    # specific reason any node gave
    for p in ("registration_key_squatted", "bad_registration_signature", "registered_by_other_authority"):
        if p in problems:
            return None, p
    return None, "unregistered_version"


def verify_bundle(bundle: dict, authority_key: Ed25519PublicKey, ledger_rpc: str | None) -> str | None:
    """None when the bundle may be installed, else the reason it may not."""
    if not isinstance(bundle, dict) or not isinstance(bundle.get("text"), str) or \
            not isinstance(bundle.get("issued_at"), (int, float)) or isinstance(bundle.get("issued_at"), bool) or \
            not isinstance(bundle.get("version"), str) or not _VERSION_RE.match(bundle["version"]):
        return "malformed"
    if len(bundle["text"].encode()) > MAX_POLICY_TEXT_BYTES:
        return "too_large"
    try:
        authority_key.verify(bytes.fromhex(bundle["signature"]),
                             _payload(bundle["version"], bundle["text"], bundle["issued_at"]))
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return "bad_signature"
    if compute_policy_version(bundle["text"]) != bundle["version"] or \
            declared_policy_version(bundle["text"]) != bundle["version"]:
        return "version_not_content_hash"
    _, problem = registration_status(bundle["version"], authority_key, ledger_rpc)
    return problem


class BundleStore:
    """Verified bundles kept by one site, at most `max_bundles` (the oldest
    by issued_at is evicted)."""

    def __init__(self, max_bundles: int = MAX_STORED_BUNDLES):
        self._lock = threading.Lock()
        self.max_bundles = int(max_bundles)
        self.bundles: dict[str, dict] = {}
        self.order: list[str] = []

    def add(self, bundle: dict) -> None:
        with self._lock:
            if bundle["version"] in self.bundles:
                return
            self.bundles[bundle["version"]] = bundle
            self.order.append(bundle["version"])
            while len(self.bundles) > self.max_bundles:
                oldest = min(self.bundles.values(), key=lambda b: float(b["issued_at"]))["version"]
                del self.bundles[oldest]
                self.order.remove(oldest)

    def get(self, version: str) -> dict | None:
        with self._lock:
            return self.bundles.get(version)

    def latest(self) -> dict | None:
        with self._lock:
            if not self.order:
                return None
            return max(self.bundles.values(), key=lambda b: b["issued_at"])


class PolicyPeer:
    """Serves this site's verified bundles to other sites."""

    def __init__(self, store: BundleStore, authority_key: Ed25519PublicKey, ledger_rpc: str | None,
                 host: str = "127.0.0.1", port: int = 0):
        self.store, self.authority_key, self.ledger_rpc = store, authority_key, ledger_rpc
        peer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            timeout = 5

            def _send(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == "/bundle/latest":
                    b = peer.store.latest()
                    return self._send(200, b) if b else self._send(404, {"error": "none"})
                if self.path.startswith("/bundle/"):
                    v = self.path[len("/bundle/"):]
                    b = peer.store.get(v) if _VERSION_RE.match(v) else None
                    return self._send(200, b) if b else self._send(404, {"error": "unknown"})
                self._send(404, {"error": "not found"})

            def do_POST(self):
                if self.path != "/bundle":
                    return self._send(404, {"error": "not found"})
                try:
                    n = int(self.headers.get("Content-Length", ""))
                except ValueError:
                    return self._send(400, {"error": "bad length"})
                if n < 0:
                    return self._send(400, {"error": "bad length"})
                if n > MAX_BUNDLE_BYTES:
                    return self._send(413, {"error": "too large"})
                try:
                    bundle = json.loads(self.rfile.read(n))
                except ValueError:
                    return self._send(400, {"error": "bad json"})
                problem = verify_bundle(bundle, peer.authority_key, peer.ledger_rpc)
                if problem:
                    return self._send(403, {"error": problem})
                peer.store.add(bundle)
                self._send(200, {"stored": bundle["version"]})

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer((host, port), Handler)
        self.port = self.server.server_address[1]
        self.url = f"http://{host}:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()


@dataclass
class SyncResult:
    installed: str | None
    reason: str
    peer: str | None


def install_into_opa(opa_endpoint: str, text: str, policy_id: str | None = None,
                     session: requests.Session | None = None, declared_ids: list[str] | None = None) -> str:
    """PUTs `text` over the module that currently implements
    grid.governance (the boot module's own id, whatever path the sidecar
    loaded it from), so the install replaces it instead of adding a second
    module. Refuses when several modules are related and none is named.
    Afterwards it always checks the live set: a single module must have the
    text's version; with declared module ids the live set version must be
    the one computed from the modules with this text in place. Any failure
    (the PUT, the read-back or the check) restores the module that was live
    before (or deletes it if there was none) and raises. Returns the module
    id written."""
    from agents.core.governance import policy_set_version
    s = session or requests.Session()
    modules = live_modules(opa_endpoint, 2.0, s)
    if modules is None:
        raise RuntimeError(f"OPA {opa_endpoint} unreachable or unauthorized")
    related = [mid for mid, _ in governance_modules(modules)]
    if policy_id is None:
        if len(related) > 1 and not declared_ids:
            raise RuntimeError(f"several modules implement grid.governance ({related}); refusing to guess")
        if len(related) > 1:
            raise RuntimeError(f"declared module set {declared_ids}: name the module to replace (policy_id)")
        policy_id = related[0] if related else DEFAULT_POLICY_ID
    previous = next((m.get("raw") for m in modules if str(m.get("id")) == policy_id), None)
    expected_modules = [(mid, raw) for mid, raw in governance_modules(modules) if mid != policy_id] + [(policy_id, text)]
    want, want_problem = policy_set_version(sorted(expected_modules), declared_ids)
    if want is None:
        raise RuntimeError(f"installing {policy_id} would leave the live set invalid ({want_problem}); not installed")

    def restore(reason: str) -> RuntimeError:
        try:
            if previous is None:
                s.delete(f"{opa_endpoint}/v1/policies/{policy_id}", timeout=2)
            else:
                s.put(f"{opa_endpoint}/v1/policies/{policy_id}", data=previous.encode(), timeout=2).raise_for_status()
            return RuntimeError(f"{reason}; previous module restored")
        except Exception as e:
            return RuntimeError(f"{reason}; restoring the previous module FAILED: {e}")

    try:
        s.put(f"{opa_endpoint}/v1/policies/{policy_id}", data=text.encode(), timeout=2).raise_for_status()
    except Exception as e:
        raise restore(f"install of {policy_id} failed: {e}") from None
    live, problem = live_policy_state(opa_endpoint, 2.0, s, declared_ids)
    if live != want:
        raise restore(f"installed {policy_id} but live version is {live} ({problem}), expected {want}")
    return policy_id


def load_sync_state(path: str | None) -> dict:
    if not path or not os.path.exists(path):
        return {}
    return json.loads(read_secret_file(Path(path), "policy sync state"))


def save_sync_state(path: str, state: dict) -> None:
    d = os.path.dirname(os.path.abspath(path))
    tmp = os.path.join(d, f".policy_sync.{os.getpid()}.{time.time_ns()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(state, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _fetch_bundle(peer: str) -> dict | None:
    with urllib.request.urlopen(f"{peer}/bundle/latest", timeout=2) as r:
        body = r.read(MAX_BUNDLE_BYTES + 1)
    if len(body) > MAX_BUNDLE_BYTES:
        raise ValueError(f"bundle larger than {MAX_BUNDLE_BYTES} bytes")
    return json.loads(body)


def sync_once(peers: list[str], store: BundleStore, authority_key: Ed25519PublicKey, ledger_rpc: str | None,
              opa_endpoint: str | None, current_version: str | None,
              current_issued_at: float | None = None, *, state_path: str | None = None,
              opa: requests.Session | None = None, declared_ids: list[str] | None = None) -> SyncResult:
    """Try every peer, and the bundle this site last installed (kept in the
    state file), and install the newest valid bundle found unless the local
    OPA already runs it.

    - "already current" is decided by the live OPA state (when an OPA
      endpoint is given), not by the state file, so after an OPA restart
      the newer bundle is installed again;
    - the stored issued_at is the rollback floor: a bundle older than it is
      never installed, the same bundle may be reinstalled;
    - an invalid bundle from one peer does not stop the sync; every
      candidate, the stored one included, is verified again (signature,
      content hash, registration, no revocation);
    - no exception escapes: a failure is reported in the result."""
    try:
        state = load_sync_state(state_path)
    except (OSError, ValueError) as e:
        return SyncResult(None, f"sync state unreadable: {e}", None)
    current_version = current_version or state.get("version")
    floor = current_issued_at
    if floor is None and state.get("issued_at") is not None:
        try:
            floor = float(state["issued_at"])
        except (TypeError, ValueError):
            return SyncResult(None, "sync state unreadable: issued_at", None)
    candidates: list[tuple[dict, str]] = []
    refusals = []
    for peer in peers:
        try:
            candidates.append((_fetch_bundle(peer), peer))
        except Exception:
            continue
    if isinstance(state.get("bundle"), dict):
        candidates.append((state["bundle"], "local-state"))
    best = None
    for bundle, peer in candidates:
        try:
            problem = verify_bundle(bundle, authority_key, ledger_rpc)
            if problem:
                refusals.append(f"{peer}: {problem}")
                continue
            store.add(bundle)
            if best is None or float(bundle["issued_at"]) > float(best[0]["issued_at"]):
                best = (bundle, peer)
        except Exception as e:
            refusals.append(f"{peer}: {type(e).__name__}: {e}")
    if best is None:
        reason = ("refused " + "; ".join(refusals)) if refusals else "no peer reachable; keeping last valid policy"
        return SyncResult(None, reason, None)
    bundle, peer = best
    older = [p for b, p in candidates if floor is not None and p != "local-state" and isinstance(b, dict)
             and isinstance(b.get("issued_at"), (int, float)) and float(b["issued_at"]) < float(floor)]
    note = f"; refused rollback to an older bundle from {', '.join(older)}" if older else ""
    if floor is not None and float(bundle["issued_at"]) < float(floor):
        return SyncResult(None, "refused rollback to an older bundle", peer)
    if opa_endpoint:
        live, _ = live_policy_state(opa_endpoint, 2.0, opa, declared_ids)
        if live is not None and live == bundle["version"]:
            return SyncResult(None, "already current" + note, peer)
        if floor is not None and float(bundle["issued_at"]) == float(floor) and bundle["version"] != current_version:
            return SyncResult(None, "refused: another bundle with the running bundle's issued_at", peer)
        try:
            install_into_opa(opa_endpoint, bundle["text"], session=opa, declared_ids=declared_ids)
        except Exception as e:
            return SyncResult(None, f"install failed: {e}", peer)
    else:
        if bundle["version"] == current_version:
            return SyncResult(None, "already current", peer)
        if floor is not None and float(bundle["issued_at"]) <= float(floor):
            return SyncResult(None, "refused rollback to an older bundle", peer)
    if state_path:
        try:
            save_sync_state(state_path, {"version": bundle["version"], "issued_at": bundle["issued_at"],
                                         "bundle": bundle})
        except OSError as e:
            return SyncResult(bundle["version"], f"installed; state not persisted: {e}", peer)
    return SyncResult(bundle["version"], "installed", peer)


# --- accepted-version set (dispatch) --------------------------------------------

class AcceptedVersions:
    """Which live policy versions dispatch may accept. `check()` is a dict
    lookup; the ledger is read only by `refresh_once()`, on a background
    thread (`start()`) and once at dispatch start-up.

    - A version not checked yet is rejected (`policy_version_not_yet_verified`,
      retryable): the miss wakes the refresher at most once every
      MIN_WAKE_INTERVAL_S, so the agent's next decision finds the answer
      without any ledger call on the dispatch path.
    - Every refresh re-reads every tracked version, so a revocation is seen
      within one `refresh_s` of the ledger answering.
    - An acceptance is good for `max_stale_s` after the last successful
      read; after that, while the ledger cannot be read, the version is
      rejected (`policy_acceptance_stale`) rather than accepted for ever.
      `max_stale_s` defaults to the active manifest's
      `governance.accepted_max_stale_s`, else DEFAULT_MAX_STALE_S.
    - At most `max_versions` versions are tracked; the live versions are
      kept first, then the most recently used."""

    RETRYABLE = ("policy_version_not_yet_verified",)

    def __init__(self, authority_key: Ed25519PublicKey | None, ledger_rpc: str | None, refresh_s: float = 2.0,
                 live_versions: Callable[[], set] | None = None, max_stale_s: float | None = None,
                 max_versions: int = MAX_TRACKED_VERSIONS):
        self.authority_key, self.ledger_rpc, self.refresh_s = authority_key, ledger_rpc, float(refresh_s)
        self.live_versions = live_versions
        if max_stale_s is None:
            max_stale_s = DEFAULT_MAX_STALE_S
            try:
                from agents.core.manifest import active_manifest
                max_stale_s = float(active_manifest().get("governance.accepted_max_stale_s", DEFAULT_MAX_STALE_S))
            except Exception:
                pass
        self.max_stale_s = max(float(max_stale_s), self.refresh_s)
        self.max_versions = int(max_versions)
        self._lock = threading.Lock()
        # version -> (accepted, reason, wall time checked, monotonic time checked, monotonic last use)
        self._state: dict[str, tuple[bool, str | None, float, float, float]] = {}
        self._pending: set[str] = set()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._last_wake = 0.0
        self.refreshes = 0
        self.last_error: str | None = None
        self.last_ok_monotonic: float | None = None

    def check(self, version: str | None) -> str | None:
        if self.authority_key is None:
            return "policy_authority_unconfigured"
        if self.ledger_rpc is None:
            return "policy_ledger_unconfigured"
        if not version:
            return "policy_version_missing"
        now = time.monotonic()
        wake = False
        with self._lock:
            st = self._state.get(version)
            if st is None:
                if len(self._pending) < self.max_versions:
                    self._pending.add(version)
                if now - self._last_wake >= MIN_WAKE_INTERVAL_S:
                    self._last_wake, wake = now, True
            else:
                self._state[version] = st[:4] + (now,)
        if st is None:
            if wake:
                self._wake.set()
            return "policy_version_not_yet_verified"
        if not st[0]:
            return st[1] or "policy_version_not_accepted"
        if now - st[3] > self.max_stale_s:
            return "policy_acceptance_stale"
        return None

    def retry_after_s(self, reason: str | None) -> float | None:
        """For a retryable rejection, how long until the refresher has had
        its chance to answer (about one ledger read); None otherwise."""
        if reason in self.RETRYABLE:
            return min(self.refresh_s, 0.5)
        return None

    def refresh_once(self) -> None:
        if self.authority_key is None or self.ledger_rpc is None:
            return
        live: set[str] = set()
        if self.live_versions is not None:
            try:
                live = {v for v in self.live_versions() if v}
            except Exception as e:
                self.last_error = f"live versions: {e}"
        with self._lock:
            pending, self._pending = self._pending, set()
            # live versions first, then pending, then the most recently used
            ranked = list(live) + [v for v in pending if v not in live]
            rest = sorted((v for v in self._state if v not in live and v not in pending),
                          key=lambda v: -self._state[v][4])
            keep = (ranked + rest)[:self.max_versions]
            for v in list(self._state):
                if v not in keep:
                    del self._state[v]
        learned = False
        for v in keep:
            _, problem = registration_status(v, self.authority_key, self.ledger_rpc)
            if problem and problem.startswith(("ledger_unreachable", "no_ledger")):
                # nothing learned: keep what we knew until it goes stale
                # (max_stale_s), then check() rejects it
                self.last_error = problem
                continue
            learned = True
            now = time.monotonic()
            with self._lock:
                prev = self._state.get(v)
                self._state[v] = (problem is None, problem, time.time(), now, prev[4] if prev else now)
        if learned:
            self.last_ok_monotonic = time.monotonic()
        self.refreshes += 1

    def start(self) -> "AcceptedVersions":
        def loop():
            while not self._stop.is_set():
                self._wake.wait(self.refresh_s)
                self._wake.clear()
                if self._stop.is_set():
                    return
                try:
                    self.refresh_once()
                except Exception as e:                  # never let the refresher die
                    self.last_error = f"{type(e).__name__}: {e}"
        background_thread(loop, name="policy-accepted-refresh").start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def snapshot(self) -> dict:
        now = time.monotonic()
        with self._lock:
            return {v: {"accepted": ok, "reason": r, "checked_at": t, "age_s": now - m,
                        "stale": now - m > self.max_stale_s}
                    for v, (ok, r, t, m, _) in self._state.items()}


# --- manifest wiring -------------------------------------------------------------

def policy_ledger_rpc(manifest: SiteManifest) -> str | None:
    """The policy registry's ledger RPC: one URL, or several separated by
    commas (a list in the manifest is joined), which registration_status
    reads as a quorum (module docstring)."""
    v = os.environ.get("DAAISA_POLICY_LEDGER_RPC")
    if v is not None:
        return v or None
    v = manifest.get("governance.policy_ledger_rpc") or None
    if isinstance(v, (list, tuple)):
        v = ",".join(str(x) for x in v) or None
    return v


def _load_or_create_key(path: str) -> Ed25519PrivateKey:
    if os.path.exists(path):
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(read_secret_file(Path(path), "policy authority key")))
    key = Ed25519PrivateKey.generate()
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except FileExistsError:                            # another process created it first
        return _load_or_create_key(path)
    with os.fdopen(fd, "w") as f:
        f.write(key.private_bytes_raw().hex())
    return key


def local_policy_authority(manifest: SiteManifest) -> PolicyAuthority | None:
    """The development authority (policy_bootstrap sites only)."""
    if not manifest.get("governance.policy_bootstrap", False):
        return None
    return PolicyAuthority(_load_or_create_key(manifest.runtime_path("governance.policy_authority_key_file")))


def policy_authority_public_key(manifest: SiteManifest) -> Ed25519PublicKey | None:
    hexkey = os.environ.get("DAAISA_POLICY_AUTHORITY_PUBKEY") or manifest.get("governance.policy_authority_pubkey")
    if hexkey:
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(hexkey))
    auth = local_policy_authority(manifest)
    return auth.public_key if auth else None


def repo_policy_text(manifest: SiteManifest) -> str:
    return (manifest.resolve_path("governance.policy_file") or REPO_ROOT / "governance/policies/policy.rego").read_text()


_shared_accepted: dict[tuple, AcceptedVersions] = {}
_shared_accepted_lock = threading.Lock()


def shared_accepted_versions(manifest: SiteManifest, live_versions: Callable[[], set] | None = None
                             ) -> AcceptedVersions:
    """One started AcceptedVersions per (authority key, ledger, refresh
    interval) in a process, refreshed once before it is returned. The
    signer uses it (its policy check is the reflex path's acceptance check,
    a dict lookup); dispatch keeps its own."""
    key_obj = policy_authority_public_key(manifest)
    rpc = policy_ledger_rpc(manifest)
    refresh = float(manifest.get("governance.accepted_refresh_s", 2.0))
    k = (_pubhex(key_obj) if key_obj is not None else None, rpc, refresh)
    with _shared_accepted_lock:
        acc = _shared_accepted.get(k)
        if acc is None:
            sources: list[Callable[[], set]] = []

            def union() -> set:
                out: set = set()
                for fn in list(sources):
                    out |= set(fn())
                return out
            acc = AcceptedVersions(key_obj, rpc, refresh, live_versions=union)
            acc._live_sources = sources
            _shared_accepted[k] = acc
            new = True
        else:
            new = False
        if live_versions is not None and live_versions not in acc._live_sources:
            # every watcher using this set contributes its live versions
            acc._live_sources.append(live_versions)
            if not new:
                acc.refresh_once()             # a new watcher's version, before its first decision
        if new:
            acc.refresh_once()
            acc.start()
    return acc


_bootstrapped: set[tuple[str, str]] = set()
_boot_lock = threading.Lock()


def bootstrap_policy(manifest: SiteManifest, extra_texts: list[str] = ()) -> dict | None:
    """Development and test sites only (governance.policy_bootstrap): sign
    the repository policy (and any extra stamped texts a test installs) with
    the local authority key and register each version on the ledger unless
    it is registered already. Returns {"pubkey", "versions", "ledger"} or
    None for a site without bootstrap. Raises if the ledger refuses."""
    auth = local_policy_authority(manifest)
    if auth is None:
        return None
    rpc = policy_ledger_rpc(manifest)
    out = {"pubkey": _pubhex(auth.public_key), "versions": [], "ledger": rpc}
    if rpc is None:
        return out
    for text in [repo_policy_text(manifest), *extra_texts]:
        bundle = auth.sign_bundle(text)
        key = (rpc, registration_key(auth.public_key, bundle["version"]))
        with _boot_lock:
            if key in _bootstrapped:
                out["versions"].append(bundle["version"])
                continue
            _, problem = registration_status(bundle["version"], auth.public_key, rpc)
            if problem == "unregistered_version":
                auth.register(rpc, bundle)
            elif problem is not None:
                raise RuntimeError(f"cannot bootstrap policy {bundle['version'][:12]}: {problem}")
            _bootstrapped.add(key)
        out["versions"].append(bundle["version"])
    return out


def _site_wiring(site: str):
    from agents.core.manifest import load_manifest, set_active_manifest
    m = load_manifest(site)
    set_active_manifest(m)
    return m


def _cli(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m agents.core.policy_hub", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("bootstrap", help="dev/test sites: sign and register the repository policy")
    b.add_argument("--site", required=True)
    for name in ("serve", "sync"):
        p = sub.add_parser(name, help="policy sidecar: serve bundles and/or sync the local OPA")
        p.add_argument("--site", required=True)
        p.add_argument("--peers", default="", help="comma-separated peer URLs")
        p.add_argument("--opa", default=None, help="local OPA endpoint (default: first governance endpoint)")
        p.add_argument("--interval-s", type=float, default=None)
        p.add_argument("--once", action="store_true")
        if name == "serve":
            p.add_argument("--host", default="127.0.0.1")
            p.add_argument("--port", type=int, default=0)
    r = sub.add_parser("register", help="sign a stamped policy and register its version")
    r.add_argument("--site", required=True)
    r.add_argument("--key-file", required=True)
    r.add_argument("--policy", required=True)
    v = sub.add_parser("revoke", help="register a signed revocation of a version")
    v.add_argument("--site", required=True)
    v.add_argument("--key-file", required=True)
    v.add_argument("--version", required=True)
    v.add_argument("--reason", default="revoked by policy authority")
    args = ap.parse_args(argv)
    m = _site_wiring(args.site)
    rpc = policy_ledger_rpc(m)
    if args.cmd == "bootstrap":
        print(json.dumps(bootstrap_policy(m)))
        return 0
    if args.cmd in ("register", "revoke"):
        if rpc is None:
            print("no policy ledger (governance.policy_ledger_rpc / DAAISA_POLICY_LEDGER_RPC)", file=sys.stderr)
            return 2
        auth = PolicyAuthority(_load_or_create_key(args.key_file))
        if args.cmd == "register":
            bundle = auth.sign_bundle(Path(args.policy).read_text())
            auth.register(rpc, bundle)
            print(json.dumps({"registered": bundle["version"], "authority_pubkey": _pubhex(auth.public_key)}))
        else:
            auth.revoke(rpc, args.version, args.reason)
            print(json.dumps({"revoked": args.version}))
        return 0
    key = policy_authority_public_key(m)
    if key is None:
        print(f"site {m.name}: no policy authority key (governance.policy_authority_pubkey)", file=sys.stderr)
        return 2
    store = BundleStore()
    boot = bootstrap_policy(m)
    if boot is not None:
        store.add(local_policy_authority(m).sign_bundle(repo_policy_text(m)))
    opa_endpoint = args.opa or m.governance_endpoints[0]
    writer = opa_session(m, "write")
    state_path = m.runtime_path("governance.policy_sync_state_file") if m.get("governance.policy_sync_state_file") \
        else None
    peers = [p for p in args.peers.split(",") if p]
    declared = list(m.get("governance.policy_modules", []) or []) or None
    interval = float(args.interval_s or m.get("governance.policy_sync_s", 10.0))
    peer = None
    if args.cmd == "serve":
        peer = PolicyPeer(store, key, rpc, host=args.host, port=args.port)
        print(f"policy peer ready site={m.name} url={peer.url}", flush=True)
    try:
        while True:
            res = sync_once(peers, store, key, rpc, opa_endpoint, None, state_path=state_path, opa=writer,
                            declared_ids=declared)
            print(json.dumps({"t": time.time(), "installed": res.installed, "reason": res.reason, "peer": res.peer}),
                  flush=True)
            if args.once:
                return 0 if res.installed or res.reason.startswith("already current") or not peers else 1
            time.sleep(interval)
    except KeyboardInterrupt:
        return 0
    finally:
        if peer is not None:
            peer.close()


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
