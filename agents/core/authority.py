"""Actuation authority: the signed envelope and the client calls the agent
makes (PLAN.md WS2, ADR 0010).

Three processes, three capabilities:
- the agent (reflex or recovery graph) detects and proposes; it holds no
  key and no actuator;
- the signer holds the only Ed25519 private key, derives the policy inputs
  it can derive itself (criticality from the site manifest, the repeat
  flag from its own history of signed isolations), queries the governance
  client, and signs an envelope only for an "allow" verdict (or, for a
  declared baseline strategy, an "ungoverned" one);
- the dispatch service holds the only actuator binding and executes an
  envelope only after checking signature, verdict, live policy version
  (signed and registered by the policy authority, ADR 0017), manifest hash,
  approval on a reintegration, freshness and replay.

The envelope names the node and the action, never a topic or value: the
dispatch service's actuator binding maps (node, action) to the concrete
write, so an agent cannot steer a signed isolate onto another output.

Residual trust, stated: the signer cannot recompute the anomaly score
without re-running detection, so a compromised agent can still overstate
its confidence. It cannot change the criticality tier, the repeat flag,
the policy, the target, or reuse an envelope.

Peer credentials (round-3 review, finding 9). The signer and dispatch
sockets check the connecting process's uid (SO_PEERCRED on Linux,
getpeereid on macOS and the BSDs, `peer_uid`) against the uids the
manifest declares (`PeerPolicy`): `authority.agent_uids` may authorize and
dispatch, `authority.dispatch_uids` may report execution outcomes to the
signer, `authority.operator_uids` may read the signer's isolation record,
`authority.signer_uids` may dispatch. A site that declares none of them
gets no uid check (single-uid development hosts), and the service records
that it runs without one. Where uids are declared and a peer's uid cannot
be read (no platform support, or the call fails), the connection is
refused (fail closed).

Replies are checked (round-4 review). `authorize()` raises
AuthorityUnavailable for a reply that is not a decision (callers escalate)
and drops the envelope from any decision whose verdict is not a signed one;
`dispatch()` reports success only for `"ok": true`, and a reply that is not
a dispatch answer is an unknown outcome, never success.

Protected files (`read_checked_file`) are opened with O_NOFOLLOW and
checked with fstat on the open descriptor, so the file checked is the file
read (no lstat-then-open window).
"""
from __future__ import annotations

import errno
import json
import os
import socket
import stat as _stat
import sys
import time
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from agents.response.dispatch import transport

ACTIONS = ("isolate_node", "reintegrate_node")
SIGNED_VERDICTS = ("allow", "ungoverned")


def actions_for(manifest) -> tuple[str, ...]:
    """The action classes a site declares (WS18: the [reqai.actions] table);
    ACTIONS for every site without a [reqai] section."""
    from agents.core import reqai
    return reqai.actions(manifest)


# --- protected files ---------------------------------------------------------------

def read_checked_file(path: str, what: str, *, owners: tuple[int, ...] | None = None,
                      forbid_bits: int = 0o022, max_bytes: int = 1 << 20) -> tuple[str, os.stat_result]:
    """Text of a protected file, opened without following a symlink and
    checked on the open descriptor: a regular file, owned by one of
    `owners` (default this user or root), with none of `forbid_bits` set.
    Raises PermissionError otherwise, FileNotFoundError when absent."""
    owners = (os.getuid(), 0) if owners is None else owners
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.EMLINK):
            raise PermissionError(f"{what} {path} must be a regular file, not a symlink") from e
        raise
    try:
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode):
            raise PermissionError(f"{what} {path} must be a regular file")
        if st.st_uid not in owners or st.st_mode & forbid_bits:
            raise PermissionError(f"{what} {path} must be owned by uid {sorted(set(owners))} with none of the "
                                  f"mode bits {oct(forbid_bits)} set (has uid {st.st_uid}, mode "
                                  f"{oct(st.st_mode & 0o777)})")
        chunks, total = [], 0
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            total += len(b)
            if total > max_bytes:
                raise PermissionError(f"{what} {path} is larger than {max_bytes} bytes")
            chunks.append(b)
        return b"".join(chunks).decode(), st
    finally:
        os.close(fd)


# --- peer credentials ----------------------------------------------------------------

def peer_uid(conn: socket.socket) -> int | None:
    """uid of the process at the other end of a connected AF_UNIX socket, or
    None when this platform cannot say."""
    if hasattr(socket, "SO_PEERCRED"):                       # Linux
        import struct
        try:
            raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _pid, uid, _gid = struct.unpack("3i", raw)
            return int(uid)
        except OSError:
            return None
    if sys.platform == "darwin" or "bsd" in sys.platform:   # getpeereid(2)
        import ctypes
        import ctypes.util
        try:
            libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
            uid, gid = ctypes.c_uint32(), ctypes.c_uint32()
            if libc.getpeereid(conn.fileno(), ctypes.byref(uid), ctypes.byref(gid)) != 0:
                return None
            return int(uid.value)
        except (OSError, AttributeError):
            return None
    return None


def _resolve_uids(values) -> set[int]:
    out = set()
    for v in values or ():
        if isinstance(v, bool):
            raise ValueError(f"not a uid: {v!r}")
        if isinstance(v, int):
            out.add(v)
        elif str(v) == "self":
            out.add(os.getuid())
        else:
            import pwd
            out.add(pwd.getpwnam(str(v)).pw_uid)
    return out


class PeerPolicy:
    """Which peer uids may use which ops on a service socket, from the
    manifest (authority.agent_uids, dispatch_uids, signer_uids,
    operator_uids: lists of uids, user names, or "self"). `service` is
    "signer" or "dispatch". With nothing declared there is no uid check
    (`enforced` False) and `warning` says so."""

    SIGNER_OPS = {"authorize": ("agent",), "isolation_state": ("agent", "operator"),
                  "dispatch_report": ("dispatch",)}
    DISPATCH_OPS = {"dispatch": ("agent", "signer")}

    def __init__(self, manifest, service: str):
        if service not in ("signer", "dispatch"):
            raise ValueError(service)
        self.service = service
        self.roles = {role: _resolve_uids(manifest.get(f"authority.{role}_uids"))
                      for role in ("agent", "dispatch", "signer", "operator")}
        self.enforced = any(self.roles.values())
        self.ops = self.SIGNER_OPS if service == "signer" else self.DISPATCH_OPS
        self.warning = None if self.enforced else (
            f"{service}: no authority.*_uids declared in site {manifest.name}; peer uid check off")
        self.refused = 0
        self.unsupported = 0

    def allowed_uids(self, op: str) -> set[int]:
        return set().union(*(self.roles[r] for r in self.ops.get(op, ())))

    def connection_allowed(self, uid: int | None) -> bool:
        """At accept: the peer holds some role on this socket."""
        if not self.enforced:
            return True
        if uid is None:
            # uids are declared but this peer's cannot be read: refuse (round-4
            # review: skipping the check here let any local process in)
            self.unsupported += 1
            self.refused += 1
            if self.unsupported == 1:
                print(f"{self.service}: peer uid unavailable; connection refused (authority.*_uids declared)",
                      file=sys.stderr, flush=True)
            return False
        ok = any(uid in self.allowed_uids(op) for op in self.ops)
        if not ok:
            self.refused += 1
        return ok

    def op_allowed(self, uid: int | None, op) -> bool:
        if not self.enforced:
            return True
        ok = uid is not None and uid in self.allowed_uids(str(op))
        if not ok:
            self.refused += 1
        return ok


def canonical_bytes(envelope: dict) -> bytes:
    return json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")


def build_envelope(*, decision_id: str, node_id: str, action: str, verdict: str,
                   policy_version: str | None, manifest_hash: str, approval_id: str | None,
                   plant_time_s: float | None, extra: dict | None = None) -> dict:
    """extra: WS18 fields (placement, command) for sites with a
    [reqai] section; DSN envelopes carry none of them."""
    env = {
        "v": 2,
        "decision_id": decision_id,
        "node_id": node_id,
        "action": action,
        "verdict": verdict,
        "policy_version": policy_version,
        "manifest_hash": manifest_hash,
        "approval_id": approval_id,
        "plant_time_s": plant_time_s,
        "cycle_id": uuid.uuid4().hex,
        "timestamp": time.time(),
    }
    if extra:
        env.update({k: v for k, v in extra.items() if k not in env})
    return env


def sign(private_key: Ed25519PrivateKey, envelope: dict) -> str:
    return private_key.sign(canonical_bytes(envelope)).hex()


def verify(public_key: Ed25519PublicKey, envelope: dict, signature_hex: str) -> bool:
    try:
        public_key.verify(bytes.fromhex(signature_hex), canonical_bytes(envelope))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def make_key_certificate(identity: Ed25519PrivateKey, session_pub_hex: str) -> dict:
    """The signer's persistent identity key certifies each session key, so a
    restarted signer's new key is trusted because the identity signed it,
    not because of who could write the published key file."""
    body = {"session_pubkey": session_pub_hex, "issued_at": time.time(),
            "identity_pubkey": identity.public_key().public_bytes_raw().hex()}
    body["signature"] = identity.sign(_cert_bytes(body)).hex()
    return body


def _cert_bytes(cert: dict) -> bytes:
    return json.dumps({k: cert[k] for k in ("session_pubkey", "issued_at", "identity_pubkey")},
                      sort_keys=True).encode()


def verify_key_certificate(identity_pub: Ed25519PublicKey, cert: dict) -> Ed25519PublicKey | None:
    try:
        if cert.get("identity_pubkey") != identity_pub.public_bytes_raw().hex():
            return None
        identity_pub.verify(bytes.fromhex(cert["signature"]), _cert_bytes(cert))
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(cert["session_pubkey"]))
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return None


def read_published_key(path: str) -> tuple[Ed25519PublicKey, dict | None]:
    """(session key, certificate or None): the file holds a plain hex key or
    a JSON key certificate (self-consistency is checked here; trust in the
    identity is the caller's decision)."""
    with open(path) as f:
        text = f.read().strip()
    if text.startswith("{"):
        cert = json.loads(text)
        ident = Ed25519PublicKey.from_public_bytes(bytes.fromhex(cert["identity_pubkey"]))
        key = verify_key_certificate(ident, cert)
        if key is None:
            raise ValueError("key certificate does not verify")
        return key, cert
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(text)), None


def load_public_key(path: str) -> Ed25519PublicKey:
    return read_published_key(path)[0]


# --- client side (what the agent calls) -----------------------------------

class AuthorityUnavailable(Exception):
    pass


def client_timeout_s(manifest=None) -> float:
    """The agent-side socket timeout for authorize and dispatch, declared
    per site (authority.client_timeout_s)."""
    if manifest is None:
        from agents.core.manifest import active_manifest
        manifest = active_manifest()
    return float(manifest.get("authority.client_timeout_s", 3.0))


def check_timeouts(manifest) -> None:
    """Start-up check: the client must wait longer than the signer's worst
    case (one governance attempt per replica plus the policy-set check on an
    allow) and than dispatch's (one policy fetch per replica), or a slow but
    correct answer is read as "signer unavailable" while the action still
    goes ahead behind the caller's back."""
    per_attempt = float(manifest.get("governance.per_attempt_timeout_s", 1.0))
    n = len(manifest.governance_endpoints)
    signer_worst = per_attempt * (n + 1)
    dispatch_worst = per_attempt * n
    extra = ""
    from agents.core import reqai
    if reqai.enabled(manifest):
        # WS18: a class enforced on the ledger waits up to
        # reqai.verdict_timeout_s for its committed verdict (the last read
        # of the validators may end up to 2 s later); dispatch reads the
        # validators once, in parallel, 2 s at most
        verdict_s = float(manifest.get("reqai.verdict_timeout_s", 4.0))
        signer_worst += verdict_s + 2.0
        dispatch_worst += 2.0
        extra = f" + reqai.verdict_timeout_s={verdict_s} + 2 s validator read"
    client = client_timeout_s(manifest)
    if client <= max(signer_worst, dispatch_worst):
        raise ValueError(f"site {manifest.name}: authority.client_timeout_s={client} must exceed the signer's "
                         f"worst case {signer_worst}s (governance.per_attempt_timeout_s={per_attempt} x "
                         f"({n} endpoints + 1){extra})")


def authorize(signer_socket: str, *, decision_id: str, node_id: str, action: str,
              threat_confidence: float, detector_id: str | None, model_hash: str | None,
              calibration_hash: str | None, plant_time_s: float | None,
              approval_id: str | None = None, incident_id: str | None = None,
              approval_token: dict | None = None, timeout_s: float | None = None, command=None) -> dict:
    """Returns {"decision": {...}, "envelope": {...}|None, "signature": str|None}.
    Raises AuthorityUnavailable if the signer cannot be reached; callers
    treat that as "escalate". timeout_s defaults to the active manifest's
    authority.client_timeout_s."""
    timeout_s = client_timeout_s() if timeout_s is None else timeout_s
    req = {"op": "authorize", "decision_id": decision_id, "node_id": node_id, "action": action,
           "threat_confidence": float(threat_confidence), "detector_id": detector_id,
           "model_hash": model_hash, "calibration_hash": calibration_hash,
           "plant_time_s": plant_time_s, "approval_id": approval_id, "incident_id": incident_id,
           "approval_token": approval_token}
    if command is not None:
        req["command"] = command
    try:
        reply = transport.request(signer_socket, req, timeout_s=timeout_s)
    except (OSError, ConnectionError, ValueError) as e:
        raise AuthorityUnavailable(str(e)) from e
    return _checked_decision(reply)


def _checked_decision(reply) -> dict:
    """A signer reply as callers may read it: a dict with a decision whose
    verdict is a string. Anything else raises AuthorityUnavailable (the
    caller escalates). An envelope is kept only with a signed verdict that
    the envelope itself carries, and a signature."""
    if not isinstance(reply, dict) or not isinstance(reply.get("decision"), dict) or \
            not isinstance(reply["decision"].get("verdict"), str) or not reply["decision"]["verdict"]:
        raise AuthorityUnavailable(f"malformed signer reply: {str(reply)[:200]}")
    out = dict(reply)
    env, sig, verdict = out.get("envelope"), out.get("signature"), reply["decision"]["verdict"]
    if not (isinstance(env, dict) and isinstance(sig, str) and sig and verdict in SIGNED_VERDICTS
            and env.get("verdict") == verdict):
        out["envelope"], out["signature"] = None, None
    return out


def dispatch(dispatch_socket: str, envelope: dict, signature: str, timeout_s: float | None = None) -> dict:
    """Returns the dispatch service's reply {"ok": bool, "reason": str, ...}.
    No reply (dispatch_unreachable) carries outcome_unknown=True: the request
    may have reached dispatch and run before the reply was lost, so a caller
    must not read it as "not executed" (review item 1)."""
    timeout_s = client_timeout_s() if timeout_s is None else timeout_s
    try:
        reply = transport.request(dispatch_socket, {"op": "dispatch", "envelope": envelope, "signature": signature},
                                  timeout_s=timeout_s)
    except (OSError, ConnectionError, ValueError) as e:
        return {"ok": False, "reason": f"dispatch_unreachable: {e}", "outcome_unknown": True}
    return _checked_dispatch_reply(reply)


def _checked_dispatch_reply(reply) -> dict:
    """Success only for `"ok": true` (a JSON boolean). A reply that is not a
    dict, or whose ok is missing or not a boolean, does not say whether the
    envelope ran: ok False with outcome_unknown, so the caller reads the
    effect back instead of assuming either outcome."""
    if not isinstance(reply, dict):
        return {"ok": False, "reason": f"dispatch_malformed_reply: {str(reply)[:200]}", "outcome_unknown": True}
    if reply.get("ok") is True:
        return reply
    out = dict(reply)
    out["ok"] = False
    if not isinstance(reply.get("ok"), bool):
        out["outcome_unknown"] = True
        out["reason"] = f"dispatch_malformed_reply: {str(reply.get('reason'))[:200]}"
    return out


def isolation_state(signer_socket: str, node_id: str, timeout_s: float = 2.0) -> dict:
    """The signer's own record of the node's last signed isolation, on the
    signer's clock: {"ok", "node_id", "last_isolation_wall", "now"}. The
    approval authority uses it to drop a decision an isolation superseded
    (round-3 review, finding 2)."""
    try:
        return transport.request(signer_socket, {"op": "isolation_state", "node_id": node_id}, timeout_s=timeout_s)
    except (OSError, ConnectionError, ValueError) as e:
        return {"ok": False, "reason": f"signer_unreachable: {e}"}


def report_bytes(envelope: dict, signature: str, executed: bool, reason: str) -> bytes:
    """What dispatch signs in an outcome report."""
    return json.dumps({"cycle_id": envelope.get("cycle_id"), "decision_id": envelope.get("decision_id"),
                       "envelope_signature": signature, "executed": bool(executed), "reason": str(reason)},
                      sort_keys=True, separators=(",", ":")).encode()


def make_report(report_key: Ed25519PrivateKey, envelope: dict, signature: str, *, executed: bool,
                reason: str) -> dict:
    """Dispatch to signer: whether a signed envelope was executed (round-3
    review, finding 4), signed with dispatch's own report key. The signer
    accepts it only if that signature verifies against the dispatch report
    key it was configured with and the envelope carries its own signature."""
    return {"op": "dispatch_report", "envelope": envelope, "signature": signature, "executed": bool(executed),
            "reason": str(reason),
            "report_signature": report_key.sign(report_bytes(envelope, signature, executed, reason)).hex()}


def verify_report(report_pub: Ed25519PublicKey | None, req: dict) -> bool:
    if report_pub is None or not isinstance(req.get("report_signature"), str):
        return False
    try:
        report_pub.verify(bytes.fromhex(req["report_signature"]),
                          report_bytes(req["envelope"], req["signature"], req.get("executed") is True,
                                       req.get("reason") or ""))
        return True
    except (InvalidSignature, ValueError, TypeError, KeyError):
        return False


def report_outcome(signer_socket: str, report: dict, timeout_s: float = 0.25) -> dict:
    return transport.request(signer_socket, report, timeout_s=timeout_s)
