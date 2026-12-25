"""Operator approval tokens for reintegration (PLAN.md WS2, ADR 0010).

Security review finding (2026-10-25): the signer accepted any non-empty
`approval_id` from the agent, so a compromised agent process could claim
an approval it never received. Approval now comes from a separate
approval authority holding its own Ed25519 key: the console in a
deployment (a human decides), or a scripted operator process in
experiments (`python -m agents.core.approvals serve`). The signer verifies
the token and accepts each approval id once. The human authority is the
same entry point with `--policy human` (agents/healing/operator.py): it
answers "pending" until a person decides (see request_approval).

Token fields: approval_id, incident_id, node_id, issued_at, expires_at,
not_before_plant_time_s (a fixed earliest plant time, for a human who
names one), not_before_wall (the earliest wall-clock time),
min_plant_delay_s (the earliest plant time is the signer's own record of
the node's last signed isolation plus this delay), decided_at (when the
decision was made, on the authority's clock; for a human, the moment the
person approved, not the later moment the runner collected the token),
request_id and evidence_hash (the exact request the human reviewed), and
the signature over the canonical encoding. A scripted operator's approval delay
("delay:<seconds>") is expressed on the clock the manifest declares
(`authority.approval_delay_clock`: "wall" or "plant"), never on the plant
time the requesting agent claims (round-3 review).

The signer additionally refuses a token decided before the node's last
signed isolation: a new isolation invalidates every approval given before
it (round-3 review, finding 2). The comparison is decided_at against the
signer's own record of the isolation (the signed envelope's timestamp, on
the signer's clock), with the declared bound on the difference between the
two clocks, `authority.approval_clock_skew_s` (default 0: the authority
and the signer run on one host and share its clock). A decision is stale
unless decided_at >= last isolation + skew, and refused when decided_at
lies more than the skew in the signer's future.

Plant clock (round-3 review, finding 4). On the plant clock the delay is
measured in plant seconds, and plant time is what the requesting agent
claims; the signer only refused backwards plant time, so a forward-dated
request satisfied any delay at once. Two rules close that:
- the plant clock is allowed only on experiment sites, the ones that
  already permit a scripted operator (`authority.allow_scripted_operator`,
  the same switch `serve` checks); `check_delay_clock()` refuses it for
  every other site, and the signer and the scripted operator call it at
  start-up. A signer on a wall-clock site refuses any token that carries
  `min_plant_delay_s`;
- on the plant clock the signer bounds how far plant time may move
  forward between a node's signed requests: at most
  max_plant_rate plant seconds per wall second elapsed since
  the previous signed request, plus PLANT_RATE_SLACK_S
  (`plant_rate_problem()`, manifest key `governance.max_plant_rate`). A
  request beyond that bound is refused
  (`plant_time_rate_exceeded`) and recorded. Isolations are exempt (the
  fail-safe action is never refused on a timestamp; a forward-dated
  isolation moves the delay base forward, which only delays reintegration).
  The residual is in ADR 0010.

The public key file is written atomically with mode 0644 and loaded only
from a regular, non-symlink file owned by this user or root that nobody
else can write (opened with O_NOFOLLOW and checked with fstat on the open
descriptor); a manifest may pin the key (`authority.approval_pubkey`).
`ApprovalKeyWatcher` reloads the file when it changes, with the same
checks and the owner seen at first load (round-3 review, finding 10).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import socket
import sys
import threading
import time
import uuid
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agents.response.dispatch import transport  # noqa: E402

TOKEN_FIELDS = ("approval_id", "incident_id", "node_id", "issued_at", "expires_at", "not_before_plant_time_s",
                "not_before_wall", "min_plant_delay_s", "decided_at", "request_id", "evidence_hash")
DELAY_CLOCKS = ("wall", "plant")
DEFAULT_MAX_PLANT_RATE = 1.0     # plant seconds per wall second: a real-time plant
PLANT_RATE_SLACK_S = 1.0         # plant seconds of jitter allowed per signed request


def check_delay_clock(manifest) -> str:
    """Start-up check (signer and approval authority): the declared
    approval delay clock, refusing "plant" on a site that does not permit a
    scripted operator (a deployment site), since plant time is claimed by
    the agent the delay is meant to hold back."""
    clock = str(manifest.get("authority.approval_delay_clock", "wall"))
    if clock not in DELAY_CLOCKS:
        raise ValueError(f"site {manifest.name}: authority.approval_delay_clock must be one of {DELAY_CLOCKS}, "
                         f"got {clock!r}")
    if clock == "plant" and not manifest.get("authority.allow_scripted_operator", False):
        raise ValueError(f"site {manifest.name}: authority.approval_delay_clock = \"plant\" is allowed only on "
                         f"experiment sites (authority.allow_scripted_operator = true); a deployment site "
                         f"uses the wall clock")
    return clock


def max_plant_rate(manifest) -> float:
    """governance.max_plant_rate: the most plant seconds a node's plant time
    may advance per wall second between signed requests (plant clock only).
    Must be finite and positive."""
    try:
        rate = float(manifest.get("governance.max_plant_rate", DEFAULT_MAX_PLANT_RATE))
    except (TypeError, ValueError):
        rate = float("nan")
    if not math.isfinite(rate) or rate <= 0:
        raise ValueError(f"site {manifest.name}: governance.max_plant_rate must be a finite positive number")
    return rate


def approval_clock_skew(manifest) -> float:
    """authority.approval_clock_skew_s: the declared bound on the difference
    between the approval authority's clock and the signer's (default 0, one
    host). Must be finite and non-negative."""
    try:
        skew = float(manifest.get("authority.approval_clock_skew_s", 0.0))
    except (TypeError, ValueError):
        skew = float("nan")
    if not math.isfinite(skew) or skew < 0:
        raise ValueError(f"site {manifest.name}: authority.approval_clock_skew_s must be a finite number >= 0")
    return skew


def plant_rate_problem(plant_time_s: float, ref_plant_s: float | None, ref_wall_s: float | None,
                       now_wall_s: float, rate: float, slack_s: float = PLANT_RATE_SLACK_S) -> dict | None:
    """None when plant time advanced at most rate x (wall seconds since the
    reference) + slack since the reference (the node's last signed request,
    plant and wall time); else the numbers, for the refusal record."""
    if ref_plant_s is None or ref_wall_s is None:
        return None
    advance = float(plant_time_s) - float(ref_plant_s)
    allowed = rate * max(0.0, now_wall_s - float(ref_wall_s)) + slack_s
    if advance <= allowed:
        return None
    return {"plant_advance_s": advance, "allowed_s": allowed, "wall_elapsed_s": now_wall_s - float(ref_wall_s),
            "max_plant_rate": rate, "ref_plant_time_s": float(ref_plant_s)}


def _canonical(token: dict) -> bytes:
    body = {k: token.get(k) for k in TOKEN_FIELDS}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


class ApprovalAuthority:
    def __init__(self, private_key: Ed25519PrivateKey | None = None):
        self.private_key = private_key or Ed25519PrivateKey.generate()

    def public_key_hex(self) -> str:
        return self.private_key.public_key().public_bytes_raw().hex()

    def issue(self, incident_id: str, node_id: str, *, ttl_s: float = 3600.0,
              not_before_plant_time_s: float | None = None, not_before_wall: float | None = None,
              min_plant_delay_s: float | None = None, decided_at: float | None = None,
              request_id: str | None = None, evidence_hash: str | None = None) -> dict:
        """decided_at defaults to now (a scripted operator decides when it
        issues); a human authority passes the moment the person decided."""
        now = time.time()
        token = {"approval_id": uuid.uuid4().hex, "incident_id": incident_id, "node_id": node_id,
                 "issued_at": now, "expires_at": now + ttl_s, "not_before_plant_time_s": not_before_plant_time_s,
                 "not_before_wall": not_before_wall, "min_plant_delay_s": min_plant_delay_s,
                 "decided_at": now if decided_at is None else float(decided_at),
                 "request_id": request_id, "evidence_hash": evidence_hash}
        token["signature"] = self.private_key.sign(_canonical(token)).hex()
        return token

    def write_public_key(self, path: str) -> None:
        """Atomic write, mode 0644 (the signer refuses a file others can write)."""
        d = os.path.dirname(os.path.abspath(path))
        tmp = os.path.join(d, f".approval_pub.{os.getpid()}.{time.time_ns()}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
        with os.fdopen(fd, "w") as f:
            f.write(self.public_key_hex())
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)


def verify_token(public_key: Ed25519PublicKey, token: dict | None, *, node_id: str,
                 incident_id: str | None, plant_time_s: float | None, now: float | None = None,
                 last_isolation_plant_s: float | None = None, last_isolation_wall_s: float | None = None,
                 clock_skew_s: float = 0.0, max_ttl_s: float | None = None) -> str | None:
    """None when valid, otherwise the reason it is not. last_isolation_plant_s
    is the signer's own record of the node's last signed isolation, the base
    of a min_plant_delay_s; last_isolation_wall_s is the same isolation on
    the signer's clock, which decided_at must postdate by the declared skew."""
    if not isinstance(token, dict) or not isinstance(token.get("signature"), str):
        return "approval_token_missing"
    try:
        public_key.verify(bytes.fromhex(token["signature"]), _canonical(token))
    except (InvalidSignature, ValueError):
        return "approval_token_bad_signature"
    if token.get("node_id") != node_id:
        return "approval_token_wrong_node"
    # Security review fix: a missing incident id used to skip this check, so a
    # token for one incident could authorize another on the same node.
    if not incident_id:
        return "approval_incident_missing"
    if token.get("incident_id") != incident_id:
        return "approval_token_wrong_incident"
    now = time.time() if now is None else now
    try:
        expires = float(token.get("expires_at", 0))
        if max_ttl_s is not None:
            # AR-08. A REQAI approval is valid on [issued_at, expires_at).
            issued = float(token.get("issued_at"))
            if not all(map(math.isfinite, (issued, expires, now, max_ttl_s))):
                return "approval_token_malformed"
            if now >= expires:
                return "approval_token_expired"
            if now < issued:
                return "approval_token_not_yet_valid"
            if expires > issued + max_ttl_s:
                return "approval_lifetime_exceeded"
        elif now > expires:
            return "approval_token_expired"
        nb = token.get("not_before_plant_time_s")
        if nb is not None and (plant_time_s is None or float(plant_time_s) < float(nb)):
            return "approval_token_not_yet_valid"
        nbw = token.get("not_before_wall")
        if nbw is not None and now < float(nbw):
            return "approval_token_not_yet_valid"
        delay = token.get("min_plant_delay_s")
        if delay is not None:
            if last_isolation_plant_s is None or plant_time_s is None:
                return "approval_delay_base_unknown"
            if float(plant_time_s) < float(last_isolation_plant_s) + float(delay):
                return "approval_token_not_yet_valid"
        decided = token.get("decided_at")
        if decided is None:
            return "approval_decided_at_missing"
        if isinstance(decided, bool) or not math.isfinite(float(decided)):
            return "approval_token_malformed"
        decided = float(decided)
        if decided > now + clock_skew_s:
            return "approval_decided_in_future"
        if last_isolation_wall_s is not None and decided < float(last_isolation_wall_s) + clock_skew_s:
            return "approval_predates_isolation"
    except (TypeError, ValueError):
        return "approval_token_malformed"
    return None


def load_public_key(path: str, pinned_hex: str | None = None) -> Ed25519PublicKey:
    """The approval authority's public key. Refuses a symlink, a file not
    owned by this user or root, or one writable by group or others (a
    replaced key would let its writer approve any reintegration). With
    `pinned_hex` (manifest authority.approval_pubkey) the file must hold
    that key; the pinned key is used when no file exists."""
    return _load_public_key(path, pinned_hex)[0]


def _load_public_key(path: str, pinned_hex: str | None = None, owners: tuple[int, ...] | None = None):
    """(key, stat or None). Opened with O_NOFOLLOW, checked with fstat on the
    open descriptor (security review: lstat-then-open let a file be swapped
    between the check and the read)."""
    from agents.core.authority import read_checked_file
    if pinned_hex and not os.path.lexists(path):
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned_hex)), None
    text, st = read_checked_file(path, "approval public key", owners=owners, forbid_bits=0o022)
    text = text.strip()
    if pinned_hex and text != pinned_hex:
        raise PermissionError(f"approval public key {path} differs from the manifest's pinned key")
    try:
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(text)), st
    except ValueError as e:
        raise PermissionError(f"approval public key {path} does not hold a key: {e}") from e


class ApprovalKeyWatcher:
    """The signer's view of the approval public key file (round-3 review,
    finding 10: the key used to be read once at start, so an authority
    restarted with a new key was never trusted, and a signer started before
    the authority never had a key). `current()` re-reads the file when its
    identity (device, inode, size, mtime) changes, with the same checks as
    load_public_key, the manifest's pinned key if any, and the owner uid
    seen at the first successful load. A file that fails the checks, or
    disappears, leaves no key (reintegration refused) until a good file is
    back; the problem is kept in `problem`. Without a path the watcher
    holds the key it was given."""

    def __init__(self, path: str | None, pinned_hex: str | None = None, key=None):
        self.path = path
        self.pinned_hex = pinned_hex
        self.key = key
        self.problem: str | None = None
        self.reloads = 0
        self._ident = None
        self._owner: int | None = None
        self._lock = threading.Lock()
        if path:
            self._refresh(force=True)

    def _identity(self):
        try:
            st = os.lstat(self.path)
        except FileNotFoundError:
            return None
        return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_mode, st.st_uid)

    def _refresh(self, force: bool = False) -> None:
        ident = self._identity()
        if not force and ident == self._ident:
            return
        self._ident = ident
        if ident is None:
            if self.pinned_hex:
                self.key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.pinned_hex))
                self.problem = None
            else:
                self.key, self.problem = None, f"approval public key {self.path} absent"
            return
        owners = (self._owner,) if self._owner is not None else None
        try:
            key, st = _load_public_key(self.path, self.pinned_hex, owners=owners)
        except (OSError, ValueError) as e:
            self.key, self.problem = None, str(e)
            return
        if st is not None and self._owner is None:
            self._owner = st.st_uid
        if self.key is not None and key.public_bytes_raw() != self.key.public_bytes_raw():
            self.reloads += 1
        self.key, self.problem = key, None

    def current(self):
        if not self.path:
            return self.key
        with self._lock:
            self._refresh()
            return self.key


# --- client side ------------------------------------------------------------

def evidence_hash(summary) -> str:
    """sha256 of the canonical encoding of an evidence summary (any JSON
    value), the hash a human's decision names."""
    return hashlib.sha256(json.dumps(summary, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def request_approval(socket_path: str, *, incident_id: str, node_id: str, plant_time_s: float | None,
                     timeout_s: float = 10.0, evidence: dict | None = None,
                     last_isolation_wall_s: float | None = None) -> dict:
    """Asks the approval authority. Returns {"approved": bool, "pending":
    bool, "token": dict|None, "reason": str}. Reply forms:
      approved=True,  pending=False, token          the operator approved
      approved=False, pending=False, reason          refused (operator_denied,
                                                     malformed_request, unreachable)
      approved=False, pending=True,  reason="awaiting_operator"
                                                     a human operator has not
                                                     decided yet; ask again
                                                     (agents.healing.operator.await_approval)
    A scripted operator never answers pending. `evidence` is the summary a
    human reviews (fixed for a pending request: a poll with other evidence
    is refused, never substituted); `last_isolation_wall_s` is the signer's
    record of the node's last isolation (authority.isolation_state), so the
    authority can drop a decision that isolation superseded."""
    req = {"op": "request_approval", "incident_id": incident_id, "node_id": node_id, "plant_time_s": plant_time_s}
    if evidence is not None:
        req["evidence"] = evidence
    if last_isolation_wall_s is not None:
        req["last_isolation_wall_s"] = last_isolation_wall_s
    try:
        return transport.request(socket_path, req, timeout_s=timeout_s)
    except (OSError, ConnectionError, ValueError) as e:
        return {"approved": False, "pending": False, "token": None,
                "reason": f"approval_authority_unreachable: {e}"}


def approval_socket() -> str | None:
    return os.environ.get("DAAISA_APPROVAL_SOCKET")


# --- scripted operator (experiments) ------------------------------------------

class ScriptedOperator:
    """Stands in for the human operator in experiments ONLY. Anything that
    can reach its socket gets an approval under its policy, so it is never
    a deployment approval authority: serve() refuses to start for a site
    whose manifest does not set authority.allow_scripted_operator = true
    (security review fix), and every decision is logged. policy:
      "approve"            approve immediately
      "delay:<seconds>"    approve, valid only after <seconds> on the
                           manifest's approval_delay_clock: wall-clock
                           seconds from issue ("wall"), or plant seconds
                           after the signer's record of the node's last
                           signed isolation ("plant"); never measured from
                           the plant time the requester claims
      "deny"               refuse every request"""

    def __init__(self, authority: ApprovalAuthority, policy: str = "approve", delay_clock: str = "wall"):
        if delay_clock not in DELAY_CLOCKS:
            raise ValueError(f"approval_delay_clock must be one of {DELAY_CLOCKS}, got {delay_clock!r}")
        if not (policy in ("approve", "deny") or policy.startswith("delay:")):
            raise ValueError(f"unknown operator policy {policy!r}")
        self.authority = authority
        self.policy = policy
        self.delay_clock = delay_clock
        self.log: list[dict] = []
        self._lock = threading.Lock()

    def handle(self, req: dict) -> dict:
        if not isinstance(req, dict) or req.get("op") != "request_approval":
            return {"approved": False, "pending": False, "token": None, "reason": "unknown_op"}
        incident, node = req.get("incident_id"), req.get("node_id")
        if not isinstance(incident, str) or not isinstance(node, str) or not incident or not node:
            return {"approved": False, "pending": False, "token": None, "reason": "malformed_request"}
        if self.policy == "deny":
            out = {"approved": False, "pending": False, "token": None, "reason": "operator_denied"}
        else:
            kw = {}
            if self.policy.startswith("delay:"):
                delay = float(self.policy.split(":", 1)[1])
                if self.delay_clock == "wall":
                    kw["not_before_wall"] = time.time() + delay
                else:
                    kw["min_plant_delay_s"] = delay
            out = {"approved": True, "pending": False, "token": self.authority.issue(incident, node, **kw),
                   "reason": "operator_approved"}
        with self._lock:
            self.log.append({"request": req, "approved": out["approved"], "t_wall": time.time()})
        return out


def serve(operator, socket_path: str, ready: threading.Event | None = None,
          stop: threading.Event | None = None, conn_timeout_s: float = 5.0, mode: int = 0o600) -> None:
    """Serves any handler with handle(req) (ScriptedOperator, or the
    HumanOperator of agents.healing.operator). Connections are served
    concurrently, one thread each with a read timeout, so an idle or
    malformed client cannot stop the server from answering others. The
    socket is created with mode 0600 (bound under umask 0177, so there is
    no window with a wider mode): only the authority's own user can ask;
    a layout with the runners under another user passes mode=0o660 with a
    shared group."""
    if os.path.exists(socket_path):
        os.unlink(socket_path)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o177)
    try:
        server.bind(socket_path)
    finally:
        os.umask(old_umask)
    os.chmod(socket_path, mode)
    server.listen(64)
    server.settimeout(0.2)
    if ready is not None:
        ready.set()

    def _handle(conn: socket.socket) -> None:
        try:
            conn.settimeout(conn_timeout_s)
            req = transport.recv_json(conn)
            if req is not None:
                try:
                    reply = operator.handle(req)
                except Exception as e:
                    reply = {"approved": False, "pending": False, "token": None,
                             "reason": f"operator_error: {type(e).__name__}"}
                transport.send_json(conn, reply)
        except Exception:
            pass                     # timeout, bad frame, client gone: drop this connection only
        finally:
            conn.close()

    try:
        while stop is None or not stop.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                if stop is not None and stop.is_set():
                    break
                continue
            threading.Thread(target=_handle, args=(conn,), daemon=True).start()
    finally:
        server.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("command", choices=["serve"])
    ap.add_argument("--socket-path", required=True)
    ap.add_argument("--pubkey-out", required=True)
    ap.add_argument("--policy", default="approve",
                    help='approve | deny | delay:<seconds> (scripted, experiment sites only) | human '
                         '(the human operator authority, agents.healing.operator)')
    ap.add_argument("--site", default="cosim-ieee13")
    ap.add_argument("--socket-mode", default="0600", type=lambda v: int(v, 8),
                    help="octal mode of the request socket (default 0600, the authority's own user only); "
                         "0660 for a layout whose agent runs as another uid in a shared group. The socket "
                         "is bound under umask 0177 and then set to this mode.")
    ap.add_argument("--decision-socket", default=None, help="--policy human: the operator's decision socket")
    ap.add_argument("--interactive", action="store_true", help="--policy human: prompt on this terminal")
    args = ap.parse_args()
    from agents.core.manifest import load_manifest, set_active_manifest
    manifest = load_manifest(args.site)
    set_active_manifest(manifest)
    if args.policy == "human":
        # one entry point for both authorities: the human one lives in
        # agents/healing/operator.py (pending replies, decision socket)
        from agents.healing import operator as human
        argv = ["serve", "--site", str(manifest.path), "--socket-path", args.socket_path,
                "--pubkey-out", args.pubkey_out]
        if args.decision_socket:
            argv += ["--decision-socket", args.decision_socket]
        if args.interactive:
            argv.append("--interactive")
        return human.main(argv)
    if not manifest.get("authority.allow_scripted_operator", False):
        print(f"refusing: site {manifest.name} does not allow a scripted operator "
              f"(authority.allow_scripted_operator); use the console approval authority", file=sys.stderr)
        return 2
    try:
        clock = check_delay_clock(manifest)
    except ValueError as e:
        print(f"refusing: {e}", file=sys.stderr)
        return 2
    op = ScriptedOperator(ApprovalAuthority(), args.policy, delay_clock=clock)
    op.authority.write_public_key(args.pubkey_out)
    print(f"approval authority ready policy={args.policy} clock={op.delay_clock} socket={args.socket_path}",
          flush=True)
    if args.socket_mode & ~0o660:
        print("refusing: --socket-mode may grant at most owner and group read/write (0660)", file=sys.stderr)
        return 2
    serve(op, args.socket_path, mode=args.socket_mode)
    return 0


if __name__ == "__main__":
    sys.exit(main())
