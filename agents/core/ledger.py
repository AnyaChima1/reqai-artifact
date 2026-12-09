"""The one agent-side CometBFT ledger client (PLAN.md WS5, ADR 0016).

The ledger runs the DAAISA ledger application (`--proxy_app=daaisa`,
coordination/cometbft_daaisa/daaisa_app.go). That application refuses
validator transactions, accepts a write only when it is signed by a writer
key on the chain's allowlist and the key lies inside that writer's scopes,
and never overwrites a key. This module therefore signs every write.

Transaction (JSON, compact, sorted keys; the app accepts this canonical
encoding only, with nothing after it):

    {"key": K, "sig": hex, "value": V, "writer_pubkey": hex}
    {"authority_pubkey": hex, "authority_sig": hex, "key": K, ...}   (co-signed)

V is the value encoding the readers already use (base64 of the JSON value,
padding stripped), so `query()` and every existing reader are unchanged.
The signature is Ed25519 over `signing_message(chain_id, K, V)`:

    b"DAAISA-LEDGER-WRITE-v1" || u32be(len(chain_id)) || chain_id
                              || u32be(len(K)) || K || u32be(len(V)) || V

The chain id binds a write to one chain (no replay onto another ledger
that lists the same writer). The application stores the signer's
provenance under the reserved key `_w.<K>`, readable with
`query_provenance()`.

Identity-bound key spaces (round-3 review, write-once key squatting). A
scope may bind a segment to an identity: `{self}` (the writer's public
key), `{site}` (the site its allowlist entry declares) or `{authority}`
(the public key of a record authority that co-signed this write with
`authority_signing_message`). The app refuses audit, model and policy
scopes that are not bound this way, so:

    audit.<site>.<kind>.<id>                 only that site's audit writers
    model.<authority>.<sha256>               only writes the model authority co-signed
    policy.<authority>.<version>             only writes the policy authority co-signed
    policy.revoked.<authority>.<version>     idem

Readers still check the stored provenance (`expected_writer()`): a record
at one of those keys whose provenance does not name the expected writer or
authority (only possible on a chain created with an older, unbound
allowlist) is reported as squatted, never trusted.

Several RPC endpoints may be given as one comma-separated string (or a
list): reads and writes fail over in order, and `quorum_answers()` asks
every endpoint, for readers that must not trust one node for an absence
(policy revocation, agents/core/policy_hub.py). An address listed twice is
one endpoint, and in a quorum read one node (its status id) and one chain
count once: a majority of the configured endpoints must answer, and an
unreachable endpoint is never counted as agreeing. `verified_query()`
checks a write's signature locally, so a reader need not trust the node
for who wrote a record (the audit reconciliation).

Pinned chain id (post-r10 security review). `verified_query()` and
`verify_provenance()` used to check a signature against the chain id the
queried node reported, so a node could serve a record that a trusted writer
signed for another chain (a reset dev chain, a test chain using the same
key). They now check it against `expected_chain_id()`: env
DAAISA_LEDGER_CHAIN_ID, the manifest's `ledger.chain_id`, or the id
scripts/dev_ledger_keys.py records next to the writer keys. Without a pin
nothing verifies (`chain_unpinned`); an endpoint that reports another id is
not read (`chain_mismatch` when no endpoint reports the pin), and with
several endpoints `verify_provenance()` needs every one that answers to
report it. Writes still sign for the id the node reports: the app refuses
a write for any other chain, so a wrong id fails there, not here.

Writer keys. A write is signed with the key of a writer role (audit, model,
policy, fl, decoy, bench, ...). `role_for_key()` picks the role from the
key's first segment, so callers (audit.py, model_registry, policy_hub,
federation) keep calling `commit(rpc, key, value)` unchanged. The key file
for a role is found, in order, at:

  1. env DAAISA_LEDGER_WRITER_KEY_<ROLE>             (e.g. ..._AUDIT)
  2. manifest `ledger.writer_keys.<role>`            (relative: in the runtime dir)
  3. env DAAISA_LEDGER_WRITER_KEY                    (one key for every role)
  4. env DAAISA_LEDGER_KEY_DIR / <role>.key
  5. <manifest authority.runtime_dir>/ledger/<role>.key

The audit role is keyed per ledger site (`ledger_site()`: the manifest's
audit.ledger_site, else its name) in steps 4 and 5: `audit-<site>.key`, or
the shared `audit.key` only where its `audit.key.site` marker names the
site or the directory holds no per-site audit key at all. A manifest whose
site has no key fails with an error naming the missing file; it is never
given another site's key.

A key file holds the hex Ed25519 seed (the signer's format), must be a
regular file owned by this user with mode 0600, and is never created by
`commit()` (fail closed: a missing key is an error the audit sink retries
and dead-letters). `generate_writer_key()` and `allowlist_entry()` create a
key and its allowlist entry; scripts/dev_ledger_keys.py does both for the
local stack.

Same wire conventions as coordination/cometbft_finality_eval/ledger_client.py
for reads (hex-encoded abci_query data). That file stays in place for the
coordination evaluation tooling, which runs against plain kvstore clusters.
"""
from __future__ import annotations

import base64
import json
import os
import re
import stat
import struct
import threading
import urllib.error
import urllib.request
from pathlib import Path

SIGN_DOMAIN = b"DAAISA-LEDGER-WRITE-v1"
AUTHORITY_DOMAIN = b"DAAISA-LEDGER-AUTHORITY-v1"
ALLOWLIST_VERSION = 1
KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$")
SITE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_LITERAL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
TOKENS = ("{self}", "{site}", "{authority}")
BOUND_NAMESPACES = ("audit", "model", "policy", "decide", "decision")
MAX_RESPONSE_BYTES = 8 << 20
PROVENANCE_PREFIX = "_w."
ROLES = ("audit", "model", "policy", "fl", "decoy", "bench", "decide", "default")

# ABCI result codes of the DAAISA ledger app (daaisa_app.go)
CODES = {0: "ok", 2: "invalid_format", 3: "unauthorized_writer", 4: "bad_signature", 6: "key_exists",
         7: "validator_tx_refused", 8: "reserved_key", 9: "out_of_scope", 10: "duplicate_key_in_block",
         # ledger-path decisions (ADR 0019, daaisa_decide.go)
         11: "decide_refused", 12: "verdict_mismatch", 13: "no_agreement"}


class LedgerAuthError(RuntimeError):
    """No usable writer key for a role (missing, wrong owner or mode)."""


class LedgerRejected(RuntimeError):
    def __init__(self, phase: str, code: int, log: str | None):
        self.phase, self.code, self.log = phase, code, log
        super().__init__(f"commit rejected at {phase} (code={code} {CODES.get(code, '?')}): {log}")


class LedgerSquatted(LedgerRejected):
    """The key exists and its provenance names another writer or authority:
    someone occupied the key this write needed (write-once ledger). Only
    possible on a chain whose allowlist does not bind the namespace."""

    def __init__(self, key: str, provenance: dict | None):
        self.key, self.provenance = key, provenance
        who = (provenance or {}).get("authority_pubkey") or (provenance or {}).get("writer_pubkey")
        super().__init__("check_tx", 6, f"key {key} is occupied by another writer ({str(who)[:16]}...)")


def _endpoint_identity(endpoint: str) -> str:
    """The address an endpoint string names: scheme and host in lower case,
    the default port made explicit, no trailing slash. Two spellings of one
    address are one endpoint (a quorum must not count a node twice)."""
    from urllib.parse import urlsplit
    try:
        u = urlsplit(endpoint)
        host = (u.hostname or "").lower()
        port = u.port or {"http": 80, "https": 443}.get(u.scheme.lower())
        return f"{u.scheme.lower()}://{host}:{port}{u.path.rstrip('/')}"
    except ValueError:
        return endpoint.lower()


def endpoints(rpc) -> list[str]:
    """One or several RPC endpoints: a URL, a comma-separated string, or a
    list. An address given twice (in any spelling) is kept once, in its
    first position."""
    if rpc is None:
        return []
    items = rpc if isinstance(rpc, (list, tuple)) else str(rpc).split(",")
    out, seen = [], set()
    for e in items:
        e = str(e or "").strip().rstrip("/")
        if not e:
            continue
        ident = _endpoint_identity(e)
        if ident in seen:
            continue
        seen.add(ident)
        out.append(e)
    return out


def _rpc_one(endpoint: str, method: str, params: dict, timeout_s: float) -> dict:
    req = urllib.request.Request(
        endpoint,
        data=json.dumps({"jsonrpc": "2.0", "id": 0, "method": method, "params": params}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        body = resp.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise RuntimeError(f"RPC {method}: response larger than {MAX_RESPONSE_BYTES} bytes")
    result = json.loads(body)
    if "error" in result:
        raise RuntimeError(f"RPC {method} failed: {result['error']}")
    return result["result"]


def _rpc(rpc_base, method: str, params: dict, timeout_s: float) -> dict:
    """One call; with several endpoints, the next one is tried when one is
    unreachable (an RPC error answer is returned as it is, not retried)."""
    eps = endpoints(rpc_base)
    if not eps:
        raise RuntimeError("no ledger RPC endpoint")
    last: Exception | None = None
    for ep in eps:
        try:
            return _rpc_one(ep, method, params, timeout_s)
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as e:
            last = e
            continue
    raise last if last is not None else RuntimeError("unreachable")


def encode_value(value_obj) -> str:
    return base64.b64encode(json.dumps(value_obj, sort_keys=True, default=str).encode()).decode().rstrip("=")


def decode_value(encoded: str):
    return json.loads(base64.b64decode(encoded + "=" * (-len(encoded) % 4)))


def sanitize_key(key: str) -> str:
    return key.replace(":", "_").replace("=", "_")


# --- signing ----------------------------------------------------------------

def signing_message(chain_id: str, key: str, value: str) -> bytes:
    out = bytearray(SIGN_DOMAIN)
    for part in (chain_id.encode(), key.encode(), value.encode()):
        out += struct.pack(">I", len(part)) + part
    return bytes(out)


def authority_signing_message(chain_id: str, key: str, value: str, writer_pubkey: str) -> bytes:
    """What a record authority co-signs (daaisa_app.go AuthoritySigningMessage).
    It names the writer, so a co-signature seen in a mempool cannot be
    submitted by another writer."""
    out = bytearray(AUTHORITY_DOMAIN)
    for part in (chain_id.encode(), key.encode(), value.encode(), writer_pubkey.lower().encode()):
        out += struct.pack(">I", len(part)) + part
    return bytes(out)


def _read_private_file(path: Path) -> str:
    """Opens without following a link (O_NOFOLLOW) and checks the opened
    file itself (fstat), so the file checked is the file read."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise
    except OSError as e:          # ELOOP: a symbolic link
        raise LedgerAuthError(f"ledger writer key {path} must be a regular file, not a link ({e})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise LedgerAuthError(f"ledger writer key {path} must be a regular file, not a link")
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise LedgerAuthError(f"ledger writer key {path} must be owned by this user with mode 0600 "
                                  f"(uid {st.st_uid}, mode {oct(st.st_mode & 0o777)})")
        data = os.read(fd, 4096)
    finally:
        os.close(fd)
    return data.decode(errors="replace")


class LedgerWriter:
    """One writer identity: an Ed25519 key that the chain's allowlist names."""

    def __init__(self, private_key, role: str = "default", path: str | None = None):
        self._key = private_key
        self.role, self.path = role, path
        self.pubkey_hex = private_key.public_key().public_bytes_raw().hex()

    @classmethod
    def from_file(cls, path, role: str = "default") -> "LedgerWriter":
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        p = Path(path)
        try:
            text = _read_private_file(p)
        except FileNotFoundError:
            raise LedgerAuthError(f"no ledger writer key for role {role!r} at {p} "
                                  "(scripts/dev_ledger_keys.py creates the local ones)") from None
        try:
            key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(text.strip()))
        except ValueError as e:
            raise LedgerAuthError(f"ledger writer key {p} is not a hex Ed25519 seed: {e}") from None
        return cls(key, role, str(p))

    def sign(self, chain_id: str, key: str, value: str) -> str:
        return self._key.sign(signing_message(chain_id, key, value)).hex()


def generate_writer_key(path) -> str:
    """Creates a writer key file (mode 0600, refuses to overwrite) and
    returns its public key in hex, for an allowlist entry."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = Ed25519PrivateKey.generate()
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key.private_bytes_raw().hex())
    return key.public_key().public_bytes_raw().hex()


def public_key_of(path) -> str:
    return LedgerWriter.from_file(path).pubkey_hex


def check_scope(scope: str, site: str | None = None) -> None:
    """The Go app's allowlist rule for one scope (daaisa_app.go checkScope);
    raises ValueError. Refused: a first segment that is a wildcard or a
    token (the whole key space), a first-segment prefix that covers a bound
    namespace, malformed segments, and audit, model or policy scopes whose
    identity segment is not bound to the writer."""
    if not scope or scope.startswith("_"):
        raise ValueError(f"scope {scope!r} not allowed")
    segs = scope.split(".")
    for i, seg in enumerate(segs):
        if seg == ">":
            if i != len(segs) - 1:
                raise ValueError(f"'>' only as the last token in {scope!r}")
        elif seg in TOKENS:
            if seg == "{site}" and not site:
                raise ValueError(f"scope {scope!r} uses {{site}} but the writer declares no site")
        elif seg == "*":
            pass
        elif seg.endswith("*"):
            if not _LITERAL_RE.match(seg[:-1]):
                raise ValueError(f"segment {seg!r} in {scope!r} is not a literal prefix")
        elif not _LITERAL_RE.match(seg):
            raise ValueError(f"segment {seg!r} in {scope!r} is not a literal")
    first = segs[0]
    if first in ("*", ">") or first in TOKENS:
        raise ValueError(f"scope {scope!r} starts with a wildcard (whole key space)")
    if first.endswith("*"):
        prefix = first[:-1]
        if len(prefix) < 3:
            raise ValueError(f"scope {scope!r}: a first-segment prefix needs at least 3 characters")
        if any(ns.startswith(prefix) for ns in BOUND_NAMESPACES):
            raise ValueError(f"scope {scope!r} covers a bound namespace without binding an identity")
        return
    if first == "audit":
        if len(segs) < 3 or not (segs[1] in ("{site}", "{self}") or (site and segs[1] == site)):
            raise ValueError(f"audit scope {scope!r} must be audit.{{site}}.<...> or audit.{{self}}.<...>")
    elif first == "model":
        if len(segs) < 3 or segs[1] not in ("{self}", "{authority}"):
            raise ValueError(f"model scope {scope!r} must be model.{{authority}}.<...> or model.{{self}}.<...>")
    elif first == "policy":
        ok = len(segs) >= 3 and segs[1] in ("{self}", "{authority}")
        ok = ok or (len(segs) >= 4 and segs[1] == "revoked" and segs[2] in ("{self}", "{authority}"))
        if not ok:
            raise ValueError(f"policy scope {scope!r} must be policy.{{authority}}.<...> or "
                             "policy.revoked.{authority}.<...>")
    elif first == "decision":
        # ADR 0019: only the ledger app writes a decision record
        raise ValueError(f"scope {scope!r}: the decision namespace is written by the ledger app only")
    elif first == "decide":
        if segs != ["decide", "{site}", ">"]:
            raise ValueError(f"decide scope {scope!r} must be decide.{{site}}.>")


def allowlist_entry(name: str, pubkey_hex: str, scopes: list[str], site: str | None = None) -> dict:
    """One writer for the allowlist. Scope patterns are dot-separated:
    `*` matches one segment, `abc*` one segment starting with abc, a final
    `>` one or more remaining segments, and `{self}`, `{site}`,
    `{authority}` the writer's identities (module docstring). `site` is the
    site the entry declares (needed for `{site}`). Raises ValueError for a
    scope the ledger app would refuse."""
    if len(bytes.fromhex(pubkey_hex)) != 32:
        raise ValueError("pubkey must be 32 bytes hex")
    if not scopes:
        raise ValueError("a writer needs at least one scope")
    if site is not None and not SITE_RE.match(site):
        raise ValueError(f"site {site!r} must match [A-Za-z0-9][A-Za-z0-9_-]{{0,63}}")
    for s in scopes:
        check_scope(s, site)
    entry = {"name": name, "pubkey": pubkey_hex.lower(), "scopes": list(scopes)}
    if site:
        entry["site"] = site
    return entry


def validate_allowlist(allowlist: dict) -> dict:
    """The Go app's InitChain checks (ParseDAAISAAllowlist), client-side."""
    if allowlist.get("version") != ALLOWLIST_VERSION:
        raise ValueError(f"allowlist version {allowlist.get('version')}, want {ALLOWLIST_VERSION}")
    seen = set()
    for w in allowlist.get("writers", []):
        pk = str(w.get("pubkey", "")).lower()
        if pk in seen:
            raise ValueError(f"writer {w.get('name')!r}: pubkey listed twice")
        seen.add(pk)
        allowlist_entry(w.get("name") or "", pk, w.get("scopes") or [], w.get("site"))
        if not w.get("name"):
            raise ValueError("a writer needs a name")
    return allowlist


def make_allowlist(entries: list[dict]) -> dict:
    return validate_allowlist({"version": ALLOWLIST_VERSION, "writers": list(entries)})


def site_segment(site: str) -> str:
    """A site name as one key segment ({site} in a scope must equal it)."""
    seg = re.sub(r"[^A-Za-z0-9_-]", "-", str(site))[:64]
    return seg if seg and seg[0].isalnum() else ("s" + seg)[:64]


def default_scopes(role: str, site: str) -> list[str]:
    """The scopes a site's writer of each role gets. Audit needs the entry
    to declare the site (allowlist_entry(..., site=site_segment(site)));
    model and policy writers write only records their authority co-signed;
    `role_entry()` builds a whole entry."""
    return {
        "audit": ["audit.{site}.>"],
        "model": ["model.{authority}.*"],
        "policy": ["policy.{authority}.*", "policy.revoked.{authority}.*"],
        "fl": [f"fl.*.*.{site}", f"fl.*.*.aggregate.{site}", f"fl.*.*.snapshot.{site}", "req12fed*"],
        "decoy": [f"decoy.{site}.>"],
        "bench": ["e6.>", "bench.>"],
        # ADR 0019: the site signer's decision requests
        "decide": ["decide.{site}.>"],
    }.get(role, [f"{role}.>"])


def role_entry(name: str, pubkey_hex: str, role: str, site: str) -> dict:
    """allowlist_entry with default_scopes(role, site), declaring the site."""
    return allowlist_entry(name, pubkey_hex, default_scopes(role, site), site=site_segment(site))


def scope_matches(pattern: str, key: str, *, self_pubkey: str | None = None, site: str | None = None,
                  authority: str | None = None) -> bool:
    """The Go app's matcher (daaisa_app.go scopeMatchesFor), for client-side
    checks. A token whose identity is not given matches nothing."""
    ids = {"{self}": (self_pubkey or "").lower(), "{site}": site or "", "{authority}": (authority or "").lower()}
    pt, kt = pattern.split("."), key.split(".")
    for i, p in enumerate(pt):
        if p == ">":
            return i == len(pt) - 1 and len(kt) > i
        if i >= len(kt):
            return False
        if p in ids:
            if not ids[p] or kt[i] != ids[p]:
                return False
            continue
        if p == "*":
            continue
        if p.endswith("*"):
            if not kt[i].startswith(p[:-1]):
                return False
        elif p != kt[i]:
            return False
    return len(pt) == len(kt)


# --- writer key resolution ----------------------------------------------------

def role_for_key(key: str) -> str:
    first = key.split(".", 1)[0]
    if first in ROLES:
        return first
    if first.startswith("req12fed"):
        return "fl"
    if first.startswith("decoy"):
        return "decoy"
    return "default"


# roles whose dev key is per site: <role>-<site>.key next to <role>.key
SITE_KEYED_ROLES = ("audit", "decide")
# names the one site a shared <role>.key belongs to (scripts/dev_ledger_keys.py)
SHARED_KEY_SITE_SUFFIX = ".site"


def ledger_site(manifest) -> str:
    """The site whose ledger identity a manifest writes under: its
    `audit.ledger_site` when declared, else its own name. A derived or test
    manifest (agents/full_stack_integration_test.py's cosim-ieee13-fullstack)
    keeps its parent site's identity this way, so its audit records go to
    `audit.<parent>.>` with the parent's audit writer, and no second writer
    has to be added to the chain's allowlist for it."""
    value = manifest.get("audit.ledger_site")
    if value is None:
        return manifest.name
    if not isinstance(value, str) or not value or site_segment(value) != value:
        raise ValueError(f"site manifest {manifest.name!r}: audit.ledger_site must be a site name, got {value!r}")
    return value


def _shared_key_site(path: Path) -> str | None:
    """The site a shared key file declares in its `<key>.site` marker, None
    when there is no marker."""
    try:
        return Path(str(path) + SHARED_KEY_SITE_SUFFIX).read_text().strip() or None
    except OSError:
        return None


def _site_key_path(role: str, base: Path, manifest) -> Path:
    """A site-keyed role's key in a key directory. `<role>-<site>.key` when it
    exists. The shared `<role>.key` only when it belongs to this site: its
    `.site` marker names the site, or the directory holds no per-site key of
    the role and no marker (a single-site key directory, as on a cloud host).
    Otherwise the per-site path is returned although it does not exist, so
    load_writer() fails naming it: a manifest is never silently given another
    site's audit key (a derived manifest used to fall back to the shared key
    of another site, and every record was refused out of scope)."""
    site = site_segment(ledger_site(manifest))
    per_site = base / f"{role}-{site}.key"
    if os.path.lexists(per_site):
        return per_site
    shared = base / f"{role}.key"
    owner = _shared_key_site(shared)
    if owner is not None:
        return shared if site_segment(owner) == site else per_site
    try:
        others = any(base.glob(f"{role}-*.key"))
    except OSError:
        others = False
    return per_site if others else shared


def writer_key_path(role: str, manifest=None) -> Path:
    """Key file of a role (module docstring). For the audit role, steps 4
    and 5 look for the key of the manifest's ledger site (ledger_site()):
    `<role>-<site>.key`, or the shared `<role>.key` only where it is known to
    be that site's (_site_key_path)."""
    env = os.environ.get(f"DAAISA_LEDGER_WRITER_KEY_{role.upper()}")
    if env:
        return Path(env)
    if manifest is None:
        from agents.core.manifest import active_manifest
        try:
            manifest = active_manifest()
        except Exception:
            manifest = None
    if manifest is not None:
        declared = manifest.get(f"ledger.writer_keys.{role}")
        if declared:
            p = Path(os.path.expanduser(str(declared)))
            if p.is_absolute():
                return p
            from agents.core.manifest import private_runtime_dir
            return private_runtime_dir(manifest) / p
    env = os.environ.get("DAAISA_LEDGER_WRITER_KEY")
    if env:
        return Path(env)
    key_dir = os.environ.get("DAAISA_LEDGER_KEY_DIR")
    if key_dir:
        base = Path(key_dir)
    elif manifest is None:
        base = Path(os.path.expanduser("~/.daaisa/run")) / "ledger"
    else:
        from agents.core.manifest import private_runtime_dir
        base = private_runtime_dir(manifest) / "ledger"
    if role in SITE_KEYED_ROLES and manifest is not None:
        return _site_key_path(role, base, manifest)
    return base / f"{role}.key"


_writers: dict[tuple[str, str], LedgerWriter] = {}
_writers_lock = threading.Lock()


def load_writer(role: str, manifest=None) -> LedgerWriter:
    """The writer for a role, cached per (role, path)."""
    path = writer_key_path(role, manifest)
    if role in SITE_KEYED_ROLES and manifest is not None:
        owner = _shared_key_site(path)
        site = ledger_site(manifest)
        if owner is not None and site_segment(owner) != site_segment(site):
            # a declared key (ledger.writer_keys.audit or an env path) that the
            # key directory records as another site's: every write would be
            # refused out of scope, so refuse here, naming both
            raise LedgerAuthError(f"{role} writer key {path} belongs to site {owner!r} ({path}{SHARED_KEY_SITE_SUFFIX}), "
                                  f"not to ledger site {site!r} of manifest {manifest.name!r}")
    with _writers_lock:
        w = _writers.get((role, str(path)))
        if w is None:
            try:
                w = LedgerWriter.from_file(path, role)
            except LedgerAuthError as e:
                if role in SITE_KEYED_ROLES and manifest is not None and not os.path.lexists(path):
                    site = ledger_site(manifest)
                    raise LedgerAuthError(
                        f"no {role} writer key for ledger site {site!r} (manifest {manifest.name!r}) at {path}; "
                        f"no other site's key is used in its place. Create it with "
                        f"`agents/.venv/bin/python scripts/dev_ledger_keys.py` with {site!r} in --sites (then reset the dev "
                        f"chain so its allowlist names it), or set audit.ledger_site to a site that has one") from e
                raise
            _writers[(role, str(path))] = w
        return w


def reset_writers() -> None:
    """Test hook."""
    with _writers_lock:
        _writers.clear()
        _chain_ids.clear()


# --- RPC ------------------------------------------------------------------------

_chain_ids: dict[str, str] = {}
_chain_lock = threading.Lock()


def chain_id(rpc_base, timeout_s: float = 5.0) -> str:
    """The chain id the RPC endpoint serves, cached per endpoint string.
    `invalidate_chain_id()` drops it (a reset chain gets a new id)."""
    k = ",".join(endpoints(rpc_base))
    with _chain_lock:
        cid = _chain_ids.get(k)
    if cid is None:
        cid = _rpc(rpc_base, "status", {}, timeout_s)["node_info"]["network"]
        with _chain_lock:
            _chain_ids[k] = cid
    return cid


def invalidate_chain_id(rpc_base) -> None:
    with _chain_lock:
        _chain_ids.pop(",".join(endpoints(rpc_base)), None)


# --- the pinned chain id (post-r10 security review) -------------------------------

CHAIN_PIN_FILE = "chain_id"
CHAIN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,49}$")


def chain_pin_path(manifest=None) -> Path:
    """Where the recorded chain id lives: next to the writer keys
    (DAAISA_LEDGER_KEY_DIR, else <authority.runtime_dir>/ledger), where
    scripts/dev_ledger_keys.py records it."""
    key_dir = os.environ.get("DAAISA_LEDGER_KEY_DIR")
    if key_dir:
        return Path(key_dir) / CHAIN_PIN_FILE
    if manifest is None:
        from agents.core.manifest import active_manifest
        try:
            manifest = active_manifest()
        except Exception:
            manifest = None
    if manifest is None:
        return Path(os.path.expanduser("~/.daaisa/run")) / "ledger" / CHAIN_PIN_FILE
    from agents.core.manifest import private_runtime_dir
    return private_runtime_dir(manifest) / "ledger" / CHAIN_PIN_FILE


def write_chain_pin(chain: str, path=None, manifest=None) -> Path:
    """Records the expected chain id (0600, owner only)."""
    if not CHAIN_ID_RE.match(chain or ""):
        raise ValueError(f"not a chain id: {chain!r}")
    p = Path(path) if path is not None else chain_pin_path(manifest)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = p.with_name(f".{p.name}.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(chain + "\n")
    os.replace(tmp, p)
    return p


def _read_chain_pin(path: Path) -> str | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_uid not in (os.getuid(), 0) or st.st_mode & 0o022:
        raise LedgerAuthError(f"chain id pin {path} must be a regular file owned by this user (or root), "
                              f"not writable by group or others")
    value = path.read_text().strip()
    if not CHAIN_ID_RE.match(value):
        raise LedgerAuthError(f"chain id pin {path} holds no chain id")
    return value


def expected_chain_id(manifest=None) -> str | None:
    """The chain id a reader accepts signatures for, or None when none is
    pinned. In order: env DAAISA_LEDGER_CHAIN_ID, the manifest's
    `ledger.chain_id`, the file chain_pin_path() (recorded by
    scripts/dev_ledger_keys.py from the genesis file or the dev node when
    the keys are made). Never the chain id a queried node reports: a node
    that serves a record signed for another chain the same writer writes to
    would otherwise have it verify (cross-chain replay)."""
    env = os.environ.get("DAAISA_LEDGER_CHAIN_ID")
    if env:
        return env.strip()
    if manifest is None:
        from agents.core.manifest import active_manifest
        try:
            manifest = active_manifest()
        except Exception:
            manifest = None
    if manifest is not None:
        declared = manifest.get("ledger.chain_id")
        if declared:
            return str(declared)
    return _read_chain_pin(chain_pin_path(manifest))


def _endpoint_chain_problem(ep: str, pinned: str, timeout_s: float) -> str | None:
    """None when the endpoint reports the pinned chain id; else why not.
    The cached id is dropped and read again once before a mismatch counts."""
    for attempt in (0, 1):
        try:
            cid = chain_id(ep, timeout_s)
        except (urllib.error.URLError, OSError, TimeoutError, ValueError, KeyError, RuntimeError) as e:
            return f"unreachable: {type(e).__name__}: {e}"
        if cid == pinned:
            return None
        invalidate_chain_id(ep)
    return f"chain_mismatch: {cid!r}, pinned {pinned!r}"


def _private_key_hex(private_key) -> str:
    return private_key.public_key().public_bytes_raw().hex()


def build_tx(writer: LedgerWriter, chain: str, key: str, value_obj, authority=None, *,
             raw_value: str | None = None) -> bytes:
    """The canonical envelope. `authority` (an Ed25519 private key) co-signs
    the write, which opens `{authority}` scopes for that authority's keys.
    `raw_value` is signed and stored as it is, in place of the encoding of
    value_obj (a decision request, which the ledger app parses, ADR 0019)."""
    key = sanitize_key(key)
    if not KEY_RE.match(key):
        raise ValueError(f"ledger key {key!r} has characters outside [A-Za-z0-9._-] or is too long")
    value = raw_value if raw_value is not None else encode_value(value_obj)
    env = {"key": key, "value": value, "writer_pubkey": writer.pubkey_hex, "sig": writer.sign(chain, key, value)}
    if authority is not None:
        env["authority_pubkey"] = _private_key_hex(authority)
        env["authority_sig"] = authority.sign(authority_signing_message(chain, key, value, writer.pubkey_hex)).hex()
    return json.dumps(env, sort_keys=True, separators=(",", ":")).encode()


def commit(rpc_base, key: str, value_obj, timeout_s: float = 10.0, *, role: str | None = None,
           writer: LedgerWriter | None = None, authority=None) -> dict:
    """Signs and commits one write; blocks until it is in a committed block.
    Never call this on the reflex path; the audit sink calls it from its own
    worker. The writer is `writer`, else the key file of `role`, else of
    role_for_key(key); `authority` co-signs (policy and model records).
    A refusal for a bad signature drops the cached chain id and retries once
    (a reset dev chain has a new id). Raises LedgerSquatted when the key is
    occupied by another writer or authority, LedgerRejected otherwise."""
    if writer is None:
        writer = load_writer(role or role_for_key(sanitize_key(key)))
    for attempt in (0, 1):
        tx = build_tx(writer, chain_id(rpc_base), key, value_obj, authority=authority)
        try:
            result = _rpc(rpc_base, "broadcast_tx_commit", {"tx": base64.b64encode(tx).decode()}, timeout_s)
        except RuntimeError as e:
            # the same signed bytes are still in the node's mempool cache (a retry
            # after a timeout): the write may already be committed
            if "already exists in cache" in str(e):
                done = _already_committed(rpc_base, tx, writer, authority)
                if done:
                    return done
            raise
        bad_sig = False
        for phase in ("check_tx", "tx_result"):
            code = (result.get(phase) or {}).get("code", 0)
            if code == 0:
                continue
            if code == 6:      # key exists: idempotent if it is this exact write
                done = _already_committed(rpc_base, tx, writer, authority)
                if done:
                    return done
                prov = _provenance_quiet(rpc_base, json.loads(tx)["key"])
                if prov is not None and not _same_identity(prov, writer, authority):
                    raise LedgerSquatted(json.loads(tx)["key"], prov)
            if code == 4 and attempt == 0:
                bad_sig = True
                break
            raise LedgerRejected(phase, code, result[phase].get("log"))
        if bad_sig:
            invalidate_chain_id(rpc_base)
            continue
        return {"height": int(result["height"]), "hash": result["hash"]}
    raise LedgerRejected("check_tx", 4, "bad signature after refreshing the chain id")


def _same_identity(prov: dict, writer: LedgerWriter, authority=None) -> bool:
    if authority is not None:
        return str(prov.get("authority_pubkey", "")).lower() == _private_key_hex(authority)
    return str(prov.get("writer_pubkey", "")).lower() == writer.pubkey_hex


def _provenance_quiet(rpc_base, key: str) -> dict | None:
    try:
        return query_provenance(rpc_base, key)
    except Exception:
        return None


def _already_committed(rpc_base, tx: bytes, writer: LedgerWriter, authority=None) -> dict | None:
    """A retry of a write that did commit (the first attempt timed out at
    the client) succeeds instead of being reported as a failure: same key,
    same value, same writer (and authority)."""
    env = json.loads(tx)
    try:
        stored = query_raw(rpc_base, env["key"])
        prov = query_provenance(rpc_base, env["key"])
    except Exception:
        return None
    if stored == env["value"] and prov and prov.get("writer_pubkey") == writer.pubkey_hex and \
            (authority is None or _same_identity(prov, writer, authority)):
        return {"height": int(prov.get("height", 0)), "hash": None, "already_committed": True}
    return None


def _abci_query(rpc_base: str, data: bytes, timeout_s: float, path: str | None = None):
    params = {"data": data.hex()}
    if path:
        params["path"] = path
    result = _rpc(rpc_base, "abci_query", params, timeout_s)
    value_b64 = (result.get("response") or {}).get("value")
    return base64.b64decode(value_b64).decode() if value_b64 else None


def query(rpc_base: str, key: str, timeout_s: float = 5.0):
    """The committed value for key, or None if absent."""
    inner = _abci_query(rpc_base, sanitize_key(key).encode(), timeout_s)
    return decode_value(inner) if inner else None


def query_raw(rpc_base: str, key: str, timeout_s: float = 5.0) -> str | None:
    """The stored value string (the signed encoding) for key."""
    return _abci_query(rpc_base, sanitize_key(key).encode(), timeout_s)


def query_provenance(rpc_base: str, key: str, timeout_s: float = 5.0) -> dict | None:
    """{"writer", "writer_pubkey", "sig", "height"} for a committed key."""
    inner = _abci_query(rpc_base, (PROVENANCE_PREFIX + sanitize_key(key)).encode(), timeout_s)
    return json.loads(inner) if inner else None


def expected_writer(prov: dict | None, *, writer_pubkeys=None, authority_pubkey: str | None = None) -> str | None:
    """Checks a key's stored provenance against who should have written it.
    None when it matches; "absent" without provenance; "squatted" when the
    key is held by someone else. `authority_pubkey`: the record authority
    must have co-signed the write (or written it itself); `writer_pubkeys`:
    the writer must be one of them."""
    if not prov:
        return "absent"
    if authority_pubkey is not None:
        a = authority_pubkey.lower()
        if str(prov.get("authority_pubkey", "")).lower() != a and str(prov.get("writer_pubkey", "")).lower() != a:
            return "squatted"
    if writer_pubkeys is not None and str(prov.get("writer_pubkey", "")).lower() not in \
            {str(p).lower() for p in writer_pubkeys}:
        return "squatted"
    return None


def verify_provenance(rpc_base, key: str, trusted_pubkeys: set[str], timeout_s: float = 5.0, *,
                      chain: str | None = None) -> dict | None:
    """Re-checks a committed write's signature locally (a reader need not
    trust the node it queries for this). Returns the provenance record when
    the writer is in `trusted_pubkeys` and its signature verifies over the
    stored value for the pinned chain id; otherwise None. `trusted_pubkeys`
    is required: a signature by a key nobody trusts proves nothing (round-3
    review). The chain id is `chain` when the caller knows it (authz_probe,
    which wrote the record itself), else expected_chain_id(): never the id
    the node reports (post-r10 review). No pin, or a reachable endpoint
    that reports another chain, gives None."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not trusted_pubkeys:
        raise ValueError("verify_provenance needs the set of trusted writer public keys (the allowlist "
                         "entries the reader expects)")
    pinned = chain or expected_chain_id()
    if not pinned:
        return None
    # reads fail over across the endpoints, so every one that answers must
    # serve the pinned chain
    problems = [_endpoint_chain_problem(ep, pinned, timeout_s) for ep in endpoints(rpc_base)]
    if any(p and p.startswith("chain_mismatch") for p in problems) or all(problems):
        return None
    trusted = {str(p).lower() for p in trusted_pubkeys}
    k = sanitize_key(key)
    prov, value = query_provenance(rpc_base, k, timeout_s), query_raw(rpc_base, k, timeout_s)
    if not prov or value is None:
        return None
    if str(prov.get("writer_pubkey", "")).lower() not in trusted:
        return None
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(prov["writer_pubkey"])).verify(
            bytes.fromhex(prov["sig"]), signing_message(pinned, k, value))
        return prov
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return None


def node_identity(endpoint: str, timeout_s: float = 5.0) -> tuple[str, str]:
    """(chain id, node id) an endpoint reports in its status. A node that
    reports no id is identified by its address."""
    status = _rpc_one(endpoint, "status", {}, timeout_s)
    info = status.get("node_info") or {}
    network = info.get("network")
    if not isinstance(network, str) or not network:
        raise RuntimeError("status names no chain id")
    node = info.get("id")
    return network, (str(node).lower() if isinstance(node, str) and node else "addr:" + _endpoint_identity(endpoint))


def quorum_answers(rpc_base, fn, *args, **kwargs) -> tuple[list, list[str], int]:
    """Calls fn(endpoint, *args) on every configured endpoint. Returns
    (answers, errors, quorum): the answers that count, why the others do
    not, and the number of answers a reader needs before it may conclude an
    absence: a majority of the configured endpoints, never of the ones that
    responded. An endpoint that is unreachable, fails, reports a node
    another endpoint already answered for, or serves another chain than
    the pinned one (expected_chain_id; without a pin, the one most
    answering endpoints serve), gives no answer (it is in `errors`); it is
    never counted as agreeing. With one endpoint the
    reader relies on that node (ADR 0016, reader trust)."""
    answers, _, errors, quorum = quorum_answers_detail(rpc_base, fn, *args, **kwargs)
    return answers, errors, quorum


def quorum_answers_detail(rpc_base, fn, *args, **kwargs) -> tuple[list, list, list[str], int]:
    """quorum_answers() plus the answers that were received but do not
    count (`excluded`: a duplicate node or another chain). A reader may
    still act on an excluded answer that proves something by its own
    signature (a signed revocation), never on one that claims an absence."""
    eps = endpoints(rpc_base)
    got, errors = [], []
    for ep in eps:
        try:
            ident = node_identity(ep)
            got.append((ep, ident, fn(ep, *args, **kwargs)))
        except Exception as e:
            errors.append(f"{ep}: {type(e).__name__}: {e}")
    # The chain that counts is the pinned one (expected_chain_id) when a pin
    # is configured, so endpoints that are mostly on another chain cannot
    # assert an absence. Without a pin (a development set-up with no
    # recorded chain) it is the chain most answering endpoints serve; a tie
    # cannot reach a majority of the configured endpoints, so which tied
    # chain is picked does not matter. An unreadable pin raises
    # LedgerAuthError (fail closed).
    chain = expected_chain_id()
    if chain is None:
        chains: dict[str, int] = {}
        for _, (network, _), _ in got:
            chains[network] = chains.get(network, 0) + 1
        chain = max(chains, key=lambda c: chains[c]) if chains else None
    answers, excluded, nodes = [], [], set()
    for ep, (network, node), answer in got:
        if network != chain:
            errors.append(f"{ep}: serves chain {network!r}, not {chain!r}")
            excluded.append(answer)
        elif node in nodes:
            errors.append(f"{ep}: node {node[:16]} already answered through another endpoint")
            excluded.append(answer)
        else:
            nodes.add(node)
            answers.append(answer)
    return answers, excluded, errors, len(eps) // 2 + 1


def verified_query(rpc_base, key: str, trusted_pubkeys, timeout_s: float = 5.0, *,
                   chain: str | None = None) -> tuple[object, str | None]:
    """(value, None) when the key holds a write by one of `trusted_pubkeys`
    whose signature verifies locally over the stored value for the pinned
    chain id; else (None, reason): "absent" (no value), "squatted" (another
    writer holds the key), "unverified" (no provenance, or the signature
    does not verify), "malformed" (the value does not decode),
    "chain_unpinned" (no expected chain id is configured, so nothing can be
    verified), "chain_mismatch" (every endpoint that answered serves another
    chain). Value and provenance are read from the same endpoint, the first
    that answers and reports the pinned chain id; an endpoint on another
    chain is skipped. The signature is checked against the pinned id
    (`chain`, else expected_chain_id()), never against the id the node
    reports (post-r10 review: a node could otherwise serve a record the
    same writer signed for another chain). Raises when no endpoint answers.
    Unlike query(), a reader can count the result as written by the
    expected writer without trusting the node."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    trusted = {str(p).lower() for p in (trusted_pubkeys or ()) if p}
    if not trusted:
        raise ValueError("verified_query needs the trusted writer public keys")
    k = sanitize_key(key)
    eps = endpoints(rpc_base)
    if not eps:
        raise RuntimeError("no ledger RPC endpoint")
    pinned = chain or expected_chain_id()
    if not pinned:
        return None, "chain_unpinned"
    last: Exception | None = None
    mismatched = False
    for ep in eps:
        problem = _endpoint_chain_problem(ep, pinned, timeout_s)
        if problem is not None:
            if problem.startswith("chain_mismatch"):
                mismatched = True
            else:
                last = RuntimeError(f"{ep}: {problem}")
            continue
        try:
            raw = _abci_query(ep, k.encode(), timeout_s)
            prov = json.loads(_abci_query(ep, (PROVENANCE_PREFIX + k).encode(), timeout_s) or "null") \
                if raw is not None else None
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as e:
            last = e
            continue
        if raw is None:
            return None, "absent"
        if not isinstance(prov, dict) or not prov:
            return None, "unverified"
        if str(prov.get("writer_pubkey", "")).lower() not in trusted:
            return None, "squatted"
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(prov["writer_pubkey"])).verify(
                bytes.fromhex(prov["sig"]), signing_message(pinned, k, raw))
        except (InvalidSignature, ValueError, KeyError, TypeError):
            return None, "unverified"
        try:
            return decode_value(raw), None
        except ValueError:
            return None, "malformed"
    if mismatched:
        return None, "chain_mismatch"
    raise last if last is not None else RuntimeError("unreachable")


def query_allowlist(rpc_base: str, timeout_s: float = 5.0) -> dict | None:
    inner = _abci_query(rpc_base, b"", timeout_s, path="/daaisa/allowlist")
    return json.loads(inner) if inner else None


def latest_height(rpc_base: str, timeout_s: float = 5.0) -> int:
    return int(_rpc(rpc_base, "status", {}, timeout_s)["sync_info"]["latest_block_height"])


# --- authorization probe (ADR 0016; pytest live test and E6 step "authz") -----

def broadcast_raw(rpc_base: str, tx: bytes, timeout_s: float = 10.0) -> dict:
    """Sends tx bytes as they are; returns {"check_tx": code, "tx_result": code|None, "log": str}."""
    result = _rpc(rpc_base, "broadcast_tx_commit", {"tx": base64.b64encode(tx).decode()}, timeout_s)
    ct, tr = result.get("check_tx") or {}, result.get("tx_result") or {}
    return {"check_tx": int(ct.get("code", 0)), "tx_result": int(tr["code"]) if "code" in tr else None,
            "log": ct.get("log") or tr.get("log") or "", "height": int(result.get("height") or 0)}


def authz_probe(rpc_base: str, writer: LedgerWriter, own_key: str, foreign_key: str,
                timeout_s: float = 30.0) -> dict:
    """Checks on a live ledger that the DAAISA app's rules hold: a validator
    transaction, an unsigned write, a forged signature, an unlisted writer,
    an overwrite and a write outside the writer's scopes are each refused
    with their code, and a valid write commits. `own_key` must be a fresh
    key inside `writer`'s scopes, `foreign_key` one outside them. Returns
    {"checks": {name: {"code", "expected", "pass"}}, "all_pass": bool}."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import secrets
    chain = chain_id(rpc_base)
    nonce = secrets.token_hex(4)
    checks: dict[str, dict] = {}

    def code_of(r: dict) -> int:
        return r["check_tx"] or (r["tx_result"] or 0)

    def run(name: str, tx: bytes, expected: int) -> None:
        try:
            c = code_of(broadcast_raw(rpc_base, tx, timeout_s))
        except Exception as e:     # an RPC error is not the app's refusal
            checks[name] = {"code": None, "expected": expected, "pass": False, "error": str(e)[:200]}
            return
        checks[name] = {"code": c, "expected": expected, "pass": c == expected}

    pk = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    run("validator_tx", f"val=ed25519!{base64.b64encode(pk).decode()}!10".encode(), 7)
    run("unsigned_kv", f"{own_key}.unsigned{nonce}={encode_value({'probe': 1})}".encode(), 2)
    forged = json.loads(build_tx(writer, chain, own_key + f".forged{nonce}", {"probe": 1}))
    forged["sig"] = ("00" if forged["sig"][:2] != "00" else "01") + forged["sig"][2:]
    run("bad_signature", json.dumps(forged, sort_keys=True, separators=(",", ":")).encode(), 4)
    stranger = LedgerWriter(Ed25519PrivateKey.generate(), "probe")
    run("unlisted_writer", build_tx(stranger, chain, own_key + f".stranger{nonce}", {"probe": 1}), 3)
    run("valid_write", build_tx(writer, chain, own_key, {"probe": "first", "nonce": nonce}), 0)
    run("overwrite", build_tx(writer, chain, own_key, {"probe": "second", "nonce": nonce}), 6)
    run("out_of_scope", build_tx(writer, chain, foreign_key, {"probe": 1}), 9)
    stored = query(rpc_base, own_key)
    checks["value_unchanged"] = {"code": None, "expected": None,
                                 "pass": stored == {"probe": "first", "nonce": nonce}}
    checks["provenance_verifies"] = {"code": None, "expected": None,
                                     "pass": verify_provenance(rpc_base, own_key, {writer.pubkey_hex},
                                                               chain=chain) is not None}
    # the canonical-encoding rule: the valid write's bytes with a trailing
    # byte (one write, one transaction) are refused
    run("trailing_bytes", build_tx(writer, chain, own_key + f".trail{nonce}", {"probe": 1}) + b" ", 2)
    return {"checks": checks, "all_pass": all(c["pass"] for c in checks.values()), "chain_id": chain}
