"""One governance client for every caller (PLAN.md WS2, ADR 0010, ADR 0017).

Replaces the separate PolicyClient instances that agents/graph.py,
heal_graph.py, plant_session.py, reintegrate_cli.py and the signer each
built with their own timeouts and input shapes
(docs/harmonization-audit-2026-10.md section C).

Policy version. `governance/policies/policy.rego` declares
`policy_version := "<hex>"`, where <hex> is the sha256 of the policy text
with that one line blanked (`compute_policy_version`). Because the version
is a rule inside the same package as `allow`/`escalate`, one decision query
returns the verdict and the version together from one replica and one
policy snapshot.

The version alone is only a content hash: anyone can compute it, so it
says which text runs, not that the text is legitimate (round-3 review).
ADR 0017 adds three things on top of it:
- the OPA API is authenticated (`--authentication=token
  --authorization=basic`, governance/system/authz.rego): a reader token may
  only ask for decisions and list policies, only the policy installer's
  writer token may change policy. Tokens are read from 0600 files declared
  in the manifest (`governance.read_token_file`, `write_token_file`);
- the live version covers every module that can contribute rules to
  `data.grid.governance` (`live_policy_state`): a second module in the
  package, or one in a parent or child package, makes the live version
  unavailable unless the manifest declares the full module list
  (`governance.policy_modules`), so an added module that grants `allow`
  cannot hide behind an unchanged version string;
- dispatch accepts only versions that the policy authority signed and
  registered on the ledger (agents/core/policy_hub.py).

Signed bundles (round-3 review, finding 5). On the OPA REST path the
verdict comes from one request and the live module set from another
(GET /v1/policies), so a holder of the writer token could add a module for
one decision and remove it before the second read. With
`governance.policy_source = "signed_bundle"` OPA loads the policy only as a
bundle it verifies with --verification-key at start-up (ES256, signed by
the policy authority, `build_signed_bundle`): OPA refuses every write under
the bundle's roots, the authorization policy (inside the same signed
bundle) refuses every write for every token, and nothing reloads while
OPA runs (no --watch: OPA 1.18.1 reloaded a tampered bundle under --watch
without checking its signature, tested on a throwaway container). The
decision document carries `bundle_revisions`, read from
data.system.bundles in the same evaluation as the verdict, and the
governance client requires it to equal [policy_version] on an allow; no
second request is needed. A policy update is a new signed bundle and an
OPA restart.

Integrity off the reflex path (round-3 performance fix). The module-set
check used to be a second request (GET /v1/policies) on every allow, and
dispatch made a third per envelope; on Oracle Ampere that moved the
governed decision p50 from about 6 ms to 9 ms. Now an allow makes one
request: the decision, whose document carries the version the policy
declares (its stamp). A `PolicyStateWatcher` thread in each process (the
signer's client, dispatch) reads GET /v1/policies every
`governance.policy_watch_interval_s` (default 0.05 s), verifies the whole
module set and recomputes its version over the live texts (equal to the
declared stamp, else not valid), and publishes an immutable `PolicyState`
per replica. The decision path compares the decision's version with that
state and fails closed when the state is older than
`governance.policy_watch_max_age_s` (default 0.5 s) or was never read. The
signer's client also checks the version against the accepted set (signed,
registered, not revoked; refreshed by its own thread). Residual: a holder
of the writer token who adds a module and removes it again between two
watcher reads can have decisions made under it while the declared version
is unchanged; such a window lasts at most one interval plus one read (and
never longer than the max age). Signed-bundle mode has no such window and
uses no watcher.

Fail-closed rules:
- an undeclared node (not in the site manifest's criticality map) is
  escalated without a query, never assumed "normal";
- if every replica is unreachable the verdict is "escalate";
- an "allow" whose decision version does not equal the version of the live
  module set on the same replica, as the watcher last verified it, is
  escalated (`policy_set_mismatch`), and so is one when that state is stale
  or missing (`policy_set_mismatch: policy_state_stale|unverified`);
- with an accepted set (the signer), an "allow" under a version that is not
  accepted is escalated (`policy_version_not_accepted: <reason>`);
- a decision with no policy_version cannot be dispatched;
- in signed-bundle mode, an "allow" whose bundle_revisions is not exactly
  [policy_version] is escalated (`bundle_revision_mismatch`).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import re
import tarfile
import secrets
import stat as _stat
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import requests

from agents.core.manifest import SiteManifest, active_manifest
from agents.core.realtime import background_thread

DECISION_PATH = "/v1/data/grid/governance"
POLICY_PACKAGE = "grid.governance"
_PACKAGE_PATH = ["grid", "governance"]
_VERSION_LINE = re.compile(r'^policy_version\s*:=\s*"[0-9a-f]*"\s*$', re.MULTILINE)
_BLANK_VERSION = 'policy_version := ""'
_PACKAGE_LINE = re.compile(r"^\s*package\s+([A-Za-z0-9_.\[\]\"]+)", re.MULTILINE)

VERDICTS = ("allow", "deny", "escalate")
POLICY_SOURCES = ("opa_api", "signed_bundle")
BUNDLE_KEY_ID = "daaisa_policy"
BUNDLE_ROOTS = ["grid", "system/authz"]
_REPO = Path(__file__).resolve().parents[2]
DEFAULT_POLICY_FILE = _REPO / "governance" / "policies" / "policy.rego"
DEFAULT_AUTHZ_FILE = _REPO / "governance" / "system" / "authz.rego"


def policy_source(manifest: SiteManifest | None) -> str:
    value = str((manifest.get("governance.policy_source", "opa_api") if manifest is not None else "opa_api"))
    if value not in POLICY_SOURCES:
        raise ValueError(f"governance.policy_source must be one of {POLICY_SOURCES}, got {value!r}")
    return value


def compute_policy_version(policy_text: str) -> str:
    normalized = _VERSION_LINE.sub(_BLANK_VERSION, policy_text)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def stamp_policy(policy_text: str) -> str:
    """Returns the policy text with its policy_version line set to the
    content hash. A stamp is necessary, not sufficient: dispatch also needs
    the version to be signed and registered by the policy authority."""
    if not _VERSION_LINE.search(policy_text):
        raise ValueError("policy text has no policy_version line to stamp")
    version = compute_policy_version(policy_text)
    return _VERSION_LINE.sub(f'policy_version := "{version}"', policy_text)


def declared_policy_version(policy_text: str) -> str | None:
    m = re.search(r'^policy_version\s*:=\s*"([0-9a-f]*)"\s*$', policy_text, re.MULTILINE)
    return m.group(1) if m else None


# --- module sets (ADR 0017) ---------------------------------------------------

def _package_path(module: dict) -> list[str] | None:
    """Package path of an OPA module without the leading `data`, from the
    parsed AST when the server returns one, else from the raw text."""
    ast = module.get("ast") or {}
    path = (ast.get("package") or {}).get("path")
    if isinstance(path, list) and path:
        parts = [str(p.get("value")) for p in path if isinstance(p, dict)]
        return parts[1:] if parts and parts[0] == "data" else parts
    m = _PACKAGE_LINE.search(module.get("raw", "") or "")
    if not m:
        return None
    parts = [p for p in re.split(r"[.\[\]\"]+", m.group(1)) if p]
    return parts[1:] if parts and parts[0] == "data" else parts


def governance_modules(modules: list[dict]) -> list[tuple[str, str]]:
    """(id, raw) of every module that can contribute to data.grid.governance:
    the package itself, a parent package (which may define
    `governance.allow` through a rule-head reference) or a child package.
    A module whose package cannot be read counts as related (fail closed)."""
    out = []
    for m in modules:
        p = _package_path(m)
        n = min(len(p), len(_PACKAGE_PATH)) if p is not None else 0
        if p is None or p[:n] == _PACKAGE_PATH[:n]:
            out.append((str(m.get("id")), m.get("raw", "") or ""))
    return sorted(out)


def compute_policy_set_version(modules: list[tuple[str, str]]) -> str:
    """One module: its content hash (so a single stamped file keeps the
    version agents.core.governance.stamp_policy gives it). Several declared
    modules: sha256 over the sorted (id, content hash) list."""
    if len(modules) == 1:
        return compute_policy_version(modules[0][1])
    body = json.dumps(sorted([mid, compute_policy_version(raw)] for mid, raw in modules), separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


def policy_set_version(modules: list[tuple[str, str]], declared_ids: list[str] | None = None
                       ) -> tuple[str | None, str | None]:
    """(version, None) for a valid, stamped module set, else (None, reason)."""
    if not modules:
        return None, "policy_absent"
    ids = sorted(mid for mid, _ in modules)
    if declared_ids:
        if ids != sorted(declared_ids):
            return None, "policy_modules_differ_from_declared"
    elif len(modules) > 1:
        return None, "multiple_policy_modules"
    version = compute_policy_set_version(modules)
    declared = [declared_policy_version(raw) for _, raw in modules]
    declared = [d for d in declared if d is not None]
    if declared != [version]:
        return None, "policy_unstamped"
    return version, None


# --- OPA tokens -----------------------------------------------------------------

_TOKEN_ENV = {"read": "DAAISA_OPA_READ_TOKEN_FILE", "write": "DAAISA_OPA_WRITE_TOKEN_FILE"}


def token_path(manifest: SiteManifest | None, role: str) -> Path | None:
    """DAAISA_OPA_READ_TOKEN_FILE / DAAISA_OPA_WRITE_TOKEN_FILE, then (read
    role) DAAISA_OPA_TOKEN_FILE, the name the Kubernetes site pods set, then
    the manifest's governance.<role>_token_file."""
    value = os.environ.get(_TOKEN_ENV[role])
    if not value and role == "read":
        value = os.environ.get("DAAISA_OPA_TOKEN_FILE")
    if not value and manifest is not None:
        value = manifest.get(f"governance.{role}_token_file")
    return Path(os.path.expanduser(str(value))) if value else None


def read_secret_file(path: Path, what: str) -> str:
    """A secret file must be a regular file owned by this user (or root),
    with no group or other permission bits. A symlink is accepted only when
    its target stays inside the link's own directory (the layout of a
    Kubernetes secret volume, `name -> ..data/name`); any other symlink is
    refused, so a planted link cannot point the reader elsewhere."""
    path = Path(path)
    st = os.lstat(path)
    if _stat.S_ISLNK(st.st_mode):
        base = os.path.realpath(path.parent)
        target = os.path.realpath(path)
        if os.path.commonpath([base, target]) != base:
            raise PermissionError(f"{what} {path} is a symlink out of its directory")
        st = os.stat(target)
    if not _stat.S_ISREG(st.st_mode):
        raise PermissionError(f"{what} {path} must be a regular file")
    if st.st_uid not in (os.getuid(), 0) or st.st_mode & 0o077:
        raise PermissionError(f"{what} {path} must be owned by this user (or root) with no group/other access")
    return path.read_text().strip()


def opa_token(manifest: SiteManifest | None, role: str = "read") -> str | None:
    """The OPA bearer token for `role` ("read" or "write"), or None when the
    manifest declares none or the file does not exist. An unsafe file raises
    PermissionError (fail closed at start-up)."""
    path = token_path(manifest, role)
    if path is None or not path.exists():
        return None
    return read_secret_file(path, f"OPA {role} token")


def opa_session(manifest: SiteManifest | None, role: str = "read") -> requests.Session:
    s = requests.Session()
    token = opa_token(manifest, role)
    if token:
        s.headers["Authorization"] = f"Bearer {token}"
    return s


def ensure_opa_tokens(directory: str | Path) -> dict:
    """Creates (once) the reader and writer tokens (0600) and the hash file
    the OPA authorization policy reads (authz-data/tokens.json, hashes only,
    mounted into the OPA container). Returns the paths."""
    d = Path(os.path.expanduser(str(directory)))
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(d, 0o700)
    paths = {}
    for role in ("reader", "writer"):
        p = d / f"{role}.token"
        if not p.exists():
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(secrets.token_hex(32))
        paths[role] = p
    hashes = {role: hashlib.sha256(read_secret_file(p, "OPA token").encode()).hexdigest()
              for role, p in paths.items()}
    data_dir = d / "authz-data"
    data_dir.mkdir(exist_ok=True)
    os.chmod(data_dir, 0o755)
    tmp = data_dir / f".tokens.{os.getpid()}"
    tmp.write_text(json.dumps(hashes, indent=1))
    os.chmod(tmp, 0o644)
    os.replace(tmp, data_dir / "tokens.json")
    # signed-bundle mode: OPA loads only the signed bundle, so the hashes
    # reach the authorization policy through its environment instead
    env = data_dir / "authz.env"
    tmp = data_dir / f".authz.env.{os.getpid()}"
    tmp.write_text(f"DAAISA_OPA_READER_SHA256={hashes['reader']}\nDAAISA_OPA_WRITER_SHA256={hashes['writer']}\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, env)
    return {"reader": str(paths["reader"]), "writer": str(paths["writer"]),
            "hashes": str(data_dir / "tokens.json"), "env": str(env)}


# --- signed bundles (finding 5) -------------------------------------------------

def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def ensure_bundle_key(directory: str | Path) -> dict:
    """Creates (once) the bundle signing key (ECDSA P-256, PEM, 0600) and its
    public verification key (PEM, 0644) that OPA loads with
    --verification-key. On a deployment site the policy authority keeps the
    signing key off the site and ships only the bundle and the public key."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    d = Path(os.path.expanduser(str(directory)))
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    key_path, pub_path = d / "signing.key", d / "verification.pem"
    if not key_path.exists():
        key = ec.generate_private_key(ec.SECP256R1())
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    key = serialization.load_pem_private_key(read_secret_file(key_path, "bundle signing key").encode(), None)
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    tmp = d / f".verification.{os.getpid()}"
    tmp.write_bytes(pub)
    os.chmod(tmp, 0o644)
    os.replace(tmp, pub_path)
    # the bundle directory is mounted into the OPA container: readable, not writable, by others
    os.chmod(d, 0o755)
    return {"signing_key": str(key_path), "verification_key": str(pub_path)}


def build_signed_bundle(out_path: str | Path, signing_key_path: str | Path, *,
                        policy_path: str | Path = DEFAULT_POLICY_FILE, authz_path: str | Path = DEFAULT_AUTHZ_FILE,
                        key_id: str = BUNDLE_KEY_ID) -> str:
    """Writes an OPA bundle (tar.gz) holding the stamped policy and the API
    authorization policy, with `.manifest` {revision: policy version,
    roots} and `.signatures.json` (an ES256 JWS over the sha256 of every
    file, the format `opa build --signing-alg ES256` produces). Refuses an
    unstamped policy. Returns the version (the bundle revision)."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    policy = Path(policy_path).read_bytes()
    text = policy.decode()
    version = compute_policy_version(text)
    if declared_policy_version(text) != version:
        raise ValueError(f"{policy_path} is not stamped with its content version (agents.core.governance stamp)")
    files = {"grid/governance/policy.rego": policy, "system/authz/authz.rego": Path(authz_path).read_bytes(),
             ".manifest": json.dumps({"revision": version, "roots": BUNDLE_ROOTS}, sort_keys=True,
                                     separators=(",", ":")).encode()}
    payload = {"files": [{"name": n, "hash": hashlib.sha256(b).hexdigest(), "algorithm": "SHA-256"}
                         for n, b in sorted(files.items())], "keyid": key_id}
    header = {"alg": "ES256", "kid": key_id}
    signing_input = (_b64url(json.dumps(header, separators=(",", ":")).encode()) + "."
                     + _b64url(json.dumps(payload, separators=(",", ":")).encode())).encode()
    key = serialization.load_pem_private_key(read_secret_file(Path(signing_key_path), "bundle signing key")
                                             .encode(), None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError("the bundle signing key must be an ECDSA P-256 key (ES256)")
    r, s_ = decode_dss_signature(key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
    jws = signing_input.decode() + "." + _b64url(r.to_bytes(32, "big") + s_.to_bytes(32, "big"))
    files[".signatures.json"] = json.dumps({"signatures": [jws]}).encode()
    out = Path(out_path)
    tmp = out.with_name(f".{out.name}.{os.getpid()}")
    with tarfile.open(tmp, "w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            tar.addfile(info, io.BytesIO(data))
    os.chmod(tmp, 0o644)
    os.replace(tmp, out)
    return version


# --- decisions ------------------------------------------------------------------

@dataclass
class PolicyDecision:
    verdict: str
    action: str
    node_id: str
    criticality: str | None
    endpoint: str | None
    policy_version: str | None
    latency_s: float
    reason: str | None = None
    policy_input: dict = field(default_factory=dict)
    # WS18 (sites with [reqai]): the requirement tier and the enforcement
    # placement the policy returned; None, and absent from the record, elsewhere
    tier: str | None = None
    placement: str | None = None

    def as_record(self) -> dict:
        out = {
            "verdict": self.verdict, "action": self.action, "node_id": self.node_id,
            "criticality": self.criticality, "endpoint": self.endpoint,
            "policy_version": self.policy_version, "latency_s": self.latency_s,
            "reason": self.reason,
        }
        if self.tier is not None or self.placement is not None:
            out["tier"], out["placement"] = self.tier, self.placement
        return out


def build_policy_input(action: str, threat_confidence: float, criticality: str,
                       recent_repeat: bool) -> dict:
    """The single input shape every policy query uses."""
    return {
        "action": action,
        "threat_confidence": float(threat_confidence),
        "affected_node": {"criticality": criticality},
        "recent_repeat": bool(recent_repeat),
    }


class GovernanceClient:
    def __init__(self, endpoints: list[str], per_attempt_timeout_s: float, manifest: SiteManifest | None = None,
                 verify_policy_set: bool = True, policy_watcher: "PolicyStateWatcher | None" = None,
                 accepted=None):
        """policy_watcher: where the live module set is read from (default:
        the process's shared watcher for these replicas, started here).
        accepted: an AcceptedVersions (agents/core/policy_hub.py); when
        given, an allow under a version it does not accept escalates (the
        signer passes one)."""
        if not endpoints:
            raise ValueError("GovernanceClient needs at least one endpoint")
        self.endpoints = list(endpoints)
        self.timeout_s = per_attempt_timeout_s
        self.manifest = manifest
        self.verify_policy_set = verify_policy_set
        self._last_good = 0
        # the read token comes from the manifest this client serves, else the
        # process's active manifest (harnesses that pass endpoints directly)
        effective = manifest if manifest is not None else active_manifest()
        self._session = opa_session(effective, "read")
        self.declared_modules = effective.get("governance.policy_modules")
        self.policy_source = policy_source(effective)
        self.accepted = accepted
        self.policy_watcher = policy_watcher
        if policy_watcher is None and verify_policy_set and self.policy_source == "opa_api":
            interval, max_age = watch_settings(effective)
            self.policy_watcher = shared_policy_watcher(self.endpoints, self._session, self.declared_modules,
                                                        interval, max_age, self.timeout_s)

    def decide(self, action: str, node_id: str, threat_confidence: float,
               recent_repeat: bool = False, criticality: str | None = None, command=None) -> PolicyDecision:
        """command: the command fields of a WS18 action class that carries one
        (set_regulator_tap); used only on sites with a [reqai] section."""
        from agents.core import reqai
        t0 = time.perf_counter()
        if criticality is None and self.manifest is not None:
            criticality = self.manifest.criticality(node_id)
        if not criticality:
            return PolicyDecision("escalate", action, node_id, None, None, None,
                                  time.perf_counter() - t0, reason="undeclared_criticality")
        is_reqai = reqai.enabled(self.manifest)
        if is_reqai:
            policy_input = reqai.policy_input(action, threat_confidence, criticality, recent_repeat, command)
        else:
            policy_input = build_policy_input(action, threat_confidence, criticality, recent_repeat)
        order = [self._last_good] + [i for i in range(len(self.endpoints)) if i != self._last_good]
        last_error = None
        for idx in order:
            endpoint = self.endpoints[idx]
            try:
                resp = self._session.post(f"{endpoint}{DECISION_PATH}", json={"input": policy_input},
                                          timeout=self.timeout_s)
                resp.raise_for_status()
                result = resp.json().get("result") or {}
            except (requests.exceptions.RequestException, ValueError) as e:
                last_error = e
                continue
            self._last_good = idx
            if is_reqai:
                # prohibit wins over allow (AR-01, AR-02, AR-12, AR-13)
                verdict = reqai.opa_verdict(result)
            elif result.get("allow"):
                verdict = "allow"
            elif result.get("escalate"):
                verdict = "escalate"
            else:
                verdict = "deny"
            version = result.get("policy_version") or None
            reason = None
            if verdict == "allow" and self.policy_source == "signed_bundle":
                # finding 5: verdict, version and the signed bundle's revision
                # from one evaluation; the policy cannot change while OPA runs
                revisions = result.get("bundle_revisions")
                if not version or not isinstance(revisions, list) or revisions != [version]:
                    verdict, reason = "escalate", f"bundle_revision_mismatch: {revisions!r}"
            elif verdict == "allow" and self.verify_policy_set:
                # ADR 0017: the decision's version (the stamp the policy
                # declares, returned with the verdict) must be the version of
                # the whole live module set on this replica, as the watcher
                # last verified it, read at most policy_watch_max_age_s ago;
                # no second OPA request here
                problem = self.policy_watcher.check(version, endpoint)
                if problem:
                    verdict, reason = "escalate", f"policy_set_mismatch: {problem}"
                elif self.accepted is not None:
                    problem = self.accepted.check(version)
                    if problem:
                        verdict, reason = "escalate", f"policy_version_not_accepted: {problem}"
            return PolicyDecision(verdict, action, node_id, criticality, endpoint, version,
                                  time.perf_counter() - t0, reason=reason, policy_input=policy_input,
                                  tier=result.get("tier") if is_reqai else None,
                                  placement=result.get("placement") if is_reqai else None)
        return PolicyDecision("escalate", action, node_id, criticality, None, None,
                              time.perf_counter() - t0, reason=f"all_replicas_unreachable: {last_error}",
                              policy_input=policy_input)


def live_modules(endpoint: str, timeout_s: float = 1.0, session: requests.Session | None = None) -> list[dict] | None:
    getter = session.get if session is not None else requests.get
    try:
        resp = getter(f"{endpoint}/v1/policies", timeout=timeout_s)
        resp.raise_for_status()
        modules = resp.json().get("result")
    except (requests.exceptions.RequestException, ValueError):
        return None
    return modules if isinstance(modules, list) else None


def live_policy_state(endpoint: str, timeout_s: float = 1.0, session: requests.Session | None = None,
                      declared_ids: list[str] | None = None) -> tuple[str | None, str | None]:
    """(version, None) of the live module set on this replica, recomputed
    from the policy texts (never read from a declaration alone), or
    (None, reason): unreachable, absent, several modules, unstamped."""
    modules = live_modules(endpoint, timeout_s, session)
    if modules is None:
        return None, "policy_unreachable"
    return policy_set_version(governance_modules(modules), declared_ids)


def live_policy_text(endpoint: str, timeout_s: float = 1.0, session: requests.Session | None = None) -> str | None:
    """Raw text of the single module of package grid.governance, or None
    when unreachable, absent, or when several modules are related."""
    modules = live_modules(endpoint, timeout_s, session)
    related = governance_modules(modules or [])
    return related[0][1] if len(related) == 1 else None


def live_policy_version(endpoint: str, timeout_s: float = 1.0, session: requests.Session | None = None,
                        declared_ids: list[str] | None = None) -> str | None:
    return live_policy_state(endpoint, timeout_s, session, declared_ids)[0]


# --- the policy-state watcher (round-3 performance fix) ---------------------------

DEFAULT_WATCH_INTERVAL_S = 0.05
DEFAULT_WATCH_MAX_AGE_S = 0.5


@dataclass(frozen=True)
class PolicyState:
    """One verified reading of a replica's module set. `version` is the
    version recomputed over the live texts (None when the set is not valid);
    `observed_at` is time.monotonic() when the read was sent, so the age is
    an upper bound on how old the state it describes is."""
    endpoint: str
    version: str | None
    ok: bool
    reason: str | None
    observed_at: float


class PolicyStateWatcher:
    """Reads GET /v1/policies on every replica every `interval_s`, on its
    own thread, and publishes an immutable PolicyState per replica. The
    reflex path only reads the published state (`check`, `live_version`):
    no OPA call. The module set is verified as live_policy_state() does it
    (every module related to grid.governance, one unless the manifest
    declares the list, the version recomputed over the texts and equal to
    the stamp the text declares).

    `check(version, endpoint)` fails closed: a replica never read, or read
    longer than `max_age_s` ago, is first read once on the caller's thread
    (one caller at a time; the others then find the fresh state), and only
    if that read fails too does it give `policy_state_stale` /
    `policy_state_unverified` / the read's reason. The freshness bound
    holds either way; a stalled watcher thread costs one synchronous read
    instead of an escalation (E1 on dsn-core-r11: on a loaded 2-core host
    the thread missed the 0.5 s bound and decisions escalated). The OPA response
    for an unchanged module set is the same bytes, so a poll whose body was
    seen before reuses the earlier result without parsing (the thread holds
    the GIL only for a hash and a dict lookup on most polls)."""

    def __init__(self, endpoints: list[str], session: requests.Session | None = None,
                 declared_ids: list[str] | None = None, interval_s: float = DEFAULT_WATCH_INTERVAL_S,
                 max_age_s: float = DEFAULT_WATCH_MAX_AGE_S, timeout_s: float = 1.0):
        if not endpoints:
            raise ValueError("PolicyStateWatcher needs at least one endpoint")
        if not (0 < float(interval_s) < float(max_age_s)):
            raise ValueError(f"policy watch interval {interval_s}s must be positive and below the "
                             f"max age {max_age_s}s")
        self.endpoints = list(endpoints)
        # a session of its own (requests sessions are not thread safe), same token
        self._session = requests.Session()
        if session is not None:
            self._session.headers.update(session.headers)
        self.declared_ids = list(declared_ids) if declared_ids else None
        self.interval_s, self.max_age_s, self.timeout_s = float(interval_s), float(max_age_s), float(timeout_s)
        self._states: dict[str, PolicyState] = {}
        self._parsed: dict[bytes, tuple[str | None, str | None]] = {}
        self._sync_session = requests.Session()
        self._sync_session.headers.update(self._session.headers)
        self._sync_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.sync_reads = 0
        self.polls = 0
        self.parses = 0
        self.last_error: str | None = None

    # -- the watcher thread --------------------------------------------------
    def _read(self, endpoint: str, session: requests.Session | None = None) -> tuple[str | None, str | None]:
        try:
            resp = (session or self._session).get(f"{endpoint}/v1/policies", timeout=self.timeout_s)
            resp.raise_for_status()
            body = resp.content
        except requests.exceptions.RequestException as e:
            self.last_error = f"{endpoint}: {type(e).__name__}"
            return None, "policy_unreachable"
        digest = hashlib.sha256(body).digest()
        cached = self._parsed.get(digest)
        if cached is not None:
            return cached
        try:
            modules = json.loads(body).get("result")
        except (ValueError, AttributeError):
            modules = None
        if not isinstance(modules, list):
            out: tuple[str | None, str | None] = (None, "policy_unreachable")
        else:
            out = policy_set_version(governance_modules(modules), self.declared_ids)
        self.parses += 1
        if len(self._parsed) >= 16:
            self._parsed.clear()
        self._parsed[digest] = out
        return out

    def poll_once(self) -> dict[str, PolicyState]:
        for endpoint in self.endpoints:
            t0 = time.monotonic()
            version, reason = self._read(endpoint)
            self._publish(PolicyState(endpoint, version, version is not None, reason, t0))
        self.polls += 1
        return dict(self._states)

    def _publish(self, st: PolicyState) -> None:
        # one assignment, and never replace a later read with an earlier one
        cur = self._states.get(st.endpoint)
        if cur is None or cur.observed_at <= st.observed_at:
            self._states[st.endpoint] = st

    def _refresh_now(self, endpoint: str) -> None:
        """Read one replica on the caller's thread, unless another caller
        did while this one waited for the lock."""
        with self._sync_lock:
            st = self._states.get(endpoint)
            t0 = time.monotonic()
            if st is not None and t0 - st.observed_at <= self.max_age_s:
                return
            version, reason = self._read(endpoint, self._sync_session)
            self._publish(PolicyState(endpoint, version, version is not None, reason, t0))
            self.sync_reads += 1

    def start(self) -> "PolicyStateWatcher":
        if self._thread is not None:
            return self
        if not self._states:
            self.poll_once()

        def loop():
            while not self._stop.wait(self.interval_s):
                try:
                    self.poll_once()
                except Exception as e:              # never let the watcher die; the state goes stale
                    self.last_error = f"{type(e).__name__}: {e}"
        self._thread = background_thread(loop, name="policy-state-watcher")
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()

    # -- the reflex path: reads, plus one synchronous read when stale ---------
    def state(self, endpoint: str) -> PolicyState | None:
        return self._states.get(endpoint)

    def _problem(self, st: PolicyState | None, now: float) -> str | None:
        if st is None:
            return "policy_state_unverified"
        if now - st.observed_at > self.max_age_s:
            return f"policy_state_stale: read {now - st.observed_at:.3f}s ago"
        if not st.ok:
            return st.reason or "policy_state_invalid"
        return None

    def live_version(self, endpoint: str | None = None) -> tuple[str | None, str | None]:
        """(version, None) of the verified, fresh module set of `endpoint`,
        or of the first replica (in order) that has one; else (None, why)."""
        now = time.monotonic()
        problem = "no_policy_endpoint"
        for ep in ([endpoint] if endpoint is not None else self.endpoints):
            st = self._states.get(ep)
            if st is None or now - st.observed_at > self.max_age_s:
                self._refresh_now(ep)
                now = time.monotonic()
                st = self._states.get(ep)
            problem = self._problem(st, now)
            if problem is None:
                return st.version, None
        return None, problem

    def check(self, version: str | None, endpoint: str | None = None) -> str | None:
        """None when `version` is the verified, fresh live version (of
        `endpoint` when given); otherwise the reason."""
        live, problem = self.live_version(endpoint)
        if live is None:
            return problem
        if not version or version != live:
            return "version differs"
        return None

    def live_versions(self) -> set:
        """Every version a replica showed at its latest read, fresh or not
        (for AcceptedVersions, which looks up the live versions first)."""
        return {st.version for st in list(self._states.values()) if st.version}


def watch_settings(manifest: SiteManifest | None) -> tuple[float, float]:
    m = manifest
    interval = float(m.get("governance.policy_watch_interval_s", DEFAULT_WATCH_INTERVAL_S)) if m else \
        DEFAULT_WATCH_INTERVAL_S
    max_age = float(m.get("governance.policy_watch_max_age_s", DEFAULT_WATCH_MAX_AGE_S)) if m else \
        DEFAULT_WATCH_MAX_AGE_S
    return interval, max_age


def make_policy_watcher(manifest: SiteManifest, endpoints: list[str] | None = None,
                        session: requests.Session | None = None) -> PolicyStateWatcher:
    """A started watcher for a manifest's replicas (one read before it
    returns, so the first decision finds a state)."""
    interval, max_age = watch_settings(manifest)
    return PolicyStateWatcher(endpoints or manifest.governance_endpoints,
                              session if session is not None else opa_session(manifest, "read"),
                              manifest.get("governance.policy_modules"), interval, max_age,
                              float(manifest.get("governance.per_attempt_timeout_s", 1.0))).start()


_watchers: dict[tuple, PolicyStateWatcher] = {}
_watchers_lock = threading.Lock()


def shared_policy_watcher(endpoints: list[str], session: requests.Session | None, declared_ids,
                          interval_s: float, max_age_s: float, timeout_s: float) -> PolicyStateWatcher:
    """One watcher per (replicas, token, declared modules, timing) in a
    process, so clients built per call (harnesses, tests) do not each start
    a thread."""
    token = (session.headers.get("Authorization") if session is not None else None) or ""
    key = (tuple(endpoints), hashlib.sha256(token.encode()).hexdigest(), tuple(declared_ids or ()),
           float(interval_s), float(max_age_s), float(timeout_s))
    with _watchers_lock:
        w = _watchers.get(key)
        if w is None:
            w = PolicyStateWatcher(endpoints, session, declared_ids, interval_s, max_age_s, timeout_s)
            _watchers[key] = w
        return w.start()


_clients: dict[str, GovernanceClient] = {}


def governance_client(manifest: SiteManifest | None = None) -> GovernanceClient:
    """Process-wide client for a manifest (one per manifest hash)."""
    manifest = manifest or active_manifest()
    client = _clients.get(manifest.manifest_hash)
    if client is None:
        client = GovernanceClient(manifest.governance_endpoints,
                                  float(manifest.get("governance.per_attempt_timeout_s", 1.0)), manifest)
        _clients[manifest.manifest_hash] = client
    return client


def _cli(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m agents.core.governance",
                                 description="OPA token set-up and policy stamping (ADR 0017).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("opa-tokens", help="create the reader/writer tokens and the hash file OPA mounts")
    t.add_argument("--dir", default="~/.daaisa/opa")
    s = sub.add_parser("stamp", help="rewrite a policy file with its content-hash version")
    s.add_argument("policy")
    k = sub.add_parser("bundle-key", help="create the ES256 bundle signing key and its verification key")
    k.add_argument("--dir", default="~/.daaisa/opa/bundle")
    b = sub.add_parser("bundle", help="build the signed policy bundle OPA verifies (signed-bundle mode)")
    b.add_argument("--key", default="~/.daaisa/opa/bundle/signing.key")
    b.add_argument("--out", default="~/.daaisa/opa/bundle/governance.tar.gz")
    b.add_argument("--policy", default=str(DEFAULT_POLICY_FILE))
    b.add_argument("--authz", default=str(DEFAULT_AUTHZ_FILE))
    args = ap.parse_args(argv)
    if args.cmd == "opa-tokens":
        print(json.dumps(ensure_opa_tokens(args.dir), indent=1))
        return 0
    if args.cmd == "bundle-key":
        print(json.dumps(ensure_bundle_key(args.dir), indent=1))
        return 0
    if args.cmd == "bundle":
        print(build_signed_bundle(os.path.expanduser(args.out), os.path.expanduser(args.key),
                                  policy_path=args.policy, authz_path=args.authz))
        return 0
    p = Path(args.policy)
    p.write_text(stamp_policy(p.read_text()))
    print(compute_policy_version(p.read_text()))
    return 0


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
