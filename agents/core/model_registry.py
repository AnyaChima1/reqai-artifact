"""Content-addressed model registry with ledger registration (PLAN.md WS9, DP7).

A model artifact (ONNX model, calibration file, normalization metadata) is
stored under its sha256 and its hash is committed to the BFT ledger by a
model authority (key `model.<authority pubkey>.<sha256>`, value: kind, site, signer of
the registration, provenance; the ledger is write-once, ADR 0016, so the
key names the authority). The authority co-signs the ledger write, and the
model writer's scope is `model.{authority}.*`, so only a write the
authority signed can occupy its key; a reader also checks that the key's
provenance names the authority and reports a key held by anyone else as
`registration_key_squatted` (possible only on a chain with an unbound
allowlist). Agents load a model only if its bytes hash to a
registered value; any site that holds the bytes can serve them, so the
registry has no single point of failure, and a site that cannot reach the
ledger keeps running on the last model it verified.

Used by the federated training loop (WS13), which registers each aggregate
model, and by `verify_loadable_cached()` when the detector is built at agent
start-up and the manifest sets `detector.require_registered_model = true`.
The detector keeps the verified bytes in a private local cache, so a
restart while the ledger is unreachable starts on the same verified bytes
or refuses to start; no registry call ever happens per decision.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from agents.core import ledger

LEDGER_PREFIX = "model"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


class ContentStore:
    """Bytes stored under their own hash; `get` re-hashes on read."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def put(self, path: Path) -> str:
        digest = sha256_file(path)
        dst = self.root / digest
        if not dst.exists():
            shutil.copyfile(path, dst)
        return digest

    def get(self, digest: str) -> Path | None:
        if not (isinstance(digest, str) and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)):
            raise ValueError("digest must be 64 lowercase hex characters")  # no path traversal
        p = self.root / digest
        if not p.exists():
            return None
        if sha256_file(p) != digest:
            raise ValueError(f"store object {digest} does not match its hash")
        return p


def _reg_payload(digest: str, kind: str, site: str, provenance: dict) -> bytes:
    return json.dumps({"sha256": digest, "kind": kind, "site": site, "provenance": provenance},
                      sort_keys=True, separators=(",", ":")).encode()


class ModelAuthority:
    def __init__(self, private_key: Ed25519PrivateKey | None = None):
        self.private_key = private_key or Ed25519PrivateKey.generate()

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self.private_key.public_key()

    def register(self, ledger_rpc: str, digest: str, *, kind: str, site: str, provenance: dict | None = None) -> dict:
        """Commits the signed registration. The ledger is write-once (ADR
        0016) and the key names the authority, so each authority has its own
        record per digest; registering the same digest again with the same
        scope is a no-op, with a different scope the ledger's key_exists
        refusal (LedgerRejected, code 6)."""
        provenance = provenance or {}
        sig = self.private_key.sign(_reg_payload(digest, kind, site, provenance)).hex()
        value = {"sha256": digest, "kind": kind, "site": site, "provenance": provenance,
                 "authority_pubkey": self.public_key.public_bytes_raw().hex(), "signature": sig,
                 "registered_at": time.time()}
        key = registration_key(self.public_key, digest)
        existing, problem = registration(ledger_rpc, digest, self.public_key)
        if problem is None:
            if existing.get("kind") == kind and existing.get("site") == site and \
                    (existing.get("provenance") or {}) == provenance:
                return {"already_registered": True}
            # the same answer the write-once ledger gives (ADR 0016)
            raise ledger.LedgerRejected("check_tx", 6, f"model {digest[:12]} is already registered by this "
                                        f"authority as {existing.get('kind')!r} for site {existing.get('site')!r} "
                                        f"(write-once)")
        try:
            return ledger.commit(ledger_rpc, key, value, authority=self.private_key)
        except ledger.LedgerSquatted:
            raise
        except ledger.LedgerRejected as e:
            if e.code == 6:
                raise ledger.LedgerRejected(e.phase, 6, f"model {digest[:12]} is already registered by this "
                                            f"authority (write-once): {e.log}") from None
            raise


def registration_key(authority_key: Ed25519PublicKey, digest: str) -> str:
    """`model.<authority pubkey>.<sha256>`: one write-once record per
    authority and digest, so no other writer can occupy the record an
    authority needs (the scope, kind and site, is inside the record)."""
    return f"{LEDGER_PREFIX}.{authority_key.public_bytes_raw().hex()}.{digest}"


def registration(ledger_rpc: str, digest: str, authority_key: Ed25519PublicKey,
                 site: str | None = None) -> tuple[dict | None, str | None]:
    """(registration, None) if `digest` is registered by this authority,
    else (None, reason). `site` is accepted for symmetry with the loaders,
    which check the record's scope themselves."""
    key = registration_key(authority_key, digest)
    try:
        reg = ledger.query(ledger_rpc, key)
        prov = ledger.query_provenance(ledger_rpc, key) if reg else None
    except Exception as e:
        return None, f"ledger_unreachable: {e}"
    if not reg:
        return None, "unregistered"
    if ledger.expected_writer(prov, authority_pubkey=authority_key.public_bytes_raw().hex()) is not None:
        return None, "registration_key_squatted"
    if reg.get("authority_pubkey") != authority_key.public_bytes_raw().hex():
        return None, "registered_by_other_authority"
    try:
        authority_key.verify(bytes.fromhex(reg["signature"]),
                             _reg_payload(digest, reg["kind"], reg["site"], reg.get("provenance") or {}))
    except (InvalidSignature, KeyError, ValueError):
        return None, "bad_registration_signature"
    return reg, None


def verify_loadable(path: Path, ledger_rpc: str, authority_key: Ed25519PublicKey, *,
                    kind: str | None = None, site: str | None = None) -> tuple[str, dict, bytes]:
    """(hash, registration, the verified bytes). Raises PermissionError if
    the bytes are not registered by the model authority, or are registered
    for another kind or site (security review: scope). The caller must load
    the model from the returned bytes, never re-read the path (no
    time-of-check/time-of-use gap)."""
    data = Path(path).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    reg, problem = registration(ledger_rpc, digest, authority_key, site=site)
    if problem:
        raise PermissionError(f"model {path} ({digest[:12]}) not loadable: {problem}")
    if kind is not None and reg.get("kind") != kind:
        raise PermissionError(f"model {digest[:12]} is registered as {reg.get('kind')!r}, not {kind!r}")
    if site is not None and reg.get("site") != site:
        raise PermissionError(f"model {digest[:12]} is registered for site {reg.get('site')!r}, not {site!r}")
    return digest, reg, data


class VerifiedModelCache:
    """Bytes the detector verified against the ledger, kept under their
    hash with the registration that authorized them (round-3 review). Used
    only at start-up, when the ledger is unreachable, and only for the same
    bytes the manifest names; the directory is private (0700) and every
    read re-hashes the bytes."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        import os
        os.chmod(self.root, 0o700)

    def put(self, digest: str, data: bytes, reg: dict) -> None:
        import os
        for name, payload in ((digest, data), (f"{digest}.registration.json",
                                               json.dumps(reg, sort_keys=True).encode())):
            tmp = self.root / f".{name}.{os.getpid()}.{time.time_ns()}"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.root / name)

    def get(self, digest: str) -> tuple[bytes, dict] | None:
        p, r = self.root / digest, self.root / f"{digest}.registration.json"
        if not (p.exists() and r.exists()):
            return None
        data = p.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            return None
        return data, json.loads(r.read_text())


def verify_loadable_cached(path: Path, ledger_rpc: str | None, authority_key: Ed25519PublicKey,
                           cache: VerifiedModelCache, *, kind: str | None = None,
                           site: str | None = None) -> tuple[str, dict, bytes, str]:
    """verify_loadable, at start-up, with a local cache of verified bytes.
    Ledger reachable: its answer decides (a refusal is final), and verified
    bytes are cached. Ledger unreachable (or none configured): the cached
    copy of the same digest is used if its stored registration still
    verifies under the authority key for this kind and site; otherwise
    PermissionError (fail closed at start, never mid-loop). Returns (hash,
    registration, bytes, "ledger" | "cache")."""
    data = Path(path).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    reg, problem = (None, "ledger_unreachable: none configured") if not ledger_rpc else \
        registration(ledger_rpc, digest, authority_key, site=site)
    if problem is None:
        _check_scope(reg, digest, kind, site)
        try:
            cache.put(digest, data, reg)
        except OSError:
            pass                                   # the cache is an optimisation for the next start
        return digest, reg, data, "ledger"
    if not problem.startswith("ledger_unreachable"):
        raise PermissionError(f"model {path} ({digest[:12]}) not loadable: {problem}")
    cached = cache.get(digest)
    if cached is None:
        raise PermissionError(f"model {path} ({digest[:12]}) not loadable: {problem}, and no verified cached copy")
    cdata, creg = cached
    try:
        if creg.get("authority_pubkey") != authority_key.public_bytes_raw().hex():
            raise ValueError("other authority")
        authority_key.verify(bytes.fromhex(creg["signature"]),
                             _reg_payload(digest, creg["kind"], creg["site"], creg.get("provenance") or {}))
    except (InvalidSignature, KeyError, ValueError):
        raise PermissionError(f"model {digest[:12]}: cached registration does not verify")
    _check_scope(creg, digest, kind, site)
    return digest, creg, cdata, "cache"


def _check_scope(reg: dict, digest: str, kind: str | None, site: str | None) -> None:
    if kind is not None and reg.get("kind") != kind:
        raise PermissionError(f"model {digest[:12]} is registered as {reg.get('kind')!r}, not {kind!r}")
    if site is not None and reg.get("site") != site:
        raise PermissionError(f"model {digest[:12]} is registered for site {reg.get('site')!r}, not {site!r}")


# --- CLI (PLAN.md WS11) -------------------------------------------------------
# Thin command line over ModelAuthority.register / registration; it adds no new
# verification path, it only drives the existing ones. The model authority's
# private key is read from a file (32-byte raw ed25519, hex) or generated and
# printed so a session can keep it; the public key is what a manifest's
# detector.model_authority_pubkey must hold.

def _load_or_make_authority(key_file: str | None) -> ModelAuthority:
    if key_file:
        raw = bytes.fromhex(Path(key_file).read_text().strip())
        return ModelAuthority(Ed25519PrivateKey.from_private_bytes(raw))
    auth = ModelAuthority()
    print("no --key-file given; generated a new model authority key (keep it to register again):")
    print("  private (hex):", auth.private_key.private_bytes_raw().hex())
    print("  public  (hex):", auth.public_key.public_bytes_raw().hex())
    return auth


def _cli(argv: list[str]) -> int:
    import argparse

    ap = argparse.ArgumentParser(prog="python -m agents.core.model_registry",
                                 description="Register a model artifact's hash on the ledger, or verify one.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    reg = sub.add_parser("register", help="store the bytes under their hash and commit the registration")
    reg.add_argument("--ledger", required=True, help="CometBFT RPC, e.g. http://127.0.0.1:26657")
    reg.add_argument("--model", required=True, help="path to the model/calibration artifact to register")
    reg.add_argument("--kind", required=True, help="e.g. forecaster")
    reg.add_argument("--site", required=True, help="site name the model is scoped to, e.g. hil-rtds")
    reg.add_argument("--store", default=None, help="content store directory to copy the bytes into")
    reg.add_argument("--key-file", default=None, help="hex ed25519 private key of the model authority")
    reg.add_argument("--provenance", default=None, help="free-form JSON string recorded with the registration")

    ver = sub.add_parser("verify", help="check whether an artifact is registered (loadable)")
    ver.add_argument("--ledger", required=True)
    ver.add_argument("--model", required=True)
    ver.add_argument("--pubkey", required=True, help="hex ed25519 public key of the model authority")
    ver.add_argument("--kind", default=None)
    ver.add_argument("--site", default=None)

    args = ap.parse_args(argv)
    if args.cmd == "register":
        auth = _load_or_make_authority(args.key_file)
        digest = sha256_file(Path(args.model))
        if args.store:
            ContentStore(Path(args.store)).put(Path(args.model))
        provenance = json.loads(args.provenance) if args.provenance else {}
        auth.register(args.ledger, digest, kind=args.kind, site=args.site, provenance=provenance)
        print(f"registered {digest} kind={args.kind} site={args.site}")
        print("authority pubkey (set manifest detector.model_authority_pubkey to this):",
              auth.public_key.public_bytes_raw().hex())
        return 0
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(args.pubkey))
    try:
        digest, reg_doc, _ = verify_loadable(Path(args.model), args.ledger, key, kind=args.kind, site=args.site)
        print(f"loadable: {digest} kind={reg_doc.get('kind')} site={reg_doc.get('site')}")
        return 0
    except PermissionError as e:
        print(f"NOT loadable: {e}")
        return 1


if __name__ == "__main__":
    import sys
    raise SystemExit(_cli(sys.argv[1:]))
