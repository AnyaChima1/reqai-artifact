"""Site manifest: the one declared place where a site (plant) may differ
from every other site (PLAN.md WS6, ADR 0011).

Everything the DAAISA core needs that is site-specific lives in one TOML
file under `sites/`: the plant adapter, feature channels, detector choice,
calibration and model files, the criticality map, governance endpoints,
timing constants, recovery parameters and the actuator binding. The core
reads values from here instead of carrying its own copies of them.

`manifest_hash` covers the manifest text and the bytes of every file it
references (calibration, model), so an audit record that carries it pins
exactly which configuration produced a decision.

Deployment overlays (round 3, finding 9). A deployment that runs the site's
services under its own uids declares them in a separate, hashed file next
to the site, `sites/<site>.<deployment>.toml`, loaded by that name
(`load_manifest("cosim-ieee13.k8s")`):

  [overlay]
  base = "cosim-ieee13"        # a site name under sites/, not a path
  deployment = "k8s"
  [authority]
  agent_uids = [10005]         # only the keys in OVERLAY_KEYS
  ...

The overlay may set only the keys in OVERLAY_KEYS (the peer uids and the
dispatch report key paths); any other key refuses the load, so an overlay
cannot weaken a security setting of its base. Its manifest_hash covers the
base's hash and the overlay's text, so a process that runs on the base alone
(no uid check) carries a different hash and its envelopes are refused as
manifest_mismatch. There is no environment override of these keys: an
overlay is selected only by its file name, as a site is.
"""
from __future__ import annotations

import hashlib
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SITES_DIR = REPO_ROOT / "sites"


def _sha256_file(path: Path) -> str | None:
    if not path.exists():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass(frozen=True)
class SiteManifest:
    name: str
    plant: str
    path: Path
    raw: dict[str, Any] = field(repr=False)
    manifest_hash: str
    calibration_hash: str | None
    model_hash: str | None

    # --- convenience accessors -------------------------------------------
    def section(self, name: str) -> dict[str, Any]:
        return dict(self.raw.get(name, {}))

    def get(self, dotted: str, default: Any = None) -> Any:
        node: Any = self.raw
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def require(self, dotted: str) -> Any:
        value = self.get(dotted, _MISSING)
        if value is _MISSING:
            raise KeyError(f"site manifest {self.name!r} has no {dotted!r}")
        return value

    def criticality(self, node_id: str) -> str | None:
        """None when the node is not declared: callers must treat an
        undeclared asset as unknown (escalate), never as 'normal'."""
        return self.raw.get("criticality", {}).get(node_id)

    def resolve_path(self, dotted: str) -> Path | None:
        value = self.get(dotted)
        if value is None:
            return None
        p = Path(value)
        return p if p.is_absolute() else REPO_ROOT / p

    @property
    def calibration_path(self) -> Path | None:
        return self.resolve_path("detector.calibration_file")

    @property
    def model_path(self) -> Path | None:
        return self.resolve_path("detector.model_file")

    def runtime_path(self, dotted: str) -> str:
        """A path from the [authority] section resolved inside the private
        runtime directory (created with mode 0700), unless absolute."""
        value = str(self.require(dotted))
        if os.path.isabs(value):
            return value
        return str(private_runtime_dir(self) / value)

    @property
    def governance_endpoints(self) -> list[str]:
        env = os.environ.get("DAAISA_OPA_ENDPOINTS")
        if env:
            return [e for e in env.split(",") if e]
        return list(self.require("governance.endpoints"))


_MISSING = object()


def private_runtime_dir(manifest: "SiteManifest") -> Path:
    d = Path(os.path.expanduser(str(manifest.get("authority.runtime_dir", "~/.daaisa/run"))))
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = os.lstat(d)
    import stat as _stat
    if _stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"runtime dir {d} is a symlink")
    if st.st_uid == os.getuid():
        os.chmod(d, 0o700)
    elif st.st_uid == 0 and not (st.st_mode & 0o022):
        # a root-managed shared directory (deployment layout, see
        # agents/core/privsep): accepted only if neither group nor others can write
        pass
    else:
        # Security review fix: a directory owned by another non-root user, or
        # writable by group/others, lets that party replace keys or sockets.
        raise PermissionError(f"runtime dir {d} (uid {st.st_uid}, mode {oct(st.st_mode & 0o777)}) is not private")
    return d


# what a deployment overlay may set, by section (nothing else)
OVERLAY_KEYS = {"authority": frozenset({"agent_uids", "dispatch_uids", "signer_uids", "operator_uids",
                                        "dispatch_report_key_file", "dispatch_report_pubkey_file"})}


def _check_overlay_value(p: Path, key: str, value: Any) -> None:
    if key.endswith("_uids"):
        if not isinstance(value, list) or not value or any(
                isinstance(v, bool) or not isinstance(v, (int, str)) or (isinstance(v, int) and v < 0)
                for v in value):
            raise ValueError(f"{p}: authority.{key} must be a non-empty list of uids or user names")
    elif not (isinstance(value, str) and os.path.isabs(value)):
        raise ValueError(f"{p}: authority.{key} must be an absolute path")


def _load_overlay(p: Path, text: bytes, raw: dict) -> "SiteManifest":
    import copy
    ov = raw.get("overlay")
    base_name, deployment = ov.get("base"), ov.get("deployment")
    if not (isinstance(base_name, str) and base_name and "/" not in base_name and not base_name.endswith(".toml")):
        raise ValueError(f"{p}: overlay.base must be a site name under sites/")
    if not (isinstance(deployment, str) and deployment):
        raise ValueError(f"{p}: overlay.deployment must be named")
    if set(ov) - {"base", "deployment"}:
        raise ValueError(f"{p}: unknown [overlay] keys {sorted(set(ov) - {'base', 'deployment'})}")
    for section, values in raw.items():
        if section == "overlay":
            continue
        allowed = OVERLAY_KEYS.get(section)
        if allowed is None or not isinstance(values, dict):
            raise ValueError(f"{p}: a deployment overlay may not set [{section}]")
        extra = set(values) - allowed
        if extra:
            raise ValueError(f"{p}: a deployment overlay may not set {section}.{sorted(extra)}")
        for key, value in values.items():
            _check_overlay_value(p, key, value)
    base = load_manifest(base_name)
    if base.get("overlay") is not None:
        raise ValueError(f"{p}: overlay.base {base_name!r} is itself an overlay")
    merged = copy.deepcopy(base.raw)
    for section, values in raw.items():
        if section != "overlay":
            merged.setdefault(section, {}).update(values)
    merged["overlay"] = {"base": base_name, "deployment": deployment, "base_manifest_hash": base.manifest_hash}
    h = hashlib.sha256(b"overlay\0" + base.manifest_hash.encode() + b"\0" + text)
    return SiteManifest(name=base.name, plant=base.plant, path=p, raw=merged, manifest_hash=h.hexdigest(),
                        calibration_hash=base.calibration_hash, model_hash=base.model_hash)


def load_manifest(name_or_path: str | Path) -> SiteManifest:
    p = Path(name_or_path)
    if p.suffix != ".toml":
        # a site name, or a deployment overlay's name (<site>.<deployment>)
        p = SITES_DIR / f"{name_or_path}.toml"
    elif not p.is_absolute() and not p.exists():
        p = REPO_ROOT / p
    text = p.read_bytes()
    raw = tomllib.loads(text.decode("utf-8"))
    if "overlay" in raw:
        return _load_overlay(p, text, raw)
    site = raw.get("site", {})
    name = site.get("name") or p.stem
    plant = site.get("plant")
    if plant not in {"helics", "iec61850_sv", "replay"}:
        raise ValueError(f"{p}: site.plant must be helics | iec61850_sv | replay, got {plant!r}")

    def _ref(dotted: str) -> Path | None:
        node: Any = raw
        for part in dotted.split("."):
            node = node.get(part) if isinstance(node, dict) else None
        if node is None:
            return None
        q = Path(node)
        return q if q.is_absolute() else REPO_ROOT / q

    calibration_hash = _sha256_file(_ref("detector.calibration_file")) if _ref("detector.calibration_file") else None
    model_hash = _sha256_file(_ref("detector.model_file")) if _ref("detector.model_file") else None
    h = hashlib.sha256(text)
    h.update(b"\0calibration:" + (calibration_hash or "none").encode())
    h.update(b"\0model:" + (model_hash or "none").encode())
    for dotted in ("detector.model_metadata_file", "site.lab_config"):
        ref = _ref(dotted)
        if ref is not None:
            h.update(f"\0{dotted}:".encode() + (_sha256_file(ref) or "missing").encode())
    return SiteManifest(name=name, plant=plant, path=p, raw=raw, manifest_hash=h.hexdigest(),
                        calibration_hash=calibration_hash, model_hash=model_hash)


_active: SiteManifest | None = None


def set_active_manifest(manifest: SiteManifest) -> None:
    global _active
    _active = manifest


def active_manifest() -> SiteManifest:
    """The manifest this process runs under. Selected by
    set_active_manifest(), else by the DAAISA_SITE environment variable,
    else the co-simulation site. Every entry point should set it
    explicitly; the fallback exists so library code never runs with no
    configuration at all."""
    global _active
    if _active is None:
        _active = load_manifest(os.environ.get("DAAISA_SITE", "cosim-ieee13"))
    return _active
