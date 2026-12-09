"""The detector contract (PLAN.md WS3, ADR 0013).

Every caller that turns an observation into an anomaly score uses this
module: the reflex graph's perceive node, recovery verification, the bench
runners and the evaluation harnesses. The harmonization audit found eight
callers scoring through agents.perception.model.score directly and a hidden
switch that picked the model by channel count.

Contract. `MeasurementDetector.score(node_id, features, calibration_key)`
returns a `Detection`:
  score            in [0, 1); 0.5 is the decision boundary (z / (1 + z) of
                   the statistic over its calibrated threshold)
  detector_id      which scorer produced it ("zscore" or "stackedgru")
  model_hash       sha256 of the forecaster model, when it scored
  calibration_hash sha256 of the calibration file used
  calibration_key  which calibration entry
  evidence         the raw statistic, its threshold, the arg-max channel

Non-finite inputs (round-3 review). A NaN or infinite feature, or a
statistic that comes out non-finite, scores as anomalous (just below 1,
evidence rule "non_finite") in every family: z-score, forecaster, band and
residual. It never scores 0 and never counts as clean recovery evidence. A
malformed input (unknown calibration key, wrong channel count) returns a
Detection with evidence rule "malformed_input" instead of raising; the
reflex graph escalates it to a human rather than isolating on it.

One cutoff. `Detection.anomalous` compares the score with the Detection's
own `cutoff`, which the measurement detector takes from the manifest's
`detector.cutoff`; the reflex graph uses the same value. The cutoff must
be a finite number with 0 < cutoff < TOP_SCORE (`validate_cutoff`, checked
when the detector is built, round-3 review finding 6): a cutoff of 0 or
below flags every reading, and one at or above TOP_SCORE would let a
non-finite or malformed reading, which scores TOP_SCORE, pass as quiet.

Registered models (WS9). With `detector.require_registered_model`, the
forecaster's bytes are verified against the ledger when the detector is
built (agent start-up, `agents.graph.build_graph`), and a verified copy is
kept in a local cache; scoring never calls the ledger. If the ledger is
unreachable at start-up a cached verified copy of the same bytes is used,
otherwise the detector refuses to start.

Family selection is declared in the site manifest (`detector.measurement`):
  "zscore": calibrated max(z^2) on every call;
  "hybrid": z-score while a node's window fills (cold start), then the
            forecaster, for nodes whose calibration has exactly
            `detector.forecaster_features` channels. Nodes with another
            channel count are z-score by declaration, recorded in each
            Detection's detector_id, never silently.

The protocol family (GOOSE consistency rules) is `ProtocolDetector` below,
shared by the bench inline filter and the bench GOOSE oversight runner.
"""
from __future__ import annotations

import json
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field

import numpy as np

from agents.core.manifest import SiteManifest, active_manifest


TOP_SCORE = 1.0 - 1e-12        # the score of a non-finite or malformed input


def validate_cutoff(value, where: str = "detector.cutoff") -> float:
    """The cutoff as a float, or ValueError unless finite and 0 < c < TOP_SCORE."""
    if isinstance(value, bool):
        raise ValueError(f"{where} must be a number, got {value!r}")
    try:
        c = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{where} must be a number, got {value!r}") from None
    if not np.isfinite(c) or not (0.0 < c < TOP_SCORE):
        raise ValueError(f"{where} must be finite with 0 < cutoff < {TOP_SCORE!r}, got {value!r}")
    return c


def bounded(x: float) -> float:
    """z / (1 + z) for z >= 0. The finiteness check comes first: max(0, nan)
    returns 0 in Python, which used to score a NaN statistic as clean."""
    x = float(x)
    if not np.isfinite(x):
        return TOP_SCORE
    x = max(0.0, x)
    return x / (1.0 + x)


@dataclass
class Detection:
    score: float
    detector_id: str
    calibration_key: str
    calibration_hash: str | None
    model_hash: str | None
    evidence: dict = field(default_factory=dict)
    cutoff: float = 0.5

    @property
    def anomalous(self) -> bool:
        # a NaN score compares False with everything: treat it as anomalous
        return not (self.score < self.cutoff)

    @property
    def malformed(self) -> bool:
        return self.evidence.get("rule") == "malformed_input"

    def as_record(self) -> dict:
        return {"score": self.score, "detector_id": self.detector_id, "calibration_key": self.calibration_key,
                "calibration_hash": self.calibration_hash, "model_hash": self.model_hash,
                "evidence": self.evidence, "cutoff": self.cutoff}


def _non_finite_channels(x: np.ndarray) -> list[int]:
    return [int(i) for i in np.flatnonzero(~np.isfinite(x))]


def non_finite_detection(detector_id: str, key: str, calibration_hash: str | None, model_hash: str | None,
                         channels: list[int], where: str, cutoff: float = 0.5) -> Detection:
    return Detection(TOP_SCORE, detector_id, key, calibration_hash, model_hash,
                     {"rule": "non_finite", "where": where, "channels": channels}, cutoff)


def malformed_detection(detector_id: str, key: str, calibration_hash: str | None, reason: str,
                        cutoff: float = 0.5) -> Detection:
    return Detection(TOP_SCORE, detector_id, key, calibration_hash, None,
                     {"rule": "malformed_input", "reason": reason}, cutoff)


class MeasurementDetector:
    def __init__(self, manifest: SiteManifest):
        self.manifest = manifest
        self.family = manifest.require("detector.measurement")
        if self.family not in ("zscore", "hybrid"):
            raise ValueError(f"unknown measurement detector family {self.family!r}")
        cal_path = manifest.calibration_path
        if cal_path is None or not cal_path.exists():
            raise FileNotFoundError(f"site {manifest.name}: calibration file {cal_path} not found")
        self.calibration_path = cal_path
        self._calibration = json.loads(cal_path.read_text())
        self.calibration_hash = manifest.calibration_hash
        self.default_key = manifest.get("detector.calibration_key")
        self.cutoff = validate_cutoff(manifest.get("detector.cutoff", 0.5), f"site {manifest.name}: detector.cutoff")
        self._windows: dict[str, deque] = {}
        self._lock = threading.Lock()
        self._forecaster = None
        self._model_bytes: bytes | None = None
        self.model_source: str | None = None
        if self.family == "hybrid":
            self.window = int(manifest.require("detector.forecaster_window"))
            self.n_features = int(manifest.require("detector.forecaster_features"))
            # start-up: the registry check (if required) happens here, never per decision
            self._model_bytes, self.model_source = self._verified_model_bytes()

    # -- calibration ---------------------------------------------------------
    def entry(self, key: str) -> dict:
        if key not in self._calibration:
            raise KeyError(f"no calibration entry {key!r} in {self.calibration_path} "
                           f"(available: {sorted(self._calibration)})")
        return self._calibration[key]

    # -- scoring -------------------------------------------------------------
    def _zscore(self, key: str, x: np.ndarray) -> tuple[float, dict]:
        e = self.entry(key)
        mean = np.asarray(e["mean"], dtype=np.float64)
        std = np.asarray(e["std"], dtype=np.float64)
        if x.shape != mean.shape:
            raise ValueError(f"calibration {key!r} expects {mean.shape[0]} channel(s), got {x.shape[0]}")
        threshold = float(e["threshold"])
        bad = _non_finite_channels(x)
        if bad:
            return TOP_SCORE, {"rule": "non_finite", "where": "features", "channels": bad}
        with np.errstate(all="ignore"):
            z2 = ((x - mean) / std) ** 2
        bad = _non_finite_channels(z2)
        if bad or not np.isfinite(threshold) or threshold <= 0:
            return TOP_SCORE, {"rule": "non_finite", "where": "statistic", "channels": bad}
        ch = int(np.argmax(z2))
        stat = float(z2[ch])
        return bounded(stat / threshold), {"statistic": "max_z2", "value": stat, "threshold": threshold, "channel": ch}

    def _verified_model_bytes(self) -> tuple[bytes | None, str | None]:
        """WS9: with detector.require_registered_model = true the forecaster
        loads only if the model authority registered its hash on the ledger
        (agents/core/model_registry.py), for this kind and site. Runs once,
        when the detector is built at start-up, so the reflex path never
        depends on the ledger. The session is built from the exact bytes
        whose hash was checked (no time-of-check/time-of-use gap), and a
        verified copy is cached so a restart without the ledger can still
        start on the same bytes. Returns (bytes or None, "ledger" | "cache" |
        None)."""
        if not self.manifest.get("detector.require_registered_model", False):
            return None, None
        import os
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from agents.core.manifest import private_runtime_dir
        from agents.core.model_registry import VerifiedModelCache, verify_loadable_cached
        rpc = os.environ.get("DAAISA_LEDGER_RPC") or self.manifest.get("audit.ledger_rpc")
        key_hex = os.environ.get("DAAISA_MODEL_AUTHORITY_PUBKEY") or self.manifest.get("detector.model_authority_pubkey")
        if not key_hex:
            raise PermissionError("require_registered_model set but no model authority key configured")
        cache = VerifiedModelCache(private_runtime_dir(self.manifest) / "model-cache")
        _, _, data, source = verify_loadable_cached(
            self.manifest.model_path, rpc or None, Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex)),
            cache, kind="forecaster", site=self.manifest.name)
        return data, source

    def prepare(self) -> None:
        """Builds the forecaster session now (agent start-up) instead of at
        the first forecast. A no-op for the z-score family."""
        if self.family == "hybrid":
            self._get_forecaster()

    def _get_forecaster(self):
        if self._forecaster is None:
            import onnxruntime as ort
            opts = ort.SessionOptions()
            opts.intra_op_num_threads = 1
            opts.inter_op_num_threads = 1
            opts.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
            model_path = self.manifest.model_path
            meta = json.loads(self.manifest.resolve_path("detector.model_metadata_file").read_text())
            source = self._model_bytes if self._model_bytes is not None else str(model_path)
            session = ort.InferenceSession(source, sess_options=opts, providers=["CPUExecutionProvider"])
            self._forecaster = (session, float(meta["int8"]["threshold"]),
                                np.asarray(meta["normalization"]["mean"], dtype=np.float64),
                                np.asarray(meta["normalization"]["std"], dtype=np.float64),
                                session.get_inputs()[0].name)
        return self._forecaster

    def node_family(self, node_id: str) -> str:
        """Per-node override declared in the manifest ([detector.node_family]),
        e.g. the physics band rule for the regulator experiments."""
        return (self.manifest.get("detector.node_family") or {}).get(node_id, self.family)

    def score(self, node_id: str, features, calibration_key: str | None = None) -> Detection:
        key = calibration_key or self.default_key or node_id
        try:
            x = np.asarray(features, dtype=np.float64).reshape(-1)
        except (TypeError, ValueError) as e:
            return malformed_detection(self.family, key, self.calibration_hash, f"features: {e}", self.cutoff)
        if self.node_family(node_id) == "band":
            try:
                return band_detection(node_id, x, float(self.manifest.require("detector.band_low_pu")),
                                      float(self.manifest.require("detector.band_high_pu")), cutoff=self.cutoff)
            except IndexError as e:
                return malformed_detection("band_rule", "band", None, f"features: {e}", self.cutoff)
        if self.family == "zscore" or x.shape[0] != getattr(self, "n_features", -1):
            return self._zscore_detection(key, x)
        with self._lock:
            # windows are per node (round-3 review: keying them by calibration
            # key mixed the histories of nodes that share one calibration)
            buf = self._windows.setdefault(node_id, deque(maxlen=self.window))
            if not np.all(np.isfinite(x)):
                # never let a non-finite reading into the forecaster's window
                return non_finite_detection("zscore" if len(buf) < self.window else "stackedgru", key,
                                            self.calibration_hash,
                                            None if len(buf) < self.window else self.manifest.model_hash,
                                            _non_finite_channels(x), "features", self.cutoff)
            if len(buf) < self.window:
                det = self._zscore_detection(key, x)
                if not det.malformed:
                    buf.append(x)
                det.evidence["cold_start"] = True
                return det
            window_raw = np.array(buf, dtype=np.float64)
            buf.append(x)
        session, threshold, mean, std, input_name = self._get_forecaster()
        win = ((window_raw - mean) / std).astype(np.float32).reshape(1, self.window, self.n_features)
        pred = session.run(None, {input_name: win})[0][0].astype(np.float64)
        with np.errstate(all="ignore"):
            err = float(np.mean((pred - (x - mean) / std) ** 2))
        if not np.isfinite(err) or not np.isfinite(threshold) or threshold <= 0:
            return non_finite_detection("stackedgru", key, self.calibration_hash, self.manifest.model_hash,
                                        _non_finite_channels(pred), "statistic", self.cutoff)
        return Detection(bounded(err / threshold), "stackedgru", key, self.calibration_hash,
                         self.manifest.model_hash, {"statistic": "forecast_mse", "value": err, "threshold": threshold},
                         self.cutoff)

    def _zscore_detection(self, key: str, x: np.ndarray) -> Detection:
        try:
            s, ev = self._zscore(key, x)
        except (KeyError, ValueError) as e:
            return malformed_detection("zscore", key, self.calibration_hash, str(e), self.cutoff)
        return Detection(s, "zscore", key, self.calibration_hash, None, ev, self.cutoff)

    def reset(self) -> None:
        with self._lock:
            self._windows.clear()


_detectors: dict[str, MeasurementDetector] = {}
_detector_lock = threading.Lock()


def measurement_detector(manifest: SiteManifest | None = None) -> MeasurementDetector:
    manifest = manifest or active_manifest()
    with _detector_lock:
        d = _detectors.get(manifest.manifest_hash)
        if d is None:
            d = MeasurementDetector(manifest)
            _detectors[manifest.manifest_hash] = d
        return d


def reset_detectors() -> None:
    with _detector_lock:
        _detectors.clear()


# --- protocol family ----------------------------------------------------------

def _norm_mac(mac: str) -> str:
    """Bare lowercase hex, so "00:1B:B9:AA:BB:CC", "00-1b-..." and the
    decoder's "001bb9aabbcc" all compare equal."""
    return mac.lower().replace("-", "").replace(":", "")


@dataclass
class ProtocolRules:
    allowed_src_macs: set = field(default_factory=set)
    allowed_gocb_refs: set = field(default_factory=set)
    stnum_monotonic: bool = True
    max_rate_hz: float = 0.0
    level: int = 1


class ProtocolDetector:
    """GOOSE consistency rules over decoded frame fields. Level 1: source
    MAC allowlist. Level 2 adds: unknown gocbRef, stNum regression per
    (source, gocbRef), rate flood. Returns a Detection with score 1.0 on a
    violation (evidence carries the rule) and 0.0 otherwise."""

    def __init__(self, rules: ProtocolRules):
        self.rules = ProtocolRules({_norm_mac(m) for m in rules.allowed_src_macs}, set(rules.allowed_gocb_refs),
                                   rules.stnum_monotonic, rules.max_rate_hz, rules.level)
        self._last_stnum: dict = {}
        self._rate: dict = defaultdict(lambda: deque(maxlen=256))

    def check(self, src_mac: str, gocb_ref: str, st_num: int, now: float | None = None) -> Detection:
        src = _norm_mac(src_mac)
        r = self.rules
        reason = None
        if r.allowed_src_macs and src not in r.allowed_src_macs:
            reason = "foreign-src-mac"
        elif r.level >= 2:
            key = (src, gocb_ref)
            if r.allowed_gocb_refs and gocb_ref not in r.allowed_gocb_refs:
                reason = "unknown-gocbref"
            if reason is None and r.stnum_monotonic:
                last = self._last_stnum.get(key)
                if last is not None and st_num < last:
                    reason = "stnum-regression"
                else:
                    self._last_stnum[key] = max(last or 0, st_num)
            if reason is None and r.max_rate_hz > 0:
                t = time.monotonic() if now is None else now
                win = self._rate[key]
                win.append(t)
                if sum(1 for x in win if x >= t - 1.0) > r.max_rate_hz:
                    reason = "rate-flood"
        score = 1.0 if reason else 0.0
        return Detection(score, f"goose_rules_l{r.level}", "protocol", None, None,
                         {"rule": reason or "clean", "src_mac": src, "gocb_ref": gocb_ref, "st_num": st_num})


# --- physics-rule family ------------------------------------------------------

def band_detection(node_id: str, values, low: float, high: float, channel: int = 0,
                   cutoff: float = 0.5) -> Detection:
    """Engineering voltage-band rule (ANSI C84.1 range A by default in the
    co-simulation manifest): score 1.0 outside [low, high] on `channel`,
    0.0 inside, and just below 1 (rule "non_finite") for a NaN or infinite
    reading. Used by the regulator experiments for detection and for
    recovery verification alike, so both come from one detector."""
    v = float(values[channel])
    if not np.isfinite(v):
        return Detection(TOP_SCORE, "band_rule", "band", None, None,
                         {"rule": "non_finite", "where": "features", "channels": [channel],
                          "low": low, "high": high}, cutoff)
    outside = not (low <= v <= high)
    return Detection(1.0 if outside else 0.0, "band_rule", "band", None, None,
                     {"statistic": "voltage_pu", "value": v, "low": low, "high": high, "channel": channel}, cutoff)


# --- redundancy-residual family (recovery evidence for measurement attacks) ---

def residual_detection(node_id: str, reported, reference, sigma, cutoff: float = 0.5) -> Detection:
    """Agreement between the reported measurement and an independent
    measurement of the same quantity. sigma is the per-channel measurement
    accuracy (instrument class), so the statistic is max z^2 of the
    disagreement and 9.0 (3 sigma) is the boundary, the same scale as the
    calibrated z-score. Invariant to where the plant operates, so the
    response's own effect on the operating point (isolation, regulator tap
    moves) does not read as an anomaly. A non-finite reported or reference
    value, or a non-finite residual, scores as anomalous (rule "non_finite")."""
    r = np.asarray(reported, dtype=np.float64).reshape(-1)
    q = np.asarray(reference, dtype=np.float64).reshape(-1)
    s = np.asarray(sigma, dtype=np.float64).reshape(-1)
    if not (r.shape == q.shape == s.shape):
        raise ValueError(f"residual shapes differ: {r.shape} {q.shape} {s.shape}")
    bad = sorted(set(_non_finite_channels(r)) | set(_non_finite_channels(q)))
    if bad:
        return Detection(TOP_SCORE, "residual", "residual", None, None,
                         {"rule": "non_finite", "where": "features", "channels": bad}, cutoff)
    with np.errstate(all="ignore"):
        z2 = ((r - q) / s) ** 2
    bad = _non_finite_channels(z2)
    if bad:
        return Detection(TOP_SCORE, "residual", "residual", None, None,
                         {"rule": "non_finite", "where": "statistic", "channels": bad}, cutoff)
    ch = int(np.argmax(z2))
    stat = float(z2[ch])
    return Detection(bounded(stat / 9.0), "residual", "residual", None, None,
                     {"statistic": "max_residual_z2", "value": stat, "threshold": 9.0, "channel": ch}, cutoff)
