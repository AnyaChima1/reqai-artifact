"""One sustained-verification routine for every plant (PLAN.md WS3, WS4).

The harmonization audit found five verifiers: HELICS (channel 0 only,
std fixed at 0.02, threshold 9), bench (model.score against 0.5), the file
observer, the novelty twin and an offline replay. Recovery evidence must
come from the same detector that raised the incident (DP5), or from the
node's declared verification detector, so every verifier here scores
through agents/core/detector.py.

`sustained_verify` is plant-neutral: it takes a `read()` that returns one
observation (or None when nothing arrived, or STOP when the plant has no
further observations) and a `score()` that returns a Detection, and
requires `required` consecutive clean, fresh observations within its
budget. A stale observation resets the streak exactly as a dirty one does;
an invalid one (no features) always does, and so does one with a NaN or
infinite value (counted as `non_finite`; the detectors also score such a
value as anomalous, so it is not clean by either route). Every fresh observation bumps the
shared observation-version cell under the commit-point lock
(reintegration_commit.record_observation), so the commit point can tell
whether anything new arrived after verification finished. The only caller
is agents/core/plant.py's Plant.verify_evidence, which every plant adapter
inherits (ADR 0014).

Continuous verification (ADR 0014 amendment 2026-10-26). On dsn-core-r14 an
SV injector publishing in bursts on the [HIL institution removed] bench left some windows
with only genuine samples; three of them in a row met the count rule and
verification came back clean while the attack was active and the reflex
detector was still flagging the node. Three checks close that:
min_clean_s (recovery.verify_min_clean_s) makes the clean run cover a period
of observation time, every window in it read and clean, a missing window
resetting it; veto (the reflex detector flagged the node within
recovery.detector_quiet_s, agents/core/detector_flags.py) resets it with
reason detector_still_flagging; and an observation the adapter marks
integrity_ok False resets it with reason stream_integrity.

`lag_steps` is the freshness ablation: the verifier stops insisting on
current evidence. It scores the observation from N reads ago instead of
the current one, and a stale observation counts instead of resetting the
streak (it still does not bump the observation version).
"""
from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Callable

from agents.core import events
from agents.core.detector import Detection, measurement_detector
from agents.core.manifest import active_manifest


STOP = object()  # read() returns this when the plant has no further observations


@dataclass
class Observation:
    features: list
    plant_time_s: float | None
    fresh: bool = True
    # adapter-specific provenance (source sequence, source time), never scored
    meta: dict = field(default_factory=dict)


def sustained_verify(read: Callable[[], Observation | None], score: Callable[[list], Detection], *,
                     required: int, budget_s: float, version_cell: list | None = None,
                     lag_steps: int = 0, max_reads: int | None = None, node_id: str | None = None,
                     incident: str | None = None, emit: bool = True,
                     on_sample: Callable[[Observation, bool], None] | None = None,
                     event_fields: dict | None = None, min_clean_s: float = 0.0,
                     veto: Callable[[], bool] | None = None) -> dict:
    """on_sample(obs, accepted) is called for every valid observation once
    its freshness is decided, before it is scored (scenario instrumentation,
    e.g. the file plant's stale-observation challenge). event_fields are
    added to the verification_result event.

    min_clean_s > 0 is the continuous rule (recovery.verify_min_clean_s):
    the clean run must also span at least min_clean_s seconds of observation
    time (the capture time in obs.meta["capture_t"], else the read time), and
    read() returning None (no window arrived) resets it as a missing window.
    0 keeps the count rule alone, for plants with one observation per long
    step. veto() returning True (the measurement detector flagged the node
    within recovery.detector_quiet_s) resets the run, and so does an
    observation whose obs.meta["integrity_ok"] is False (a foreign or test
    publisher, or a duplicate or out-of-sequence sample counter, on the
    protected stream during the window). The result's "reason" is None when
    clean, else the cause of the last reset, or "insufficient_clean_run"
    when the budget ended without one."""
    from agents.healing import reintegration_commit

    deadline = time.monotonic() + budget_s
    consecutive = 0
    reads = 0
    history: list = []
    last: Detection | None = None
    last_features = None
    last_plant_time = None
    non_finite = 0
    streak_t0 = None
    span = 0.0
    last_reset = None
    counts = {"missing_window": 0, "detector_still_flagging": 0, "stream_integrity": 0}

    def reset(why):
        nonlocal consecutive, streak_t0, span, last_reset
        consecutive, streak_t0, span, last_reset = 0, None, 0.0, why
        if why in counts:
            counts[why] += 1

    def done() -> bool:
        return consecutive >= required and (min_clean_s <= 0 or span >= min_clean_s)

    while time.monotonic() < deadline and (max_reads is None or reads < max_reads):
        obs = read()
        if obs is STOP:
            break
        if obs is None:
            if min_clean_s > 0 and consecutive:
                reset("missing_window")
            continue
        reads += 1
        if not obs.features:
            reset("no_features")
            continue
        accepted = obs.fresh or lag_steps > 0
        if on_sample is not None:
            on_sample(obs, accepted)
        if not accepted:
            reset("stale")
            continue
        if obs.fresh and version_cell is not None:
            reintegration_commit.record_observation(version_cell)
        history.append(obs.features)
        features = history[-(lag_steps + 1)] if lag_steps and len(history) > lag_steps else obs.features
        if not _all_finite(features):
            # round-3 review: a NaN or infinite reading is never clean evidence
            non_finite += 1
            reset("non_finite")
            continue
        try:
            det = score(features)
        except ValueError:
            reset("score_error")
            continue
        last, last_features, last_plant_time = det, features, obs.plant_time_s
        if (obs.meta or {}).get("integrity_ok") is False:
            reset("stream_integrity")
        elif veto is not None and veto():
            reset("detector_still_flagging")
        elif det.anomalous or not math.isfinite(det.score):
            reset("anomalous")
        else:
            t_obs = (obs.meta or {}).get("capture_t")
            t_obs = time.monotonic() if t_obs is None else float(t_obs)
            if streak_t0 is None:
                streak_t0 = t_obs
            span = t_obs - streak_t0
            consecutive += 1
            if done():
                break
    clean = done()
    reason = None if clean else (last_reset or ("no_observations" if reads == 0 else "insufficient_clean_run"))
    result = {"verify_clean": clean, "verify_live_score": last.score if last else None,
              "verify_live_features": last_features, "consecutive_clean": consecutive,
              "required": required, "reads": reads, "plant_time_s": last_plant_time, "non_finite": non_finite,
              "detection": last.as_record() if last else None, "reason": reason,
              "clean_span_s": span, "min_clean_s": min_clean_s, "resets": dict(counts)}
    if emit:
        # `required` is the site's declared requirement, `required_used` what
        # this run applied (they differ only under the sustained-verification
        # ablation), so observed metrics judge against the declared rule.
        declared = int(active_manifest().get("recovery.verify_consecutive", required))
        events.emit("verification_result", clean=clean, consecutive_clean=consecutive, required=declared,
                    required_used=required, node_id=node_id, incident=incident, reason=reason,
                    clean_span_s=round(span, 6), min_clean_s=min_clean_s, resets=dict(counts),
                    **(event_fields or {}))
    return result


def _all_finite(features) -> bool:
    try:
        return all(math.isfinite(float(v)) for v in features)
    except (TypeError, ValueError):
        return False


def detector_score_fn(node_id: str, calibration_key: str | None = None):
    detector = measurement_detector(active_manifest())
    return lambda features: detector.score(node_id, features, calibration_key)


def verification_spec(node_id: str) -> dict | None:
    """The site manifest's declared recovery-evidence detector for a node
    ([detector.verification."<node>"]), or None to verify with the
    detection detector itself."""
    return (active_manifest().get("detector.verification") or {}).get(node_id)


def needs_reference(node_id: str) -> bool:
    """True when the node's evidence is a residual against an independent
    measurement, so an observation is [reported..., reference...]."""
    return (verification_spec(node_id) or {}).get("family") == "residual"


def verification_score_fn(node_id: str, calibration_key: str | None = None):
    spec = verification_spec(node_id)
    if spec and spec.get("family") == "residual":
        from agents.core.detector import residual_detection
        sigma = spec["sigma"]
        n = len(sigma)
        return lambda f: residual_detection(node_id, f[:n], f[n:2 * n], sigma)
    return detector_score_fn(node_id, calibration_key)
