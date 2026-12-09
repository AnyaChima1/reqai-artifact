"""Detector contract edge cases (ADR 0013, round-3 review findings 1 and 8).

Both directions for every family: a NaN or infinite feature or statistic
scores as anomalous (rule "non_finite") and is never clean recovery
evidence, while a finite in-range reading still scores clean. Plus:
malformed input is a Detection, not an exception; one cutoff; forecaster
windows per node.
"""
from __future__ import annotations

import json
import math

import numpy as np
import pytest

from agents.core.detector import (TOP_SCORE, Detection, MeasurementDetector, band_detection, bounded,
                                  residual_detection)
from agents.core.manifest import load_manifest, set_active_manifest
from agents.core.verify import Observation, sustained_verify

NAN, INF = float("nan"), float("inf")


@pytest.fixture
def site():
    m = load_manifest("replay")
    set_active_manifest(m)
    return m


@pytest.fixture
def det(site):
    return MeasurementDetector(site)


def _cal(site, key):
    return json.loads(site.calibration_path.read_text())[key]


def _quiet(site, key, sigma=0.1):
    c = _cal(site, key)
    return (np.asarray(c["mean"]) + sigma * np.asarray(c["std"])).tolist()


def test_bounded_checks_finiteness_before_clamping():
    # max(0.0, nan) is 0.0 in Python: the old order scored NaN as clean
    assert bounded(NAN) == TOP_SCORE and bounded(INF) == TOP_SCORE and bounded(-INF) == TOP_SCORE
    assert bounded(-3.0) == 0.0 and bounded(1.0) == 0.5


@pytest.mark.parametrize("bad", [NAN, INF, -INF])
def test_zscore_non_finite_feature_is_anomalous(site, det, bad):
    x = _quiet(site, "load-671")
    x[0] = bad
    d = det.score("load-671", x)
    assert d.anomalous and d.score == TOP_SCORE and d.evidence["rule"] == "non_finite"
    assert d.evidence["channels"] == [0]
    clean = det.score("load-671", _quiet(site, "load-671"))
    assert not clean.anomalous and math.isfinite(clean.score)


def test_zscore_nan_in_one_of_many_channels_not_hidden_by_argmax(site, det, tmp_path):
    """np.argmax over [nan, small, ...] used to return the NaN channel with a
    NaN statistic; a NaN in a later channel must not be masked either."""
    for ch in range(6):
        x = _quiet(site, "bus-634")
        x[ch] = NAN
        d = det.score("cold-node", x, calibration_key="bus-634")
        assert d.anomalous and d.evidence["channels"] == [ch]


def test_forecaster_non_finite_and_window_not_poisoned(site, det):
    det.prepare()
    quiet = _quiet(site, "bus-634", 0.0)
    for _ in range(det.window):
        assert not det.score("bus-634", quiet).anomalous
    hot = list(quiet)
    hot[3] = NAN
    d = det.score("bus-634", hot)
    assert d.anomalous and d.detector_id == "stackedgru" and d.evidence["rule"] == "non_finite"
    assert d.model_hash == site.model_hash
    after = det.score("bus-634", quiet)                 # the NaN never entered the window
    assert after.detector_id == "stackedgru" and math.isfinite(after.evidence["value"])


def test_forecaster_windows_are_per_node(site, det):
    """Two nodes that share a calibration key keep separate histories."""
    quiet = _quiet(site, "bus-634", 0.0)
    for _ in range(det.window):
        det.score("node-a", quiet, calibration_key="bus-634")
    assert det.score("node-a", quiet, calibration_key="bus-634").detector_id == "stackedgru"
    first_b = det.score("node-b", quiet, calibration_key="bus-634")
    assert first_b.detector_id == "zscore" and first_b.evidence.get("cold_start")


@pytest.mark.parametrize("bad", [NAN, INF])
def test_band_non_finite(bad):
    d = band_detection("reg", [bad], 0.95, 1.05)
    assert d.anomalous and d.evidence["rule"] == "non_finite"
    assert not band_detection("reg", [1.0], 0.95, 1.05).anomalous


def test_residual_non_finite_both_sides():
    sigma = [0.005, 0.333]
    assert not residual_detection("n", [1.0, 0.0], [1.0, 0.0], sigma).anomalous
    for rep, ref in (([NAN, 0.0], [1.0, 0.0]), ([1.0, 0.0], [1.0, INF]), ([1.0, NAN], [1.0, NAN])):
        d = residual_detection("n", rep, ref, sigma)
        assert d.anomalous and d.evidence["rule"] == "non_finite", (rep, ref)
    # a zero sigma makes the statistic non-finite: anomalous, not 0
    assert residual_detection("n", [1.0], [1.0], [0.0]).anomalous


def test_malformed_input_is_a_detection_not_an_exception(site, det):
    d = det.score("load-671", [1.0, 2.0, 3.0])          # calibration has one channel
    assert d.evidence["rule"] == "malformed_input" and d.malformed and d.anomalous
    d = det.score("nowhere", [1.0], calibration_key="no-such-key")
    assert d.evidence["rule"] == "malformed_input"
    d = det.score("load-671", ["not", "numbers"])
    assert d.evidence["rule"] == "malformed_input"


def test_one_cutoff_from_the_manifest(site, tmp_path):
    text = site.path.read_text().replace("cutoff = 0.5", "cutoff = 0.7", 1)
    p = tmp_path / "cut.toml"
    p.write_text(text)
    m = load_manifest(p)
    d = MeasurementDetector(m)
    assert d.cutoff == 0.7
    c = _cal(site, "load-671")
    # a statistic at 1.5 x threshold scores 0.6: anomalous at 0.5, not at 0.7
    x = [c["mean"][0] + math.sqrt(1.5 * c["threshold"]) * c["std"][0]]
    s = d.score("load-671", x)
    assert 0.55 < s.score < 0.65 and not s.anomalous and s.cutoff == 0.7
    assert Detection(0.6, "x", "k", None, None).anomalous            # default cutoff 0.5
    assert Detection(NAN, "x", "k", None, None).anomalous            # NaN never compares clean


def test_verification_never_counts_non_finite_as_clean(site, det):
    quiet = _quiet(site, "load-671")
    seq = [Observation([NAN], 1.0), Observation(quiet, 2.0), Observation([INF], 3.0), Observation(quiet, 4.0)] * 5
    it = iter(seq)

    def read():
        return next(it, None)
    score = lambda f: det.score("load-671", f)            # noqa: E731
    out = sustained_verify(read, score, required=2, budget_s=2.0, max_reads=len(seq), emit=False)
    assert out["verify_clean"] is False and out["non_finite"] == 10
    # and the other direction: finite quiet readings verify
    it2 = iter([Observation(quiet, float(i)) for i in range(5)])
    out = sustained_verify(lambda: next(it2, None), score, required=3, budget_s=2.0, max_reads=5, emit=False)
    assert out["verify_clean"] is True
    # a scorer that returns NaN (not via the contract) is not clean either
    it3 = iter([Observation(quiet, float(i)) for i in range(5)])
    out = sustained_verify(lambda: next(it3, None), lambda f: Detection(NAN, "x", "k", None, None),
                           required=1, budget_s=2.0, max_reads=5, emit=False)
    assert out["verify_clean"] is False
