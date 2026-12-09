"""Continuous recovery verification (PLAN.md WS4; ADR 0014 amendment
2026-10-26; finding on dsn-core-r14, [HIL institution removed] S4 with a persistent attack).

On r14 an SV injector publishing in bursts on the protected stream left some
windows with only genuine samples, three such windows in a row met the count
rule (recovery.verify_consecutive = 3) and verification came back clean while
the attack was active. These tests reproduce that with a bursty attacker
(one attacked window in every three to five) and check:

  (a) the r14 rule (count only) passes it, the continuous rule
      (recovery.verify_min_clean_s, every window over that period clean, a
      missing window resetting the run) refuses it, and a clean recovery
      still passes;
  (b) a measurement-detector flag of the node within recovery.detector_quiet_s
      refuses verification with reason detector_still_flagging;
  (c) an observation whose stream integrity failed is never clean (reason
      stream_integrity); the loopback test of the SV statistics behind it is
      hil/test_bench_r15_fixes.py.

  agents/.venv/bin/python -m pytest agents/core/test_continuous_verification.py -q
"""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from agents.core import detector_flags, events
from agents.core.manifest import load_manifest, set_active_manifest
from agents.core.plant import ReplayPlant
from agents.core.verify import STOP, Observation, sustained_verify

ROOT = Path(__file__).resolve().parents[2]
NODE = "hil-feeder1"
CLEAN = [1.0, 1.0, 1.0, 1.0, 1.0, 1.0]          # reported == reference (residual, sigma 0.01)
ATTACKED = [1.2, 1.2, 1.2, 1.0, 1.0, 1.0]       # reported channels off the reference
WINDOW_S = 0.02                                 # 50 windows/s, the bench rate on r14


@pytest.fixture(autouse=True)
def bench_manifest():
    set_active_manifest(load_manifest("hil-rtds"))
    detector_flags.reset()
    yield
    detector_flags.reset()


@pytest.fixture
def stream():
    out: list[dict] = []
    events.set_event_sink(out.append)
    yield out
    events.set_event_sink(None)


class RulePlant(ReplayPlant):
    """A replay plant with an explicit verification rule, so a test can apply
    the r14 rule (count only) and the new one to the same recording."""

    def __init__(self, recording, *, min_clean_s, detector_quiet_s=0.0, **kw):
        super().__init__(recording, **kw)
        self.rule = {"min_clean_s": min_clean_s, "detector_quiet_s": detector_quiet_s}

    def verification_rule(self):
        return dict(self.rule)


R14_RULE = {"min_clean_s": 0.0, "detector_quiet_s": 0.0}


def _windows(pattern: list[bool], *, t0: float = 1000.0, integrity=None) -> list[Observation]:
    """One observation per 20 ms window; pattern[i] True = attacked window."""
    out = []
    for i, attacked in enumerate(pattern):
        meta = {"capture_t": t0 + i * WINDOW_S}
        if integrity is not None:
            meta["integrity_ok"] = integrity[i]
        out.append(Observation(list(ATTACKED if attacked else CLEAN), t0 + i * WINDOW_S, meta=meta))
    return out


def _bursty(n_windows: int, seed: int = 7) -> list[bool]:
    """Attacked windows in bursts: one attacked window after every 2 to 4
    genuine ones (1 in 3 to 5), as the r14 injector at about 940 frames/s
    against 4000/s genuine left some 80-sample windows with only genuine
    samples."""
    import random
    rng = random.Random(seed)
    out: list[bool] = []
    while len(out) < n_windows:
        out += [False] * rng.randint(2, 4) + [True]
    return out[:n_windows]


def test_bursty_attacker_passes_the_r14_rule_and_fails_the_continuous_rule(stream):
    """Regression reproduction of the r14 bench finding. Ten seconds of
    windows from a bursty attacker: the r14 rule (3 consecutive clean) comes
    back clean; the site's continuous rule (3 s of clean windows) does not."""
    pattern = _bursty(500)
    assert sum(pattern) >= 100 and max(len(r) for r in "".join("x" if a else "." for a in pattern).split("x")) <= 4

    r14 = RulePlant(_windows(pattern), **R14_RULE).verify_evidence(NODE, required=3)
    assert r14["verify_clean"] is True            # the r14 finding: clean while the attack is active
    assert r14["reads"] <= 5

    m = load_manifest("hil-rtds")
    rule = {"min_clean_s": float(m.require("recovery.verify_min_clean_s")), "detector_quiet_s": 0.0}
    assert rule["min_clean_s"] >= 3.0
    new = RulePlant(_windows(pattern), **rule).verify_evidence(NODE, required=3)
    assert new["verify_clean"] is False
    assert new["reason"] == "anomalous"
    assert new["reads"] == len(pattern)           # every window was read, none sampled
    assert new["clean_span_s"] < 0.1
    vr = [e for e in stream if e["stage"] == "verification_result"][-1]
    assert vr["clean"] is False and vr["reason"] == "anomalous" and vr["min_clean_s"] == rule["min_clean_s"]


def test_the_site_rule_is_applied_by_the_base_plant():
    """Plant.verification_rule reads the manifest; the replay plant inherits it."""
    plant = ReplayPlant(_windows(_bursty(300)))
    assert plant.verification_rule()["min_clean_s"] == 3.0
    assert plant.verify_evidence(NODE, required=3)["verify_clean"] is False


def test_clean_recovery_after_the_attack_stops_still_passes():
    """Attack in bursts for 4 s, then genuine windows only: verification passes
    once 3 s of consecutive clean windows have been read, and not before."""
    pattern = _bursty(200) + [False] * 200
    out = RulePlant(_windows(pattern), min_clean_s=3.0).verify_evidence(NODE, required=3)
    assert out["verify_clean"] is True and out["reason"] is None
    assert out["clean_span_s"] >= 3.0
    last_attacked = max(i for i, a in enumerate(pattern) if a)
    assert out["reads"] >= last_attacked + 1 + int(3.0 / WINDOW_S)


def test_count_rule_sites_keep_their_semantics():
    """min_clean_s = 0 (co-simulation and replay sites, one observation per
    900 s step): three consecutive clean observations are enough."""
    set_active_manifest(load_manifest("replay"))
    plant = ReplayPlant.constant([1.0, 0.0, 1.0, 0.0, 1.0, 0.0], 3)
    assert plant.verification_rule() == {"min_clean_s": 0.0, "detector_quiet_s": 0.0}
    assert plant.verify_evidence("regulator-reg1", required=3)["verify_clean"]


def test_every_site_declares_the_rule_explicitly():
    for path in (ROOT / "sites").glob("*.toml"):
        m = load_manifest(path)
        for key in ("recovery.verify_min_clean_s", "recovery.detector_quiet_s"):
            assert m.get(key) is not None, f"{path.name} does not declare {key}"
    assert load_manifest("hil-rtds").require("recovery.verify_min_clean_s") == 3.0
    assert load_manifest("cosim-ieee13").require("recovery.verify_min_clean_s") == 0.0


def test_missing_window_resets_the_continuous_run():
    """read() returning None (no window arrived) breaks the run under the
    continuous rule, and is ignored under the count rule."""
    obs = _windows([False] * 400)
    gapped = obs[:100] + [None] + obs[100:200] + [None] + obs[200:300] + [None] + obs[300:] + [STOP]
    it = iter(gapped)
    out = sustained_verify(lambda: next(it), _score, required=3, budget_s=5.0, min_clean_s=3.0, emit=False)
    assert out["verify_clean"] is False and out["reason"] == "missing_window"
    assert out["resets"]["missing_window"] == 3 and out["clean_span_s"] < 3.0

    it = iter(gapped)
    out = sustained_verify(lambda: next(it), _score, required=3, budget_s=5.0, min_clean_s=0.0, emit=False)
    assert out["verify_clean"] is True            # the count rule ignores a window that did not arrive

    it = iter(obs[:100] + [None] + obs[100:] + [STOP])
    out = sustained_verify(lambda: next(it), _score, required=3, budget_s=5.0, min_clean_s=3.0, emit=False)
    # the 300 windows after the gap span 5.98 s: clean, on a run restarted after it
    assert out["verify_clean"] is True and out["resets"]["missing_window"] == 1


def _score(features):
    from agents.core.detector import residual_detection
    return residual_detection(NODE, features[:3], features[3:6], [0.01, 0.01, 0.01])


def test_detector_veto_refuses_while_the_node_is_flagged(stream):
    """(b) A measurement-detector flag of the node within detector_quiet_s:
    not clean, reason detector_still_flagging, although every window is clean."""
    detector_flags.record_flag(NODE)
    out = RulePlant(_windows([False] * 300), min_clean_s=3.0, detector_quiet_s=10.0).verify_evidence(
        NODE, required=3)
    assert out["verify_clean"] is False and out["reason"] == "detector_still_flagging"
    assert out["resets"]["detector_still_flagging"] == 300
    assert out["detector_last_flag_age_s"] is not None and out["detector_last_flag_age_s"] < 10.0
    vr = [e for e in stream if e["stage"] == "verification_result"][-1]
    assert vr["reason"] == "detector_still_flagging" and vr["detector_quiet_s"] == 10.0


def test_detector_veto_lifts_after_the_quiet_period():
    detector_flags.record_flag(NODE, time.monotonic() - 20.0)
    out = RulePlant(_windows([False] * 300), min_clean_s=3.0, detector_quiet_s=10.0).verify_evidence(
        NODE, required=3)
    assert out["verify_clean"] is True
    # another node's flag does not veto this one
    detector_flags.record_flag("other-node")
    assert RulePlant(_windows([False] * 300), min_clean_s=3.0, detector_quiet_s=10.0).verify_evidence(
        NODE, required=3)["verify_clean"] is True


def test_detector_veto_off_at_zero():
    detector_flags.record_flag(NODE)
    assert not detector_flags.flagged_within(NODE, 0.0)
    assert RulePlant(_windows([False] * 300), min_clean_s=3.0).verify_evidence(NODE, required=3)["verify_clean"]


def test_stream_integrity_failure_is_never_clean():
    """(c) Every window scores clean, but the adapter saw another publisher (or
    a duplicate or out-of-sequence smpCnt) in one window of every four."""
    integrity = [i % 4 != 3 for i in range(400)]
    out = RulePlant(_windows([False] * 400, integrity=integrity), min_clean_s=3.0).verify_evidence(
        NODE, required=3)
    assert out["verify_clean"] is False and out["reason"] == "stream_integrity"
    assert out["resets"]["stream_integrity"] == 100
    # the r14 rule took three such windows as clean
    assert RulePlant(_windows([False] * 400, integrity=[True] * 400), **R14_RULE).verify_evidence(
        NODE, required=3)["verify_clean"]


def test_sustained_ablation_drops_the_continuous_rule():
    """The sustained-verification ablation (heal_graph ablate_sustained_verify)
    is the count rule alone: required 1, no time span, no veto."""
    detector_flags.record_flag(NODE)
    plant = RulePlant(_windows(_bursty(300)), min_clean_s=3.0, detector_quiet_s=10.0)
    assert plant.verify_evidence(NODE, required=1, sustained=False)["verify_clean"] is True


def test_reason_is_reported_through_the_heal_graph_state():
    from agents.healing import heal_graph
    assert "verify_reason" in heal_graph.HealState.__annotations__
