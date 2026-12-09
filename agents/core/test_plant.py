"""Plant adapter protocol (PLAN.md WS4 "done when", ADR 0014).

Exactly one implementation of evidence verification: every adapter inherits
Plant.verify_evidence, which runs agents/core/verify.sustained_verify with
the node's declared verification detector, and no module re-implements it.
Each adapter has one confirm_effect, and an unavailable readback is recorded
as unconfirmed. The file-observer challenges (E3 freshness and sustained
scenarios) keep their semantics through the one verifier.
"""
from __future__ import annotations

import ast
import json
import threading
import time
from pathlib import Path

import pytest

from agents.core import events
from agents.core.manifest import load_manifest, set_active_manifest
from agents.core.plant import (ADAPTERS, CONFIRMED, NOT_CONFIRMED, UNAVAILABLE, EffectConfirmation, Plant,
                               PlantAdapter, ReplayPlant, adapter_entry)
from agents.core.verify import Observation

ROOT = Path(__file__).resolve().parents[2]
IN_BAND = [1.0, 0.0, 1.0, 0.0, 1.0, 0.0]
OUT_OF_BAND = [0.90, 0.0, 1.0, 0.0, 1.0, 0.0]


@pytest.fixture
def stream():
    out: list[dict] = []
    events.set_event_sink(out.append)
    yield out
    events.set_event_sink(None)


def _sources():
    for base in ("agents", "hil", "simulation", "deploy", "console"):
        for p in (ROOT / base).rglob("*.py"):
            rel = str(p.relative_to(ROOT))
            if "/.venv/" in rel or "node_modules" in rel or "__pycache__" in rel:
                continue
            yield rel, p


def test_one_verification_implementation():
    """verify_evidence is defined only by the base class, sustained_verify
    only in agents/core/verify.py, and the old per-plant verifiers are gone."""
    defs = {"verify_evidence": [], "sustained_verify": []}
    for rel, p in _sources():
        tree = ast.parse(p.read_text(), rel)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in defs:
                defs[node.name].append(rel)
    # plant.py holds the Protocol declaration and the one implementation (Plant)
    assert set(defs["verify_evidence"]) == {"agents/core/plant.py"}, defs
    assert defs["sustained_verify"] == ["agents/core/verify.py"], defs
    for rel, p in _sources():
        text = p.read_text()
        for gone in ("def helics_verify_fn", "def make_source_verify", "live_verify_ctx="):
            assert gone not in text or rel == "agents/core/test_plant.py", f"{rel}: {gone}"


def test_every_site_plant_has_a_registered_adapter():
    for path in (ROOT / "sites").glob("*.toml"):
        m = load_manifest(path)
        entry = adapter_entry(m.plant)
        assert entry.plant == m.plant
    assert adapter_entry("replay").runner is None            # test-only, refused by daaisa-agent
    assert adapter_entry("helics", "file_observer").runner == "agents.healing.plant_session"
    with pytest.raises(ValueError):
        adapter_entry("iec61850_sv", "file_observer")
    assert set(ADAPTERS) == {"helics", "file_observer", "bench", "replay"}


def test_adapters_satisfy_the_protocol():
    from agents.healing.plant_session import FileObserverPlant
    from agents.stack import SourcePlant
    from hil.bench_plant import BenchPlant
    for cls in (ReplayPlant, SourcePlant, BenchPlant, FileObserverPlant):
        assert issubclass(cls, Plant)
        assert "verify_evidence" not in cls.__dict__
        assert "confirm_effect" in cls.__dict__ or cls is SourcePlant   # SourcePlant: unavailable by design
    assert isinstance(ReplayPlant([]), PlantAdapter)


def test_replay_verification_uses_the_manifest_band_detector(stream):
    set_active_manifest(load_manifest("replay"))
    plant = ReplayPlant.constant(IN_BAND, 3)
    out = plant.verify_evidence("regulator-reg1", required=3)
    assert out["verify_clean"] and out["detection"]["detector_id"] == "band_rule"
    assert out["detection"]["evidence"]["low"] == 0.95 and out["detection"]["evidence"]["high"] == 1.05
    vr = [e for e in stream if e["stage"] == "verification_result"][-1]
    assert vr["clean"] is True
    # regulator-reg1 declares a control channel: ReplayPlant records no blocked
    # attempt, so the command path is quiet and recovery evidence is clean
    cpe = [e for e in stream if e["stage"] == "command_path_evidence"][-1]
    assert cpe["quiet_ok"] is True and cpe["blocked_attempts"] == 0
    dirty = ReplayPlant([Observation(IN_BAND, 0), Observation(OUT_OF_BAND, 1), Observation(IN_BAND, 2),
                         Observation(IN_BAND, 3)])
    assert not dirty.verify_evidence("regulator-reg1", required=3)["verify_clean"]


def test_stale_resets_unless_freshness_is_ablated():
    set_active_manifest(load_manifest("replay"))
    rec = [Observation(IN_BAND, i, fresh=False) for i in range(3)]
    assert not ReplayPlant(list(rec)).verify_evidence("regulator-reg1", required=3)["verify_clean"]
    plant = ReplayPlant(list(rec))
    out = plant.verify_evidence("regulator-reg1", required=3, lag_steps=1)
    assert out["verify_clean"]
    assert plant.version() == 0          # accepted stale evidence is not a new observation


def test_residual_evidence_for_bus634():
    set_active_manifest(load_manifest("replay"))
    ref = [1.0, -2.0, 1.0, -122.0, 1.0, 118.0]
    assert ReplayPlant.constant(ref + ref, 3).verify_evidence("bus-634", required=3)["verify_clean"]
    attacked = [1.15] + ref[1:]
    out = ReplayPlant.constant(attacked + ref, 3).verify_evidence("bus-634", required=3)
    assert not out["verify_clean"] and out["detection"]["detector_id"] == "residual"


def test_unavailable_effect_is_recorded_unconfirmed(stream):
    set_active_manifest(load_manifest("replay"))
    plant = ReplayPlant([])
    conf = plant.record_effect(plant.confirm_effect("reintegrate_node", "regulator-reg1"), incident="i1",
                               audit=False)
    assert conf.status == UNAVAILABLE and not conf.confirmed
    assert stream[-1]["stage"] == "restoration_effect_unconfirmed" and stream[-1]["status"] == UNAVAILABLE
    ok = EffectConfirmation(CONFIRMED, "isolate_node", "n")
    assert ok.stage() == "isolation_effect_confirmed"


# --- file-observer plant: challenge semantics -----------------------------------

def _row(seq, t, v=1.0, kw=0.0):
    from agents.healing.plant_session import VOLTAGE
    return {"sequence": seq, "sim_time_s": t, VOLTAGE: [v, 0, 1, 0, 1, 0], "capture_monotonic": time.monotonic(),
            "source_times": {VOLTAGE: t}, "wall_time_s": time.time(), "pydss.Load.634a.Powers": [kw]}


def _file_plant(tmp_path, config, rows):
    from agents.healing.plant_session import FileObserverPlant
    set_active_manifest(load_manifest("cosim-ieee13"))
    (tmp_path / "observer.json").write_text(json.dumps(rows))
    log: list[dict] = []
    plant = FileObserverPlant(tmp_path, config, lambda stage, **f: log.append({"stage": stage, **f}), lambda b: None)
    return plant, log


@pytest.mark.parametrize("lag,clean", [(0, False), (1, True)])
def test_freshness_challenge(tmp_path, stream, lag, clean):
    rows = [_row(i, 1800.0 + 900 * i) for i in range(6)]
    plant, log = _file_plant(tmp_path, {"mechanism": "freshness", "node_id": "regulator-reg1"}, rows)
    plant.source.last_sequence = 5
    plant.evidence_after_s = 1800.0 + 900 * 5
    # this checks the output-freshness ablation only; the command-path rule
    # (regulator-reg1's declared control channel) is exercised in test_recovery_runners
    out = plant.verify_evidence("regulator-reg1", required=3, lag_steps=lag, command_path=False)
    challenged = [e for e in log if e["stage"] == "stale_observation_challenge"]
    assert len(challenged) == 3 and all(e["accepted"] is bool(lag) for e in challenged)
    assert out["verify_clean"] is clean
    result = [e for e in stream if e["stage"] == "verification_result"][-1]
    assert result["mechanism"] == "freshness"
    assert result["fresh_only"] is (lag == 0) and result["required"] == 3


def test_rows_before_the_startup_transient_are_not_observations(tmp_path):
    plant, _ = _file_plant(tmp_path, {}, [_row(0, 900.0), _row(1, 1800.0)])
    assert plant.next_row()["sequence"] == 1
    assert plant.source.valid_from_s == 1800.0


def test_file_effect_needs_ack_and_physical_effect(tmp_path, stream):
    rows = [_row(i, 3600.0 + 900 * i, kw=160.0 if i < 2 else 0.0) for i in range(6)]
    plant, _ = _file_plant(tmp_path, {"node_id": "bus-634"}, rows)
    (tmp_path / "commands.applied.json").write_text(json.dumps(
        {"sim_time_s": 3600.0, "commands": {plant.mech.target_topic: {"value": 0.0}}}))
    conf = plant.confirm_effect("isolate_node", after_plant_time_s=3600.0, attempts=6)
    assert conf.status == CONFIRMED and conf.evidence["observed_power_kw"] == 0.0
    assert conf.plant_time_s > 3600.0 + 1800.0
    rows2 = [_row(10 + i, 9000.0 + 900 * i, kw=0.0) for i in range(4)]
    (tmp_path / "observer.json").write_text(json.dumps(rows + rows2))
    conf = plant.confirm_effect("reintegrate_node", after_plant_time_s=9000.0, attempts=3)
    assert conf.status == NOT_CONFIRMED


# --- bench plant: breaker readback over the in-process station bus ---------------

def _bench_plant(bus, gocb_ref="RTDS/LLN0$GO$gcbBreaker", appid=0x3000):
    from hil.bench_plant import BenchPlant
    from hil.config import LabConfig
    set_active_manifest(load_manifest("hil-selftest"))
    cfg = LabConfig()
    cfg.station_bus_iface = bus
    cfg.breaker_gocb_ref = gocb_ref
    cfg.breaker_goose_appid = appid
    cfg.breaker_position_index = 0
    return BenchPlant(lambda: None, cfg, "inproc", plant_time_fn=lambda: 1.0), cfg


def _publish_breaker(cfg, closed: bool, stop: threading.Event):
    from hil.iec61850 import frames
    from hil.iec61850.transport import open_transport
    tx = open_transport(cfg.station_bus_iface, frames.GOOSE_ETHERTYPE, "inproc")
    try:
        while not stop.is_set():
            tx.send(frames.encode_goose(
                dst_mac=frames.GOOSE_MCAST_DEFAULT, src_mac=frames.mac_bytes("00:aa:bb:cc:dd:02"),
                appid=cfg.breaker_goose_appid, gocb_ref=cfg.breaker_gocb_ref, dat_set="RTDS/LLN0$Brk",
                go_id="RTDSBreaker", st_num=1, sq_num=0, ttl_ms=2000,
                dataset=frames.goose_protection_dataset(closed, False, False, 100.0), t_secs=time.time()))
            time.sleep(0.02)
    finally:
        tx.close()


@pytest.mark.parametrize("closed,action,status", [(False, "isolate_node", CONFIRMED),
                                                  (True, "isolate_node", NOT_CONFIRMED),
                                                  (True, "reintegrate_node", CONFIRMED)])
def test_bench_breaker_readback(closed, action, status):
    plant, cfg = _bench_plant(f"bench-plant-test-{closed}-{action}")
    stop = threading.Event()
    th = threading.Thread(target=_publish_breaker, args=(cfg, closed, stop), daemon=True)
    th.start()
    try:
        conf = plant.confirm_effect(action, "hil-feeder1", timeout_s=1.0)
    finally:
        stop.set()
        th.join(2)
    assert conf.status == status, conf


def test_bench_readback_unavailable():
    plant, _ = _bench_plant("bench-plant-test-silent")
    assert plant.confirm_effect("isolate_node", "hil-feeder1", timeout_s=0.2).status == UNAVAILABLE
    plant, _ = _bench_plant("bench-plant-test-undeclared", gocb_ref="", appid=0)
    conf = plant.confirm_effect("isolate_node", "hil-feeder1")
    assert conf.status == UNAVAILABLE and "declared" in conf.reason


def test_jsonl_sink_stamps_plant_time_and_never_blocks(tmp_path):
    sink = events.JsonlSink(tmp_path / "lifecycle.jsonl", clock=lambda: 42.0)
    t0 = time.perf_counter()
    for i in range(1000):
        sink({"stage": "x", "i": i})
    assert time.perf_counter() - t0 < 0.5
    sink.close()
    rows = [json.loads(line) for line in (tmp_path / "lifecycle.jsonl").read_text().splitlines()]
    assert len(rows) == 1000 and rows[0]["sim_time_s"] == 42.0


def test_record_effect_keeps_evidence_that_names_an_event_field(stream):
    """A bench readback's evidence carries its own "reason" (and could carry
    "status"): record_effect keeps it as evidence_<key> instead of passing
    the keyword twice. Resuming an open incident on the [HIL institution removed] bench raised
    TypeError here (2026-10-26, dsn-core-r12)."""
    set_active_manifest(load_manifest("replay"))
    plant = ReplayPlant([])
    conf = EffectConfirmation(CONFIRMED, "isolate_node", "n", reason=None,
                              evidence={"reason": "readback ok", "status": "x", "st_num": 4})
    out = plant.record_effect(conf, incident="i1", audit=False, stage="ignored")
    assert out is conf
    ev = stream[-1]
    assert ev["stage"] == "isolation_effect_confirmed" and ev["reason"] is None and ev["status"] == CONFIRMED
    assert ev["evidence_reason"] == "readback ok" and ev["evidence_status"] == "x" and ev["st_num"] == 4
    assert ev["evidence_stage"] == "ignored"
