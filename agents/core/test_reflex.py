"""Reflex graph tests on the replay site (PLAN.md WS1, WS2, WS3, WS5).

Covers: the graph actuates only through signer -> dispatch; one audit
record per decision with detector id and hashes; deny/escalate never reach
dispatch; and the back-to-back timing check: with a ledger that takes 5 s
per commit, a second decision 1 ms after the first does not wait.
"""
from __future__ import annotations

import http.server
import json
import threading
import time

import numpy as np
import pytest
import requests

from agents.core import audit as audit_mod
from agents.core.detector import reset_detectors
from agents.core.manifest import load_manifest, set_active_manifest
from agents.core.services import local_authority


def _opa_up():
    try:
        return requests.get("http://127.0.0.1:8181/health", timeout=1).ok
    except requests.RequestException:
        return False


pytestmark = pytest.mark.skipif(not _opa_up(), reason="OPA sidecar not running")


class _Slow(http.server.BaseHTTPRequestHandler):
    """A ledger whose commits take 5 s (status answers at once, so the
    signed-write client can read the chain id, ADR 0016)."""
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
        if req.get("method") == "status":
            result = {"node_info": {"network": "slow-chain"}, "sync_info": {"latest_block_height": "1"}}
        else:
            time.sleep(5.0)
            result = {"check_tx": {"code": 0}, "tx_result": {"code": 0}, "height": "1", "hash": "00"}
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        body = json.dumps({"result": result}).encode()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def env(monkeypatch):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Slow)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("DAAISA_LEDGER_RPC", f"http://127.0.0.1:{server.server_address[1]}")
    import tempfile
    from agents.core import ledger
    key = f"{tempfile.mkdtemp(prefix='daaisa-audit-writer-')}/audit.key"
    ledger.generate_writer_key(key)
    monkeypatch.setenv("DAAISA_LEDGER_WRITER_KEY_AUDIT", key)
    ledger.reset_writers()
    site = load_manifest("replay")
    set_active_manifest(site)
    audit_mod.reset_sinks()
    reset_detectors()
    with local_authority(site, mode="thread") as h:
        yield site, h
    audit_mod.reset_sinks()
    server.shutdown()


def _features(site, key, sigma):
    cal = json.loads(site.calibration_path.read_text())[key]
    return (np.asarray(cal["mean"]) + sigma * np.asarray(cal["std"])).tolist()


def test_attack_isolates_through_dispatch_and_is_audited(env):
    from agents.graph import build_graph
    site, h = env
    app = build_graph()
    out = app.invoke({"telemetry": {"node_id": "load-671", "features": _features(site, "load-671", 50.0),
                                    "session_elapsed_s": 10_000.0}})
    assert out["policy_verdict"] == "allow", out.get("authorization")
    assert out["dispatch_result"]["ok"] is True
    assert [a["node_id"] for a in h.dispatch.binding.applied] == ["load-671"]
    assert out["detection"]["detector_id"] == "zscore"
    assert out["detection"]["calibration_hash"] == site.calibration_hash
    sink = audit_mod.audit_sink(site)
    assert sink.counters["submitted"] == 1


def test_quiet_reading_ends_without_policy_or_dispatch(env):
    from agents.graph import build_graph
    site, h = env
    out = build_graph().invoke({"telemetry": {"node_id": "load-671", "features": _features(site, "load-671", 0.1),
                                              "session_elapsed_s": 10_000.0}})
    assert out.get("policy_verdict") is None and h.dispatch.binding.applied == []


def test_startup_grace_never_proposes(env):
    from agents.graph import build_graph
    site, h = env
    out = build_graph().invoke({"telemetry": {"node_id": "load-671", "features": _features(site, "load-671", 50.0),
                                              "session_elapsed_s": 100.0}})
    assert out.get("proposed_action") is None and h.dispatch.binding.applied == []


def test_escalate_and_deny_never_dispatch(env):
    from agents.graph import build_graph
    site, h = env
    app = build_graph()
    out = app.invoke({"telemetry": {"node_id": "test-life-safety", "features": _features(site, "load-671", 50.0),
                                    "calibration_key": "load-671", "session_elapsed_s": 10_000.0}})
    assert out["policy_verdict"] == "escalate"
    assert out.get("dispatch_result") is None and h.dispatch.binding.applied == []


def test_back_to_back_decisions_do_not_wait_on_ledger(env):
    """Two attacks 1 ms apart, ledger commits take 5 s each: the second
    decision completes without waiting for the first commit."""
    from agents.graph import build_graph
    site, h = env
    app = build_graph()
    t0 = time.perf_counter()
    app.invoke({"telemetry": {"node_id": "load-671", "features": _features(site, "load-671", 50.0),
                              "session_elapsed_s": 10_000.0}})
    t1 = time.perf_counter()
    time.sleep(0.001)
    out2 = app.invoke({"telemetry": {"node_id": "bus-634", "features": _features(site, "bus-634", 80.0),
                                     "session_elapsed_s": 10_000.0}})
    t2 = time.perf_counter()
    assert out2["policy_verdict"] == "allow", out2.get("authorization")
    assert (t1 - t0) < 1.0 and (t2 - t1) < 1.0, f"decisions took {t1-t0:.3f}s and {t2-t1:.3f}s"
    assert len(h.dispatch.binding.applied) == 2


def test_consensus_in_loop_baseline_waits_for_ledger(env, monkeypatch):
    """The declared E2 baseline blocks on the (5 s) ledger before acting;
    the governed path does not (test_back_to_back_decisions_...)."""
    from agents.graph import build_graph, graph_config
    site, h = env
    app = build_graph(strategy="consensus_in_loop")
    assert graph_config()["strategy"] == "consensus_in_loop"
    t0 = time.perf_counter()
    out = app.invoke({"telemetry": {"node_id": "load-671", "features": _features(site, "load-671", 50.0),
                                    "session_elapsed_s": 10_000.0}})
    elapsed = time.perf_counter() - t0
    assert out["dispatch_result"]["ok"] and elapsed >= 4.5, elapsed
    build_graph()                       # back to the manifest's declared arm
    assert graph_config()["strategy"] == "governed"


def test_strategy_is_declared_never_switched_by_environment(env, monkeypatch):
    """Finding 6: DAAISA_STRATEGY used to pick the arm silently. It is now
    refused unless it agrees with the declared (launcher or manifest) arm."""
    from agents.graph import build_graph, graph_config
    monkeypatch.setenv("DAAISA_STRATEGY", "consensus_in_loop")
    with pytest.raises(ValueError, match="disagrees"):
        build_graph()
    build_graph(strategy="consensus_in_loop")         # agreeing is fine
    monkeypatch.delenv("DAAISA_STRATEGY")
    with pytest.raises(ValueError, match="unknown reflex strategy"):
        build_graph(strategy="something-else")
    build_graph()
    assert graph_config()["strategy"] == "governed"


def test_malformed_observation_escalates_without_signer_or_dispatch(env):
    """Finding 8: a frame with the wrong channel count used to raise out of
    perceive. It is escalated, audited and never sent to the signer."""
    from agents.graph import build_graph
    site, h = env
    out = build_graph().invoke({"telemetry": {"node_id": "load-671", "features": [1.0, 2.0, 3.0],
                                              "session_elapsed_s": 10_000.0}})
    assert out["policy_verdict"] == "escalate" and out["threat_class"] == "malformed_input"
    assert out.get("proposed_action") is None and h.dispatch.binding.applied == []
    assert (h.signer.counters["signed"], h.signer.counters["refused"]) == (0, 0)
    assert audit_mod.audit_sink(site).counters["submitted"] == 1


def test_non_finite_reading_is_an_anomaly_on_the_reflex_path(env):
    """Finding 1: a NaN reading used to score 0 and pass as quiet."""
    from agents.graph import build_graph
    site, h = env
    out = build_graph().invoke({"telemetry": {"node_id": "load-671", "features": [float("nan")],
                                              "session_elapsed_s": 10_000.0}})
    assert out["detection"]["evidence"]["rule"] == "non_finite"
    assert out["proposed_action"] == "isolate_node" and out["policy_verdict"] == "allow"
    assert [a["node_id"] for a in h.dispatch.binding.applied] == ["load-671"]


def test_build_graph_prepares_sink_and_detector_before_first_decision(env):
    """Finding 3: the audit sink used to be built lazily inside the log node."""
    from agents.core.detector import measurement_detector
    from agents.graph import build_graph
    site, h = env
    audit_mod.reset_sinks()
    build_graph()
    assert site.manifest_hash in audit_mod._sinks
    assert measurement_detector(site)._forecaster is not None


# --- round 3, finding 6 -----------------------------------------------------------

def test_non_finite_reading_in_grace_escalates(env):
    """A NaN reading inside the startup grace window used to be dropped."""
    from agents.graph import build_graph
    site, h = env
    out = build_graph().invoke({"telemetry": {"node_id": "load-671", "features": [float("nan")],
                                              "session_elapsed_s": 100.0}})
    assert out["policy_verdict"] == "escalate" and out["threat_class"] == "non_finite_in_grace"
    assert h.dispatch.binding.applied == [] and audit_mod.audit_sink(site).counters["submitted"] == 1


def test_grace_window_runs_on_the_session_clock_not_the_payload(env):
    """A source reporting a small session_elapsed_s cannot hold the agent in
    its grace window: the graph's session clock decides."""
    from agents.graph import build_graph
    site, h = env
    clock = {"t": 10_000.0}
    app = build_graph(session_clock=lambda: clock["t"])
    out = app.invoke({"telemetry": {"node_id": "load-671", "features": _features(site, "load-671", 50.0),
                                    "session_elapsed_s": 1.0}})                 # the lie
    assert out["proposed_action"] == "isolate_node" and out["dispatch_result"]["ok"]
    clock["t"] = 5.0
    out = app.invoke({"telemetry": {"node_id": "bus-634", "features": _features(site, "bus-634", 80.0),
                                    "session_elapsed_s": 99_999.0}})
    assert out.get("proposed_action") is None                                    # in grace by the session clock
    # without a launcher clock the payload can only move the session forward
    import agents.graph as g
    build_graph()
    g._session_t0 -= 10_000.0                                                    # the graph has run for 10 000 s
    from agents.graph import session_elapsed
    assert session_elapsed({"session_elapsed_s": 1.0}) >= 10_000.0
    assert session_elapsed({"session_elapsed_s": float("nan")}) is None
    assert session_elapsed({}) is None


def test_cutoff_validated_when_the_detector_is_built(env, tmp_path):
    from agents.core.detector import MeasurementDetector, validate_cutoff
    site, _ = env
    for bad in (0.0, -1.0, 1.0, float("nan"), float("inf"), "x", True):
        with pytest.raises(ValueError):
            validate_cutoff(bad)
    assert validate_cutoff(0.5) == 0.5
    text = site.path.read_text().replace("cutoff = 0.5", "cutoff = 1.5")
    p = tmp_path / "badcut.toml"
    p.write_text(text)
    with pytest.raises(ValueError, match="cutoff"):
        MeasurementDetector(load_manifest(p))


# --- WS18: action classes and the placement router ----------------------------------

def test_route_follows_the_declared_placement(tmp_path):
    from agents import graph
    from agents.evaluation import reqai_stack
    rpcs = [f"http://127.0.0.1:{26657 + 10 * i}" for i in range(4)]
    want = {"bft_decision": {"isolate_node": "local", "set_regulator_tap": "ledger", "reintegrate_node": "ledger"},
            "single_engine": {"isolate_node": "local", "set_regulator_tap": "local", "reintegrate_node": "local"},
            "all_ledger": {"isolate_node": "ledger", "set_regulator_tap": "ledger", "reintegrate_node": "ledger"}}
    for strategy, routes in want.items():
        m = reqai_stack.write_manifest(tmp_path / strategy, strategy, rpcs, 1)
        assert {a: graph.route(a, m) for a in routes} == routes, strategy
        # a prohibited or undeclared class is refused by the local check, with no ledger call
        assert graph.route("change_protection_setting", m) == "local"
        assert graph.route("open_breaker", m) == "local"
    # a site without action classes has the local path only
    dsn = load_manifest("replay")
    assert {graph.route(a, dsn) for a in ("isolate_node", "reintegrate_node", "set_regulator_tap")} == {"local"}
    with pytest.raises(ValueError, match="declares no action classes"):
        set_active_manifest(dsn)
        graph.build_action_graph()


def test_reflex_class_on_the_ledger_is_refused_at_build(tmp_path):
    """Invariant 1: under bft_decision the class the reflex graph proposes
    cannot be placed on the ledger."""
    from agents import graph
    from agents.evaluation import reqai_stack
    rpcs = [f"http://127.0.0.1:{26657 + 10 * i}" for i in range(4)]
    text = reqai_stack.manifest_text("bft_decision", rpcs, 1)
    moved = text.replace('[reqai.actions.isolate_node]\ndeadline_ms = 16.0\nplacement = "local"',
                         '[reqai.actions.isolate_node]\ndeadline_ms = 16.0\nplacement = "ledger"')
    assert moved != text
    p = tmp_path / "reqai-substation.toml"
    p.write_text(moved)
    # the manifest itself refuses a placement that does not follow from the deadline
    with pytest.raises(ValueError, match="does not follow from deadline_ms"):
        graph.check_reflex_placement(load_manifest(p))
    # and a deadline that would allow it is refused for the reflex class
    p.write_text(moved.replace('[reqai.actions.isolate_node]\ndeadline_ms = 16.0',
                               '[reqai.actions.isolate_node]\ndeadline_ms = 30000.0'))
    with pytest.raises(ValueError, match="Invariant 1"):
        graph.check_reflex_placement(load_manifest(p))
    graph.check_reflex_placement(reqai_stack.write_manifest(tmp_path / "ok", "bft_decision", rpcs, 1))
    # the declared ablation arm is the one exception
    graph.check_reflex_placement(reqai_stack.write_manifest(tmp_path / "all", "all_ledger", rpcs, 1))


@pytest.mark.skipif(bool(__import__("agents.evaluation.reqai_stack", fromlist=["missing"]).missing()),
                    reason="REQAI stack binaries missing")
def test_action_graph_takes_both_routes(monkeypatch):
    """bft_decision on a real chain of four validators: the fast class is
    decided locally with no ledger call, the slow class executes on the
    committed verdict, and each decision's audit record says which route it
    took."""
    from agents import graph
    from agents.core import decisions
    from agents.evaluation import reqai_stack
    with reqai_stack.stack(n=4) as st:
        audit_mod.reset_sinks()
        reset_detectors()
        calls = []
        real_decide, real_read = decisions.decide, decisions.read_committed
        monkeypatch.setattr(decisions, "decide", lambda *a, **k: (calls.append("decide"), real_decide(*a, **k))[1])
        monkeypatch.setattr(decisions, "read_committed",
                            lambda *a, **k: (calls.append("read"), real_read(*a, **k))[1])
        with local_authority(st.manifest, mode="thread") as h:
            graph.build_graph()
            app = graph.build_action_graph()
            assert graph.graph_config()["reqai"]["enforcement"]["set_regulator_tap"] == "ledger"
            seen = []
            det = {"detector_id": "zscore", "calibration_hash": st.manifest.calibration_hash}
            sink = audit_mod.audit_sink(st.manifest)
            monkeypatch.setattr(sink, "submit", lambda rec: seen.append(rec))

            fast = app.invoke({"telemetry": {"node_id": "bus-634", "session_elapsed_s": 10_000.0},
                               "proposed_action": "isolate_node", "anomaly_score": 0.95, "detection": det})
            assert fast["enforcement"] == "local" and fast["policy_verdict"] == "allow", fast["authorization"]
            assert fast["dispatch_result"]["ok"] is True
            assert calls == [], "the fast class reached the ledger"

            release = {"form": "release_auto", "min_tap": 0.9, "max_tap": 1.1}
            slow = app.invoke({"telemetry": {"node_id": "regulator-reg1", "session_elapsed_s": 11_000.0},
                               "proposed_action": "set_regulator_tap", "proposed_command": release,
                               "anomaly_score": 0.9, "detection": det})
            assert slow["enforcement"] == "ledger" and slow["policy_verdict"] == "allow", slow["authorization"]
            assert slow["dispatch_result"]["ok"] is True
            assert "decide" in calls and "read" in calls
            assert real_read(st.manifest, slow["decision_id"])["record"]["verdict"] == "allow"

            pinned = app.invoke({"telemetry": {"node_id": "regulator-reg1", "session_elapsed_s": 12_000.0},
                                 "proposed_action": "set_regulator_tap", "anomaly_score": 0.9, "detection": det,
                                 "proposed_command": {"form": "pin_range", "min_tap": 0.9, "max_tap": 0.9}})
            assert pinned["policy_verdict"] == "deny" and pinned.get("dispatch_result") is None

            assert [(a["node_id"], a["action"]) for a in h.dispatch.binding.applied] == [
                ("bus-634", "isolate_node"), ("regulator-reg1", "set_regulator_tap")]
            assert [r.extra["enforcement"] for r in seen] == ["local", "ledger", "ledger"]
            assert seen[1].extra["command"] == release
    audit_mod.reset_sinks()
