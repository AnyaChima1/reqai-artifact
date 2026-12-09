"""Site service runner (agents/core/site_services.py): starts the slow-loop
services per manifest flags, isolates failures, wires gossip -> orchestrator
-> supervisor hook -> proposals route + audit, closes findings whose
incident closed, restarts the policy sync child, and stays off the reflex path."""
from __future__ import annotations

import re
import time
from pathlib import Path

import pytest

from agents.core import site_services
from agents.core.manifest import load_manifest
from agents.core.site_services import SiteServices

ROOT = Path(__file__).resolve().parents[2]


class _Sink:
    def __init__(self):
        self.records = []

    def submit(self, r):
        self.records.append(r)


class _LLM:
    """Proposes reintegration of load-671 for every finding."""

    def __init__(self):
        self.messages = self
        self.calls = 0

    def parse(self, **kw):
        from agents.supervisor.supervisor import Proposal
        self.calls += 1

        class R:
            parsed_output = Proposal(action="propose_reintegration", node_id="load-671", rationale="r",
                                     confidence=0.5)
            content, stop_reason = [], "end_turn"
        return R()


class _FakeGossip:
    def __init__(self, on_alert):
        self.on_alert, self.closed = on_alert, False

    def status(self):
        return {"alive": True}

    def close(self):
        self.closed = True


def _alert(origin: str, indicator: str = "ioc-1") -> dict:
    return {"origin": origin, "seq": 1, "issued_at": time.time(), "indicator": {"indicator": indicator}}


@pytest.fixture
def site():
    return load_manifest("replay")


def test_nothing_starts_without_flags(site, tmp_path):
    svc = SiteServices(site, run_dir=tmp_path, audit=_Sink(), open_incidents=lambda: {})
    assert svc.start() == {"started": [], "skipped": {}}
    svc.stop()


def test_gossip_orchestrator_supervisor_route_audit_and_close(site, tmp_path, monkeypatch):
    import agents.core.gossip as gossip
    holder = {}
    monkeypatch.setattr(gossip, "start_from_manifest",
                        lambda m, on_alert: holder.setdefault("g", _FakeGossip(on_alert)))
    incidents = {"load-671": "inc-7"}
    sink, llm = _Sink(), _LLM()
    svc = SiteServices(site, run_dir=tmp_path, audit=sink, supervisor_client=llm,
                       open_incidents=lambda: dict(incidents),
                       flags={"gossip": True, "orchestrator": True, "supervisor": True})
    out = svc.start()
    assert out["started"] == ["gossip", "orchestrator", "supervisor"] and out["skipped"] == {}
    g = holder["g"]
    g.on_alert(_alert("site-a"))
    g.on_alert(_alert("site-b"))          # two sites: a coordinated-campaign finding
    assert svc.orchestrator.drain(5.0)
    assert llm.calls == 1
    res = list(svc.orchestrator.results)[-1]
    assert res["routed"]["routed"] == "approval_request" and res["routed"]["incident"] == "inc-7"
    kinds = [r.kind for r in sink.records]
    assert "orchestrator_finding" in kinds and "orchestrator_proposal" in kinds
    # the incident is still open: the finding stays open
    svc.tick()
    assert "ioc-1" in svc.orchestrator.open_findings
    # the incident closes: the next tick closes the finding
    incidents.clear()
    svc.tick()
    assert "ioc-1" not in svc.orchestrator.open_findings
    assert svc.counters["findings_closed_incident"] == 1
    svc.stop()
    assert g.closed


def test_failing_service_is_skipped_others_start(site, tmp_path, monkeypatch):
    import agents.core.gossip as gossip

    def boom(m, on_alert):
        raise OSError("port in use")
    monkeypatch.setattr(gossip, "start_from_manifest", boom)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    svc = SiteServices(site, run_dir=tmp_path, audit=_Sink(), open_incidents=lambda: {},
                       flags={"gossip": True, "orchestrator": True, "supervisor": True})
    out = svc.start()
    assert out["started"] == ["orchestrator"]
    assert "port in use" in out["skipped"]["gossip"]
    assert "no LLM key" in out["skipped"]["supervisor"]
    svc.stop()


class _Proc:
    def __init__(self, exits_after: int):
        self.polls, self.exits_after, self.terminated = 0, exits_after, False

    def poll(self):
        self.polls += 1
        return 1 if self.polls > self.exits_after else None

    def terminate(self):
        self.terminated = True

    def wait(self, t=None):
        return 0

    def kill(self):
        pass


def test_policy_sync_child_restarts_with_backoff(site, tmp_path):
    launched = []

    def popen(argv, **kw):
        launched.append(argv)
        return _Proc(exits_after=0)
    svc = SiteServices(site, run_dir=tmp_path, audit=_Sink(), open_incidents=lambda: {}, popen=popen,
                       flags={"policy_hub_sync": True})
    assert svc.start()["started"] == ["policy_hub_sync"]
    assert launched[0][1:5] == ["-m", "agents.core.policy_hub", "sync", "--site"]
    t = 1000.0
    svc.tick(t)                 # exited: restart scheduled after the backoff
    assert len(launched) == 1
    svc.tick(t + 0.5)
    assert len(launched) == 1
    svc.tick(t + 1.1)
    assert len(launched) == 2
    svc.tick(t + 2.0)           # exits again: the delay doubles
    svc.tick(t + 3.5)
    assert len(launched) == 2
    svc.tick(t + 4.1)
    assert len(launched) == 3 and svc.policy_sync.restarts == 2
    svc.stop()
    assert svc.policy_sync.log is None


def test_decoy_fleet_started_and_stopped(site, tmp_path, monkeypatch):
    import agents.deception.decoys as decoys
    made = []

    class Fleet:
        def __init__(self, m, run_dir, **kw):
            self.run_dir, self.started, self.stopped = run_dir, False, False
            made.append(self)

        def start(self):
            self.started = True

        def stop(self):
            self.stopped = True

        def status(self):
            return []
    monkeypatch.setattr(decoys, "DecoyFleet", Fleet)
    svc = SiteServices(site, run_dir=tmp_path, audit=_Sink(), open_incidents=lambda: {}, flags={"decoys": True})
    assert svc.start()["started"] == ["decoys"]
    assert made[0].started and made[0].run_dir == tmp_path / "decoys"
    svc.stop()
    assert made[0].stopped


def test_never_imported_on_the_reflex_path():
    reflex = [ROOT / "agents/graph.py", *sorted((ROOT / "agents/response").glob("*.py")),
              *[ROOT / "agents/core" / f for f in ("agent.py", "realtime.py", "detector.py", "dispatch.py",
                                                    "signer.py", "governance.py", "audit.py", "plant.py")]]
    for p in reflex:
        assert not re.search(r"site_services", p.read_text()), p
    # and the runner itself pulls in no reflex-path module at import
    src = Path(site_services.__file__).read_text()
    assert "agents.graph" not in src and "agents.response" not in src
