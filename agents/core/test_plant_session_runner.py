"""plant_session end to end on the reduced-order plant (round 3).

The session runs as its own process against deploy/k8s/plant_sim.py (paced
rows, reversible regulator isolation), with the signer/dispatch request,
the governance client and the approval authority faked inside that process
(agents/core/test_recovery.py covers the real authority path). Each
test kills the session at a named boundary, as E14 does, restarts it with
--resume, and checks that the incident ends restored through the
recovery graph, with the intent, re-arm and reconciliation events the
round-3 fixes added.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PY = sys.executable

WRAPPER = r'''
import json, sys
from pathlib import Path
from agents.core.approvals import ApprovalAuthority
from agents.healing import heal_graph, plant_session, recovery
from agents.response import actions
from agents.response.mechanize import mechanize_isolate

folder = Path(sys.argv[1])
authority = ApprovalAuthority()

class Dec:
    verdict = "allow"
class Gov:
    def decide(self, *a, **k):
        return Dec()

# The Kubernetes site's dispatch binding and isolation point stand in for the
# relay: the binding writes the durable acknowledgement (with the envelope's
# decision id), the isolation point logs one row per isolated plant step
# (review item 7; plant_sim's attempt field carries the attacker's commands
# until --attack-end-s).
from deploy.k8s import ack_binding
from agents.core.manifest import active_manifest
binding = ack_binding.AckFileBinding(ack_dir=folder, observer_file=folder / "observer.json")
ack_binding.IsolationPoint(binding, active_manifest().get("recovery.command_path") or {},
                           folder / "blocked_attempts.jsonl", poll_s=0.02).start()

def fake_request(action, node_id, **kw):
    """Stands in for signer -> dispatch: the binding applies the command."""
    binding.apply(node_id, action, {"decision_id": kw.get("decision_id")})
    with (folder / "requests.jsonl").open("a") as f:
        f.write(json.dumps({"action": action, "incident_id": kw.get("incident_id")}) + "\n")
    from agents.core import events
    events.emit("isolation_command" if action == "isolate_node" else "restoration_command", node_id=node_id,
                incident=kw.get("incident_id"))
    return {"decision": {"verdict": "allow"}, "dispatch_result": {"ok": True},
            "action_record": {"action_taken": action, "node_id": node_id, "dispatch_result": {"ok": True}}}

actions.request_action = fake_request
heal_graph.request_action = fake_request
heal_graph.governance_client = lambda: Gov()
heal_graph.audit_sink = lambda m: type("S", (), {"submit": lambda self, r: None})()
from agents.core import plant as core_plant
_orig = core_plant.Plant.record_effect
core_plant.Plant.record_effect = lambda self, conf, incident=None, audit=True, **f: _orig(self, conf, incident, False, **f)
recovery.await_operator = lambda i, n, t, **k: {"approved": True, "token": authority.issue(i, n),
                                                "reason": "operator_approved"}
plant_session.run(folder, resume="--resume" in sys.argv)
'''


def _pg():
    try:
        import psycopg

        from agents.graph import get_postgres_dsn
        with psycopg.connect(get_postgres_dsn(), connect_timeout=2):
            return get_postgres_dsn()
    except Exception:
        return None


pytestmark = pytest.mark.skipif(_pg() is None, reason="agent-checkpoint-db not running")


def _events(folder):
    p = folder / "lifecycle.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines() if x.strip()] if p.exists() else []


def _episode(folder: Path, boundary: str | None):
    folder.mkdir()
    (folder / "scenario.json").write_text(json.dumps({
        "implementation": "daaisa", "node_id": "regulator-reg1", "horizon_s": 43200.0, "approve_delay_s": 300.0,
        "kill_boundary": boundary, "loop_daaisa": False}))
    env = dict(os.environ, PYTHONPATH=str(ROOT), DAAISA_SITE="cosim-ieee13")
    plant = subprocess.Popen([PY, str(ROOT / "deploy/k8s/plant_sim.py"), "--run-dir", str(folder),
                              "--onset-s", "3600", "--attack-end-s", "6300", "--real-seconds-per-step", "0.05"],
                             env=env, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    wrapper = folder / "wrapper.py"
    wrapper.write_text(WRAPPER)
    log = (folder / "agent.log").open("w")
    agent = subprocess.Popen([PY, str(wrapper), str(folder)], env=env, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                             start_new_session=True)
    try:
        killed = False
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            ev = _events(folder)
            if boundary and not killed and any(e["stage"] == "kill_ready" for e in ev):
                os.killpg(agent.pid, signal.SIGKILL)
                agent.wait(5)
                killed = True
                agent = subprocess.Popen([PY, str(wrapper), str(folder), "--resume"], env=env, cwd=ROOT, stdout=log,
                                         stderr=subprocess.STDOUT, start_new_session=True)
            if agent.poll() is not None and (killed or not boundary):
                break
            time.sleep(0.05)
        assert agent.poll() == 0, (folder / "agent.log").read_text()[-3000:]
        return _events(folder), json.loads((folder / "incident.json").read_text()), killed
    finally:
        for p in (agent, plant):
            if p.poll() is None:
                p.kill()
        log.close()


def _closed(ev):
    return [e for e in ev if e["stage"] == "incident_closed"]


def test_session_restores_without_restart(tmp_path):
    ev, durable, _ = _episode(tmp_path / "ep", None)
    assert durable["status"] == "restored" and durable["terminal"] is True
    assert _closed(ev)[-1]["outcome"] == "reintegrated"
    stages = [e["stage"] for e in ev]
    assert stages.index("restoration_requested") < stages.index("restoration_command") \
        < stages.index("restoration_effect_confirmed")
    from agents.healing import incident_store
    assert incident_store.get_incident(_pg(), durable["incident_id"])["status"] == incident_store.REINTEGRATED


def test_kill_after_restoration_dispatched_is_reconciled(tmp_path):
    """Boundary restoration_dispatched: the restore reached the binding, the
    graph never recorded it. The restart reads the acknowledgement, does not
    send a second restoration, and confirms the effect."""
    ev, durable, killed = _episode(tmp_path / "ep", "restoration_dispatched")
    assert killed
    assert [e for e in ev if e["stage"] == "restoration_reconciled"][0]["applied"] is True
    reqs = [json.loads(x) for x in (tmp_path / "ep/requests.jsonl").read_text().splitlines()]
    assert [r["action"] for r in reqs].count("reintegrate_node") == 1
    assert durable["status"] == "restored" and _closed(ev)[-1]["outcome"] == "reintegrated"


def test_kill_before_reintegrate_rearms_from_checkpoint(tmp_path):
    """Boundary restoration_authorized_before_confirmed: approval was granted
    and checkpointed, the commit gate's in-process approval died with the
    process; the restart re-arms it from the token."""
    ev, durable, killed = _episode(tmp_path / "ep", "restoration_authorized_before_confirmed")
    assert killed
    assert any(e["stage"] == "approval_restored" for e in ev)
    assert durable["status"] == "restored" and _closed(ev)[-1]["outcome"] == "reintegrated"


def test_kill_after_restoration_effect_confirmed_closes_once(tmp_path):
    """Boundary restoration_effect_confirmed (E14 every-stage): the effect was
    read back, the incident not yet closed. The restart reconciles on the
    binding's records, sends no second restoration and closes it restored."""
    ev, durable, killed = _episode(tmp_path / "ep", "restoration_effect_confirmed")
    assert killed
    ready = [e for e in ev if e["stage"] == "kill_ready"]
    assert ready and ready[0]["boundary"] == "restoration_effect_confirmed"
    stages = [e["stage"] for e in ev]
    assert stages.index("restoration_effect_confirmed") < stages.index("kill_ready")
    reqs = [json.loads(x) for x in (tmp_path / "ep/requests.jsonl").read_text().splitlines()]
    assert [r["action"] for r in reqs].count("reintegrate_node") == 1
    assert durable["status"] == "restored" and _closed(ev)[-1]["outcome"] == "reintegrated"
    assert len(_closed(ev)) == 1

