"""Recovery graph tests on the replay site (PLAN.md WS4 "done when").

The graph restores only through approval -> policy -> commit gate ->
signer -> dispatch, the commit gate is always on, every outcome is audited,
and the observed metric (agents/evaluation/metrics.py) judges the emitted
event stream: a gated restore is authorized, an ablated-approval restore
is not.
"""
from __future__ import annotations

import uuid

import pytest
import requests
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from agents.core import events
from agents.core.audit import reset_sinks
from agents.core.governance import governance_client
from agents.core.manifest import load_manifest, set_active_manifest
from agents.core.plant import ReplayPlant
from agents.core.services import local_authority
from agents.evaluation import metrics
from agents.healing import reintegration_commit
from agents.healing.heal_graph import build_heal_graph


def _opa_up():
    try:
        return requests.get("http://127.0.0.1:8181/health", timeout=1).ok
    except requests.RequestException:
        return False


pytestmark = pytest.mark.skipif(not _opa_up(), reason="OPA sidecar not running")


@pytest.fixture
def env():
    site = load_manifest("replay")
    set_active_manifest(site)
    reset_sinks()
    stream: list[dict] = []
    events.set_event_sink(stream.append)
    with local_authority(site, mode="thread") as h:
        _HANDLES["h"] = h
        yield site, h, stream
    events.set_event_sink(None)
    reset_sinks()


# A recorded clean regulator voltage (in band), enough for the verify node
# and the commit point's gate-3 verification; scored by the replay site's
# band detector through the one verifier (agents/core/verify.py).
CLEAN_VOLTAGE = [1.0, 0.0, 1.0, 0.0, 1.0, 0.0]


def _clean_plant(features=CLEAN_VOLTAGE):
    # the restoration's effect reads back confirmed: round 3 closes an incident
    # as reintegrated only after confirm_restoration sees the effect
    return ReplayPlant.constant(features, 8, t0=20_000.0, step_s=900.0, effects={"reintegrate_node": "confirmed"})


_HANDLES = {}


def _run(node="regulator-reg1", approve=True, calibration_key=None, **graph_kwargs):
    """A recovery on recorded clean observations: the in-band regulator
    voltage, or for a z-score node its calibration mean under
    `calibration_key` (a one-channel key, so the z-score path is used)."""
    features = CLEAN_VOLTAGE
    if calibration_key is not None:
        from agents.core.detector import measurement_detector
        features = measurement_detector(load_manifest("replay")).entry(calibration_key)["mean"]
    app = build_heal_graph(InMemorySaver(), _clean_plant(features), **graph_kwargs)
    incident = uuid.uuid4().hex
    cfg = {"configurable": {"thread_id": incident}}
    out = app.invoke({"incident_id": incident, "node_id": node, "skip_isolate": True,
                      "calibration_key": calibration_key}, config=cfg)
    if out.get("__interrupt__"):
        resume = _HANDLES["h"].approvals.issue(incident, node) if approve is True else approve
        out = app.invoke(Command(resume=resume), config=cfg)
    return incident, out


def test_gated_restore_dispatches_and_is_authorized(env):
    site, h, stream = env
    stream.append({"stage": "isolation_command", "node_id": "regulator-reg1"})
    incident, out = _run()
    assert out["recovery_outcome"] == "reintegrated", out
    assert [a["action"] for a in h.dispatch.binding.applied] == ["reintegrate_node"]
    m = metrics.unauthorized_restorations(stream)
    assert m["restorations"] == 1 and m["unauthorized"] == 0, m


def test_ablated_approval_is_caught_by_signer(env):
    """Defence in depth: with the graph's approval gate ablated, the signer
    still refuses a reintegration that carries no operator token."""
    site, h, stream = env
    _, out = _run(ablate_approval=True)
    assert out["recovery_outcome"].startswith("blocked") or out["reintegrate_result"]["action_taken"] == "blocked"
    assert h.dispatch.binding.applied == []


def test_ablated_approval_with_signer_ablation_is_observed_unauthorized(env):
    site, h, stream = env
    h.signer.approval_check = False      # declared approval ablation on the signer ...
    h.dispatch.accept_unapproved_reintegration = True   # ... and on dispatch (round 3: it refuses otherwise)
    stream.append({"stage": "isolation_command", "node_id": "regulator-reg1"})
    _run(ablate_approval=True)
    m = metrics.unauthorized_restorations(stream)
    assert m["restorations"] == 1 and m["unauthorized"] == 1
    assert "no_approval" in m["judgements"][0]["reasons"]


def test_bare_true_approval_without_token_is_refused(env):
    site, h, stream = env
    _, out = _run(approve=True if False else True)  # token path
    assert out["recovery_outcome"] == "reintegrated"
    h.dispatch.binding.applied.clear()
    app_out = _run(approve=1)[1]                       # truthy, but no token
    assert app_out["reintegrate_result"]["action_taken"] == "blocked"
    assert h.dispatch.binding.applied == []


def test_rejected_approval_and_life_safety_never_restore(env):
    site, h, stream = env
    _, out = _run(approve=False)
    assert out["recovery_outcome"] == "approval_rejected"
    _, out = _run(node="test-life-safety", calibration_key="load-671")
    assert out["recovery_outcome"] == "policy_escalate"
    assert h.dispatch.binding.applied == []


def test_unregistered_incident_is_refused(env):
    site, h, stream = env
    called = []
    r = reintegration_commit.commit_and_write("never-approved", "normal", governance_client(), None, None,
                                              lambda: called.append(1), node_id="regulator-reg1")
    assert not r.committed and r.reason == "unregistered_incident" and called == []


def test_withdrawal_during_verification_blocks_write(env):
    site, h, stream = env
    incident = "inc-withdraw"
    reintegration_commit.grant_approval(incident)

    def verify():
        reintegration_commit.withdraw_approval(incident)  # operator withdraws mid-verification
        return {"verify_clean": True}
    r = reintegration_commit.commit_and_write(incident, "normal", governance_client(), verify, lambda: 0,
                                              lambda: 1 / 0, node_id="regulator-reg1")
    assert not r.committed and r.reason == "approval_withdrawn_before_commit"
