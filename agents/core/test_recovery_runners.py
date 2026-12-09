"""Recovery runners, round 3 (PLAN.md change log 2026-10-25, review items
A2.1 to A2.16): HELICS freshness needs a new value, an isolation withdraws
pending approval (also between the final verification and the write),
every resume point re-arms approval only from the checkpointed token, a
restoration intent is reconciled with the plant, a released node is
re-isolated, and an incident is reintegrated only after its effect is
confirmed.

Hermetic: the signer/dispatch request and the governance client are faked
(the dispatch-side behaviour is covered by agents/core/test_recovery.py and
the authority tests), the incident store is an in-memory fake unless the
test says it needs Postgres.
"""
from __future__ import annotations

import time
import uuid

import pytest
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from agents.core import events
from agents.core.approvals import ApprovalAuthority
from agents.core.manifest import load_manifest, set_active_manifest
from agents.core.plant import CONFIRMED, NOT_CONFIRMED, ReplayPlant
from agents.core.verify import Observation
from agents.healing import heal_graph, incident_store, recovery, reintegration_commit

NODE = "regulator-reg1"
CLEAN = [1.0, 0.0, 1.0, 0.0, 1.0, 0.0]


class _Decision:
    def __init__(self, verdict):
        self.verdict = verdict


class FakeGovernance:
    def __init__(self, verdict="allow"):
        self.verdict = verdict

    def decide(self, *a, **k):
        return _Decision(self.verdict)


class FakeStore:
    """The incident-store functions recovery and reintegration_commit use."""

    def __init__(self):
        self.withdrawn: set[str] = set()
        self.intent: set[str] = set()
        self.status: dict[str, tuple] = {}
        self.open: dict[str, str] = {}

    def install(self, monkeypatch):
        monkeypatch.setattr(incident_store, "is_approval_withdrawn", lambda dsn, i: i in self.withdrawn)
        monkeypatch.setattr(incident_store, "restoration_intent", lambda dsn, i: i in self.intent)
        monkeypatch.setattr(incident_store, "record_restoration_intent", lambda dsn, i: self.intent.add(i))
        monkeypatch.setattr(incident_store, "clear_restoration_intent", lambda dsn, i: self.intent.discard(i))
        monkeypatch.setattr(incident_store, "withdraw_incident", lambda dsn, i, r: self.withdrawn.add(i))
        monkeypatch.setattr(incident_store, "record_incident_status",
                            lambda dsn, i, s, reason=None: self.status.__setitem__(i, (s, reason)))

        def withdraw_open(dsn, node_id, site=None, exclude=None, reason=""):
            hit = [i for i, n in self.open.items() if n == node_id and i != exclude]
            self.withdrawn.update(hit)
            return hit
        monkeypatch.setattr(incident_store, "withdraw_open_for_node", withdraw_open)
        return self


def _env(monkeypatch, fake_store=True):
    set_active_manifest(load_manifest("replay"))
    reintegration_commit.reset()
    stream: list[dict] = []
    events.set_event_sink(stream.append)
    calls: list[dict] = []

    def fake_request(action, node_id, **kw):
        calls.append({"action": action, "node_id": node_id, **kw})
        return {"decision": {"verdict": "allow"}, "dispatch_result": {"ok": True},
                "action_record": {"action_taken": action, "node_id": node_id, "dispatch_result": {"ok": True}}}
    monkeypatch.setattr(heal_graph, "request_action", fake_request)
    monkeypatch.setattr(heal_graph, "governance_client", lambda: FakeGovernance())
    monkeypatch.setattr(heal_graph, "audit_sink", lambda m: type("S", (), {"submit": lambda self, r: None})())
    monkeypatch.setattr(ReplayPlant, "record_effect", lambda self, conf, incident=None, audit=True, **f: conf)
    store = FakeStore().install(monkeypatch) if fake_store else None
    return {"stream": stream, "calls": calls, "store": store, "authority": ApprovalAuthority()}


@pytest.fixture
def env(monkeypatch):
    yield _env(monkeypatch)
    events.set_event_sink(None)
    reintegration_commit.reset()


@pytest.fixture
def env_pg(monkeypatch):
    """Fakes for dispatch and governance, the real incident store."""
    yield _env(monkeypatch, fake_store=False)
    events.set_event_sink(None)
    reintegration_commit.reset()


def _plant(n=40, restore=CONFIRMED):
    return ReplayPlant.constant(CLEAN, n, t0=20_000.0, step_s=900.0, effects={"reintegrate_node": restore,
                                                                             "isolate_node": CONFIRMED})


def _app(plant, dsn="fake-dsn", interrupt=True, **kw):
    intent, dispatched = recovery.restore_hooks(dsn, **kw)
    return heal_graph.build_heal_graph(InMemorySaver(), plant, interrupt_before_reintegrate=interrupt,
                                       on_restore_intent=intent, on_restore_dispatched=dispatched)


def _start(app, incident):
    cfg = {"configurable": {"thread_id": incident}}
    out = app.invoke({"incident_id": incident, "node_id": NODE, "skip_isolate": True, "criticality": "normal"},
                     config=cfg)
    return cfg, out


def _stages(stream, stage):
    return [e for e in stream if e["stage"] == stage]


# --- commit point ------------------------------------------------------------------

def _commit(incident, verify=None, version=None, write=lambda: {"ok": 1}):
    return reintegration_commit.commit_and_write(
        incident, "normal", FakeGovernance(), verify or (lambda: {"verify_clean": True}),
        version or (lambda: 0), write, node_id=NODE)


def test_commit_fails_closed_without_verify_or_version(env):
    reintegration_commit.grant_approval("i1", NODE)
    r = reintegration_commit.commit_and_write("i1", "normal", FakeGovernance(), None, lambda: 0, lambda: 1, node_id=NODE)
    assert not r.committed and r.reason == "verify_fn_missing"
    r = reintegration_commit.commit_and_write("i1", "normal", FakeGovernance(), lambda: {"verify_clean": True}, None,
                                              lambda: 1, node_id=NODE)
    assert not r.committed and r.reason == "version_fn_missing"


def test_isolation_between_final_verify_and_write_blocks_restore(env):
    """The isolation lands after gate 3 finished and before the locked
    section: the version read at verify end triggers it."""
    reintegration_commit.grant_approval("i2", NODE)
    written = []
    calls = {"n": 0}

    def version():
        calls["n"] += 1
        if calls["n"] == 1:
            recovery.note_isolation(NODE, dsn=None, new_incident="i3")
        return 0
    r = _commit("i2", version=version, write=lambda: written.append(1))
    assert not r.committed and r.reason == "approval_withdrawn_by_isolation" and written == []
    assert _stages(env["stream"], "approval_withdrawn")[0]["incident"] == "i2"
    # a withdrawal by isolation is final: no new grant for the superseded incident
    assert reintegration_commit.grant_approval("i2", NODE) is False


def test_isolation_during_verification_bumps_version_and_blocks(env):
    plant = _plant()
    reintegration_commit.register_version_cell(NODE, plant.version_cell)
    reintegration_commit.grant_approval("i4", NODE)
    before = plant.version()

    def verify():
        recovery.note_isolation(NODE, dsn=None, new_incident="i5")
        return {"verify_clean": True}
    r = _commit("i4", verify=verify, version=plant.version)
    assert not r.committed and r.reason == "approval_withdrawn_by_isolation"
    assert plant.version() == before + 1


def test_isolation_epoch_change_after_approval_blocks(env):
    """An isolation of the node after approval whose incident was not
    registered to the node in this process still moves the epoch."""
    reintegration_commit.grant_approval("i6", NODE)
    with reintegration_commit._lock:
        reintegration_commit._isolation_epoch[NODE] = 99
    r = _commit("i6")
    assert not r.committed and r.reason == "isolation_since_approval"


def test_committed_write_spends_the_approval(env):
    reintegration_commit.grant_approval("i7", NODE)
    assert _commit("i7").committed
    assert not reintegration_commit.is_approved("i7")
    r = _commit("i7")
    assert not r.committed and r.reason == "approval_consumed"
    assert reintegration_commit.grant_approval("i7", NODE) is False


def test_note_isolation_is_durable_and_supersedes(env):
    env["store"].open = {"old": NODE, "new": NODE}
    reintegration_commit.register_incident("old", NODE)
    withdrawn = recovery.note_isolation(NODE, dsn="fake-dsn", new_incident="new", runner="stack")
    assert withdrawn == ["old"] and "old" in env["store"].withdrawn and "new" not in env["store"].withdrawn
    assert env["store"].status["old"][0] == incident_store.SUPERSEDED
    assert _stages(env["stream"], "incident_superseded")[0]["by_incident"] == "new"


# --- graph: isolation, confirmation, intent -----------------------------------------

def test_blocked_isolation_stops_the_incident(env, monkeypatch):
    def refused(action, node_id, **kw):
        return {"decision": {"verdict": "deny"}, "dispatch_result": None,
                "action_record": {"action_taken": "blocked", "node_id": node_id}}
    monkeypatch.setattr(heal_graph, "request_action", refused)
    app = _app(_plant())
    out = app.invoke({"incident_id": "b1", "node_id": NODE, "skip_isolate": False},
                     config={"configurable": {"thread_id": "b1"}})
    assert out["recovery_outcome"] == "isolation_not_dispatched"
    assert "verify_clean" not in out and recovery.status_for(out) == incident_store.ESCALATED


def _approve(app, cfg, env, incident):
    return app.invoke(Command(resume=env["authority"].issue(incident, NODE)), config=cfg)


@pytest.mark.parametrize("effect,outcome,status", [(CONFIRMED, "reintegrated", incident_store.REINTEGRATED),
                                                   (NOT_CONFIRMED, "restore_unconfirmed",
                                                    incident_store.RESTORE_UNCONFIRMED)])
def test_reintegrated_only_after_effect_confirmed(env, effect, outcome, status):
    app = _app(_plant(restore=effect), interrupt=False)
    cfg, out = _start(app, "c1")
    out = _approve(app, cfg, env, "c1")
    assert out["recovery_outcome"] == outcome and recovery.status_for(out) == status
    closed = _stages(env["stream"], "incident_closed")[-1]
    assert closed["outcome"] == outcome
    if effect != CONFIRMED:
        assert any(e.get("reason") == "restore_unconfirmed" for e in _stages(env["stream"], "escalation"))
    # the restoration intent was written before the request, then the dispatch recorded
    stages = [e["stage"] for e in env["stream"]]
    assert stages.index("restoration_requested") < stages.index("restoration_dispatched")
    assert "c1" in env["store"].intent


# --- resume ------------------------------------------------------------------------

def _restart():
    """A process restart: in-process approvals are gone."""
    reintegration_commit.reset()


def test_resume_before_reintegrate_rearms_from_token(env):
    app = _app(_plant())
    cfg, _ = _start(app, "r1")
    _approve(app, cfg, env, "r1")
    assert app.get_state(cfg).next == ("reintegrate",)
    _restart()
    out = recovery.resume(app, cfg, incident_id="r1", node_id=NODE, dsn="fake-dsn")
    assert out["recovery_outcome"] == "reintegrated", out
    assert _stages(env["stream"], "approval_restored")
    assert [c["action"] for c in env["calls"]] == ["reintegrate_node"]


def test_resume_between_approval_gate_and_policy_check_rearms(env):
    """Kill after approval_gate, before policy_check (round 3: this resume
    point was not re-armed and was always blocked)."""
    app = _app(_plant(), interrupt=False)
    cfg, _ = _start(app, "r2")
    token = env["authority"].issue("r2", NODE)
    app.update_state(cfg, {"approved": True, "approval_token": token, "approval_id": token["approval_id"]},
                     as_node="approval_gate")
    assert app.get_state(cfg).next == ("policy_check",)
    _restart()
    out = recovery.resume(app, cfg, incident_id="r2", node_id=NODE, dsn="fake-dsn")
    assert out["recovery_outcome"] == "reintegrated", out


def test_resume_without_token_or_withdrawn_is_blocked(env):
    app = _app(_plant())
    cfg, _ = _start(app, "r3")
    app.invoke(Command(resume=True), config=cfg)          # bare True: no token in the checkpoint
    _restart()
    out = recovery.resume(app, cfg, incident_id="r3", node_id=NODE, dsn="fake-dsn")
    assert out["recovery_outcome"] == "blocked:restart_approval_not_recoverable"
    assert env["calls"] == []

    cfg, _ = _start(app, "r4")
    _approve(app, cfg, env, "r4")
    env["store"].withdrawn.add("r4")                      # an isolation withdrew it before the kill
    _restart()
    out = recovery.resume(app, cfg, incident_id="r4", node_id=NODE, dsn="fake-dsn")
    assert out["recovery_outcome"] == "blocked:approval_withdrawn_by_isolation"
    assert env["calls"] == []


def test_resume_expired_token_is_blocked(env):
    app = _app(_plant())
    cfg, _ = _start(app, "r5")
    app.invoke(Command(resume=env["authority"].issue("r5", NODE, ttl_s=-1.0)), config=cfg)
    _restart()
    out = recovery.resume(app, cfg, incident_id="r5", node_id=NODE, dsn="fake-dsn")
    assert out["recovery_outcome"] == "blocked:approval_token_expired"


@pytest.mark.parametrize("applied,outcome,dispatches", [(True, "reintegrated", 0), (False, "reintegrated", 1),
                                                        (None, "blocked:restoration_outcome_unknown", 0)])
def test_resume_reconciles_restoration_intent(env, applied, outcome, dispatches):
    app = _app(_plant())
    cfg, _ = _start(app, "r6")
    _approve(app, cfg, env, "r6")
    env["store"].intent.add("r6")                         # killed after the intent, before the graph recorded
    _restart()
    out = recovery.resume(app, cfg, incident_id="r6", node_id=NODE, dsn="fake-dsn",
                          restoration_applied=lambda: applied)
    assert out["recovery_outcome"] == outcome, out
    assert len(env["calls"]) == dispatches
    assert _stages(env["stream"], "restoration_reconciled")[0]["applied"] is applied


def test_resume_reisolates_a_released_node(env):
    app = _app(_plant())
    cfg, _ = _start(app, "r7")                            # waiting for approval
    reissued = []
    out = recovery.resume(app, cfg, incident_id="r7", node_id=NODE, dsn="fake-dsn", shows_isolated=False,
                          reisolate=lambda: reissued.append(1) or True)
    assert reissued == [1] and out.get("__interrupt__")    # continues to approval, not restored
    assert _stages(env["stream"], "isolation_lost_on_resume")

    cfg, _ = _start(app, "r8")
    _approve(app, cfg, env, "r8")                          # approved before the release was seen
    _restart()
    out = recovery.resume(app, cfg, incident_id="r8", node_id=NODE, dsn="fake-dsn", shows_isolated=False,
                          reisolate=lambda: True)
    assert out["recovery_outcome"] == "blocked:approval_withdrawn_by_isolation"
    assert "r8" in env["store"].withdrawn


def test_resume_escalates_when_reisolation_fails(env, monkeypatch):
    app = _app(_plant())
    cfg, _ = _start(app, "r9")
    out = recovery.resume(app, cfg, incident_id="r9", node_id=NODE, dsn="fake-dsn", shows_isolated=False,
                          reisolate=lambda: False)
    assert out["recovery_outcome"] == "blocked:isolation_lost_on_resume"
    assert any(e.get("reason") == "isolation_lost_on_resume" for e in _stages(env["stream"], "escalation"))


def test_reisolation_during_pending_restore_blocks_it(env):
    """A pending restoration (approved, paused before reintegrate) and a new
    isolation of the node: the restore is refused at the commit point."""
    app = _app(_plant())
    cfg, _ = _start(app, "p1")
    _approve(app, cfg, env, "p1")
    recovery.note_isolation(NODE, dsn="fake-dsn", new_incident="p2", runner="stack")
    out = app.invoke(None, config=cfg)
    assert out["reintegrate_result"]["reason"] == "approval_withdrawn_by_isolation"
    assert env["calls"] == []


def test_commit_version_check_in_the_graph(env):
    """The commit point's version compare in a real graph run: an
    observation recorded after gate 3 ended refuses the write."""
    class LatePlant(ReplayPlant):
        bumped = False

        def version(self):
            v = self.version_cell[0]
            if not LatePlant.bumped and self.cursor >= 6:   # first read after gate 3
                LatePlant.bumped = True
                self.version_cell[0] += 1
            return v
    plant = LatePlant([Observation(CLEAN, 20_000.0 + 900.0 * i) for i in range(40)],
                      effects={"reintegrate_node": CONFIRMED})
    app = _app(plant, interrupt=False)
    cfg, _ = _start(app, "v1")
    out = _approve(app, cfg, env, "v1")
    assert out["reintegrate_result"]["reason"] == "observation_changed_at_commit", out
    assert env["calls"] == []


def test_criticality_comes_from_the_manifest(env):
    assert recovery.criticality("test-life-safety") == "life_safety"
    assert recovery.criticality("undeclared-node") is None
    assert recovery.criticality(NODE, "life_safety", incident="x") == "life_safety"
    assert _stages(env["stream"], "criticality_override")[0]["declared"] == "normal"


def test_criticality_override_refused_where_not_declared(env, monkeypatch, tmp_path):
    text = (load_manifest("replay").path.read_text()
            .replace("allow_test_criticality_override = true", "allow_test_criticality_override = false"))
    p = tmp_path / "replay-strict.toml"
    p.write_text(text)
    set_active_manifest(load_manifest(p))
    with pytest.raises(ValueError):
        recovery.criticality(NODE, "life_safety")


# --- live_federate: freshness, clock, terminal status --------------------------------

class FakeHelics:
    """The pyhelics calls HelicsPlant makes, over scripted inputs: each input
    is a list of (value, updated, update_time) consumed one per read."""

    def __init__(self, inputs, t0=0.0):
        self.inputs = inputs
        self.t = t0
        self.pos = {k: 0 for k in inputs}
        self.requests = []

    def _cur(self, inp):
        seq = self.inputs[inp]
        return seq[min(self.pos[inp], len(seq) - 1)]

    def helicsFederateGetCurrentTime(self, fed):
        return self.t

    def helicsFederateRequestTime(self, fed, t):
        self.requests.append(t)
        self.t = t
        return t

    def helicsInputIsUpdated(self, inp):
        return self._cur(inp)[1]

    def helicsInputLastUpdateTime(self, inp):
        return self._cur(inp)[2]

    def helicsInputGetVector(self, inp):
        v = self._cur(inp)[0]
        self.pos[inp] += 1
        return v


def _helics_plant(api, **kw):
    from agents.live_federate import HelicsPlant
    set_active_manifest(load_manifest("cosim-ieee13"))
    return HelicsPlant("fed", "main", step_s=900.0, version_cell=[0], api=api, calibration_key=None, **kw)


def test_helics_frozen_publisher_is_not_fresh():
    fresh = [(CLEAN, True, 900.0 * (i + 1)) for i in range(2)]
    frozen = [(CLEAN, False, 1800.0)] * 10                       # the publisher stopped: same value, no update
    api = FakeHelics({"main": fresh + frozen})
    plant = _helics_plant(api)
    plant.begin_verification("regulator-reg1", "f1")
    obs = [plant.observe() for _ in range(6)]
    assert [o.fresh for o in obs[:2]] == [True, True]
    assert obs[2:] == [None] * 4                                 # nothing new arrived: not an observation

    # update flag set but no newer update time (a re-delivered old value): nothing new
    api = FakeHelics({"main": [(CLEAN, True, 900.0), (CLEAN, True, 900.0)]})
    plant = _helics_plant(api)
    plant.begin_verification("regulator-reg1", "f2")
    assert plant.observe().fresh is True and plant.observe() is None

    # a new value older than the isolation it would undo: stale (resets the streak)
    api = FakeHelics({"main": [(CLEAN, True, 900.0), (CLEAN, True, 4500.0)]})
    plant = _helics_plant(api)
    plant.evidence_after_s = 3600.0
    plant.begin_verification("regulator-reg1", "f3")
    assert [plant.observe().fresh for _ in range(2)] == [False, True]


def test_helics_substep_grant_counts_once_per_new_pair():
    """A grant between steps (the reported value republished 0.01 s after the
    reference) is not a second observation of the same step."""
    from agents.core.verify import needs_reference
    api = FakeHelics({"main": [(CLEAN, True, 900.0), (CLEAN, True, 900.01), (CLEAN, True, 1800.0)],
                      "ref": [(CLEAN, True, 900.0), (CLEAN, False, 900.0), (CLEAN, True, 1800.0)]})
    plant = _helics_plant(api, reference_input="ref")
    plant.begin_verification("bus-634", "s1")
    assert needs_reference("bus-634")
    first, second, third = plant.observe(), plant.observe(), plant.observe()
    assert first.fresh and len(first.features) == 12
    assert second is None
    assert third.fresh


def test_helics_frozen_publisher_fails_verification():
    api = FakeHelics({"main": [(CLEAN, True, 900.0)] + [(CLEAN, False, 900.0)] * 20})
    plant = _helics_plant(api, max_sim_time_s=900.0 * 20)
    out = plant.verify_evidence("regulator-reg1", required=3)
    assert not out["verify_clean"]


def test_helics_restart_presents_federation_time():
    api = FakeHelics({"main": [(CLEAN, True, 27_000.0)], "eff": [([150.0], True, 27_000.0)]})
    plant = _helics_plant(api, effect_sub="eff")
    out = plant.resume({"incident_id": "x", "node_id": "bus-634"})
    assert out["sim_time_s"] == 27_000.0 and api.requests == [0.02, 27_000.0]
    assert out["shows_isolated"] is False                 # 150 kW: not isolated


@pytest.mark.parametrize("result,status", [
    ({"recovery_outcome": "reintegrated"}, incident_store.REINTEGRATED),
    ({"recovery_outcome": "restore_unconfirmed", "reintegrate_result": {"action_taken": "reintegrate_node"}},
     incident_store.RESTORE_UNCONFIRMED),
    ({"recovery_outcome": "blocked:approval_withdrawn_by_isolation",
      "reintegrate_result": {"action_taken": "blocked"}}, incident_store.BLOCKED),
    ({"reintegrate_result": {"action_taken": "blocked"}}, incident_store.BLOCKED),  # never closed by the graph
    ({"recovery_outcome": "not_verified", "verify_clean": False}, incident_store.NOT_RECOVERED),
    ({"recovery_outcome": "policy_escalate"}, incident_store.ESCALATED),
    ({"recovery_outcome": "approval_rejected"}, incident_store.APPROVAL_REJECTED),
])
def test_live_federate_terminal_status(env, result, status):
    from agents.live_federate import _record_terminal_status
    assert _record_terminal_status("t1", result, "fake-dsn") == status
    assert env["store"].status["t1"][0] == status


# --- file observer plant: resume reads the binding ------------------------------------

def test_file_observer_resume_reads_commanded_state(tmp_path):
    import json

    from agents.healing.plant_session import VOLTAGE, FileObserverPlant
    set_active_manifest(load_manifest("cosim-ieee13"))
    rows = [{"sequence": i, "sim_time_s": 3600.0 + 900 * i, VOLTAGE: CLEAN, "capture_monotonic": time.monotonic(),
             "source_times": {VOLTAGE: 3600.0 + 900 * i}, "pydss.Load.634a.Powers": [0.0]} for i in range(3)]
    (tmp_path / "observer.json").write_text(json.dumps(rows))
    log = []

    def refresh():
        for r in rows:
            r["capture_monotonic"] = time.monotonic()
        rows.append({**rows[-1], "sequence": rows[-1]["sequence"] + 1, "sim_time_s": rows[-1]["sim_time_s"] + 900,
                     "source_times": {VOLTAGE: rows[-1]["sim_time_s"] + 900}, "capture_monotonic": time.monotonic()})
        (tmp_path / "observer.json").write_text(json.dumps(rows))
    plant = FileObserverPlant(tmp_path, {"node_id": NODE}, lambda s, **f: log.append({"stage": s, **f}),
                              lambda b: None)
    plant.next_row = lambda: rows[-1]           # a new sample of the continuing plant
    ack = tmp_path / "commands.applied.json"
    durable = {"incident_id": "fo1", "thread_id": "t", "status": "isolated", "issued_at": 3600.0}

    def write_ack(value):
        ack.write_text(json.dumps({"commands": {plant.mech.target_topic: {"value": value}}}))
    write_ack(plant.mech.baseline_value)
    refresh()
    assert plant.resume(durable, reissue=lambda: True)["shows_isolated"] is False
    write_ack(plant.mech.isolating_value)
    refresh()
    assert plant.resume(durable, reissue=lambda: True)["shows_isolated"] is True
    assert plant.restoration_applied(durable) is False
    write_ack(plant.mech.baseline_value)
    assert plant.restoration_applied(durable) is True
    ack.unlink()
    assert plant.restoration_applied(durable) is None


# --- incident store against Postgres ---------------------------------------------------

def _pg():
    try:
        import psycopg

        from agents.graph import get_postgres_dsn
        dsn = get_postgres_dsn()
        with psycopg.connect(dsn, connect_timeout=2):
            return dsn
    except Exception:
        return None


@pytest.mark.skipif(_pg() is None, reason="agent-checkpoint-db not running")
def test_incident_store_scoping_withdrawal_and_migration():
    import psycopg
    store = incident_store
    dsn = _pg()
    schema = "mig_" + uuid.uuid4().hex[:8]
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
        # the pre-round-3 table
        conn.execute(f"CREATE TABLE {schema}.healing_incidents (incident_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL, "
                     "node_id TEXT NOT NULL, status TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), "
                     "updated_at TIMESTAMPTZ NOT NULL DEFAULT now())")
        conn.execute(f"INSERT INTO {schema}.healing_incidents VALUES ('legacy', 't', 'n1', 'in_progress', now(), now())")
    sdsn = dsn + f"?options=-csearch_path%3D{schema}"
    try:
        store.record_incident_start(sdsn, "a", "ta", "n1", runner="stack", site="s1")
        store.record_incident_start(sdsn, "b", "tb", "n1", runner="live_federate", site="s1")
        store.record_incident_start(sdsn, "c", "tc", "n1", runner="stack", site="s2")
        ids = [i["incident_id"] for i in store.recover_open_incidents(sdsn, site="s1", runner="stack")]
        assert ids == ["a"]                                   # not b (other runner), c (other site), legacy
        assert {i["incident_id"] for i in store.recover_open_incidents(sdsn, scoped=False)} == {"legacy", "a", "b", "c"}
        assert sorted(store.withdraw_open_for_node(sdsn, "n1", site="s1", exclude="b")) == ["a"]
        assert store.is_approval_withdrawn(sdsn, "a") and not store.is_approval_withdrawn(sdsn, "b")
        store.record_restoration_intent(sdsn, "b")
        assert store.restoration_intent(sdsn, "b")
        store.clear_restoration_intent(sdsn, "b")
        assert not store.restoration_intent(sdsn, "b")
        store.record_incident_status(sdsn, "a", store.BLOCKED, reason="approval_withdrawn_by_isolation")
        assert store.get_incident(sdsn, "a")["status"] == "blocked"
        with pytest.raises(ValueError):
            store.record_incident_status(sdsn, "a", "made_up")
        assert store.recover_open_incidents(sdsn, site="s1", runner="stack") == []
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA {schema} CASCADE")


# --- stack runner against Postgres -------------------------------------------------------

@pytest.mark.skipif(_pg() is None, reason="agent-checkpoint-db not running")
@pytest.mark.parametrize("killed_at", ["approval_pending", "before_policy_check"])
def test_stack_resume_at_startup(env_pg, monkeypatch, killed_at):
    from langgraph.checkpoint.postgres import PostgresSaver

    from agents import stack
    env = env_pg
    dsn = _pg()
    real_recover = incident_store.recover_open_incidents
    plant = _plant()
    iid, tid = stack.open_incident(NODE, 0.0)
    # only this test's incident (other runs may share the database)
    monkeypatch.setattr(incident_store, "recover_open_incidents",
                        lambda d, **kw: [i for i in real_recover(d, **kw) if i["incident_id"] == iid])
    monkeypatch.setattr(stack, "_approval_resume", lambda i, n, t, a, **kw: env["authority"].issue(i, n))
    try:
        with PostgresSaver.from_conn_string(dsn) as cp:
            cp.setup()
            app = stack._heal_app(cp, plant, dsn)
            cfg = {"configurable": {"thread_id": tid}}
            out = app.invoke({"incident_id": iid, "node_id": NODE, "skip_isolate": True, "criticality": "normal"},
                             config=cfg)
            assert out.get("__interrupt__")
            if killed_at == "before_policy_check":
                token = env["authority"].issue(iid, NODE)
                app.update_state(cfg, {"approved": True, "approval_token": token,
                                       "approval_id": token["approval_id"]}, as_node="approval_gate")
        reintegration_commit.reset()                       # the process died
        resumed = stack.resume_open_incidents_at_startup(None, NODE, None, None, True, lambda: 30_000.0,
                                                         plant=plant)
        assert [r["final_status"] for r in resumed] == ["reintegrated"], resumed
        assert incident_store.get_incident(dsn, iid)["status"] == incident_store.REINTEGRATED
        if killed_at == "before_policy_check":
            assert any(e["stage"] == "approval_restored" for e in env["stream"])
    finally:
        if incident_store.get_incident(dsn, iid)["status"] == incident_store.OPEN:
            incident_store.record_incident_status(dsn, iid, incident_store.BLOCKED, reason="test cleanup")


@pytest.mark.skipif(_pg() is None, reason="agent-checkpoint-db not running")
def test_stack_every_isolation_opens_an_incident_and_supersedes(env_pg):
    from agents import stack
    dsn = _pg()
    a, _ = stack.open_incident(NODE, 0.0)
    b, _ = stack.open_incident(NODE, 900.0)
    try:
        assert incident_store.get_incident(dsn, a)["status"] == incident_store.SUPERSEDED
        assert incident_store.get_incident(dsn, a)["approval_withdrawn"]
        assert incident_store.get_incident(dsn, b)["status"] == incident_store.OPEN
        assert not incident_store.get_incident(dsn, b)["approval_withdrawn"]
    finally:
        incident_store.record_incident_status(dsn, b, incident_store.BLOCKED, reason="test cleanup")


def test_containment_detection_names_a_declared_detector(tmp_path):
    from agents.core.signer import declared_detector_ids
    set_active_manifest(load_manifest("cosim-ieee13"))
    m = load_manifest("cosim-ieee13")
    band = recovery.containment_detection(NODE, "t")
    assert band["detector_id"] == "band_rule" and band["detector_id"] in declared_detector_ids(m)
    z = recovery.containment_detection("bus-634", "t")
    assert z["detector_id"] == "zscore" and z["calibration_hash"] == m.calibration_hash
    # a forecaster-only site: the model hash goes with the forecaster id
    text = m.path.read_text().replace('[detector]\n', '[detector]\nallowed_detector_ids = ["stackedgru"]\n', 1)
    p = tmp_path / "fc.toml"
    p.write_text(text)
    set_active_manifest(load_manifest(p))
    fc = recovery.containment_detection("bus-634", "t")
    assert fc["detector_id"] == "stackedgru" and fc["model_hash"] == load_manifest(p).model_hash


# --- command-path recovery evidence (round 3) ------------------------------------------

def _cmd_plant(blocked, *, available=True, n=10, step=900.0, rows=None):
    """Clean output every step from 18000 s; the isolation point observed the
    channel at every recorded step (quiet unless listed in `blocked`), or the
    explicit isolation-point `rows`; available=False: no isolation point."""
    obs = [Observation(CLEAN, 18000.0 + i * step) for i in range(n)]
    return ReplayPlant(obs, effects={"reintegrate_node": CONFIRMED}, blocked_attempts=blocked,
                       **({"command_rows": None} if not available else {"command_rows": rows} if rows is not None
                          else {}))


def test_command_path_requires_a_quiet_channel(env):
    set_active_manifest(load_manifest("replay"))
    assert load_manifest("replay").get("recovery.command_path", {}).get(NODE)["quiet_steps"] == 3
    # no blocked attempts: output clean and the channel observed quiet
    out = _cmd_plant([]).verify_evidence(NODE, required=3)
    assert out["verify_clean"] and out["command_path"]["quiet_ok"] and out["command_path"]["blocked_attempts"] == 0
    assert out["command_path"]["observed_quiet_steps"] == 3
    # a blocked attempt long before the clean window: quiet again
    out = _cmd_plant([{"sim_time_s": 10_000.0}]).verify_evidence(NODE, required=3)
    assert out["verify_clean"] and out["command_path"]["quiet_ok"]


def _rows(times, attempt_at=()):
    return [{"sim_time_s": t, "node_id": NODE, "observed": "attempt" if t in attempt_at else "none"} for t in times]


def test_missing_rows_are_not_quiet(env):
    """Review item 7: the isolation point logs one row per isolated step; a
    step without a row was not observed and is not quiet. An empty log (the
    relay ran but observed nothing) used to count as quiet."""
    set_active_manifest(load_manifest("replay"))
    out = _cmd_plant(None, rows=[]).verify_evidence(NODE, required=3)
    assert out["verify_clean"] is False and out["command_path"]["reason"] == "command_path_not_observed"
    # three quiet rows, but with a gap (19800 missing): the run is broken
    out = _cmd_plant(None, rows=_rows([18000.0, 18900.0, 20700.0])).verify_evidence(NODE, required=3)
    assert out["verify_clean"] is False
    # the rows stop before the evidence (the isolation point died): not current
    out = _cmd_plant(None, rows=_rows([16200.0, 17100.0, 18000.0])).verify_evidence(NODE, required=3)
    assert out["verify_clean"] is False and out["command_path"]["reason"] == "command_path_not_observed"
    # three consecutive observed-quiet rows ending at the evidence: quiet
    out = _cmd_plant(None, rows=_rows([18000.0, 18900.0, 19800.0])).verify_evidence(NODE, required=3)
    assert out["verify_clean"] and out["command_path"]["observed_quiet_steps"] == 3
    # an attempt inside the run resets it
    out = _cmd_plant(None, rows=_rows([18000.0, 18900.0, 19800.0], attempt_at=(18900.0,))).verify_evidence(
        NODE, required=3)
    assert out["verify_clean"] is False and out["command_path"]["reason"] == "command_attempts_not_quiet"


def test_command_quiet_rule_directly():
    from agents.core.plant import command_quiet
    rows = _rows([0.0, 900.0, 1800.0, 2700.0], attempt_at=(0.0,))
    assert command_quiet(rows, 3, 900.0, 2700.0)["quiet_ok"]
    assert not command_quiet(rows, 3, 900.0, 1800.0)["quiet_ok"]          # only two quiet rows by then
    assert not command_quiet(rows, 3, 900.0, 5400.0)["quiet_ok"]          # latest row too old for the evidence
    # rows at one time are merged, an attempt wins; legacy rows without
    # "observed" are attempts
    merged = rows + [{"sim_time_s": 2700.0, "observed": "attempt"}]
    assert not command_quiet(merged, 3, 900.0, 2700.0)["quiet_ok"]
    assert not command_quiet([{"sim_time_s": 2700.0}] + _rows([900.0, 1800.0]), 1, 900.0, 2700.0)["quiet_ok"]


def test_persistent_attacker_blocks_restoration(env):
    """Output is clean (the isolation works) but the attacker keeps commanding,
    so the last blocked attempt is within the quiet window: not clean."""
    set_active_manifest(load_manifest("replay"))
    recent = [{"sim_time_s": 18000.0 + i * 900.0} for i in range(10)]   # every step, up to ~now
    out = _cmd_plant(recent).verify_evidence(NODE, required=3)
    assert out["verify_clean"] is False and out["command_path"]["quiet_ok"] is False
    assert out["command_path"]["blocked_attempts"] == 3          # observed by the evidence's time (19800 s)
    assert out["command_path"]["reason"] == "command_attempts_not_quiet"


def test_attacker_that_stops_restores_after_the_quiet_period(env):
    """The channel is quiet once the last blocked attempt is quiet_steps (3)
    plant steps behind the current clean evidence. A verification whose clean
    observations (ending at 19800 s) postdate the last attempt (17100 s) by at
    least 3 steps (2700 s) is clean; in the running system verification re-runs
    until this holds, so a stopped attacker restores and a persistent one does
    not."""
    set_active_manifest(load_manifest("replay"))
    stopped = [{"sim_time_s": 16200.0}, {"sim_time_s": 17100.0}]         # last attempt 17100
    out = _cmd_plant(stopped).verify_evidence(NODE, required=3)          # 3rd clean obs at 19800
    assert out["verify_clean"] and out["command_path"]["quiet_ok"]
    # an attempt observed inside the clean window (18900) leaves only one
    # observed-quiet step after it by 19800: not yet clean
    out = _cmd_plant([{"sim_time_s": 18900.0}]).verify_evidence(NODE, required=3)
    assert out["verify_clean"] is False


def test_unavailable_command_path_fails_closed(env):
    set_active_manifest(load_manifest("replay"))
    out = _cmd_plant([], available=False).verify_evidence(NODE, required=3)
    assert out["verify_clean"] is False and out["command_path"]["reason"] == "command_path_unavailable"


def test_baselines_do_not_apply_the_command_path_rule(env):
    """An ungoverned baseline restores on plant output alone (command_path=False),
    even while the attacker keeps commanding."""
    set_active_manifest(load_manifest("replay"))
    recent = [{"sim_time_s": 18000.0 + i * 900.0} for i in range(10)]
    out = _cmd_plant(recent).verify_evidence(NODE, required=3, command_path=False)
    assert out["verify_clean"] and "command_path" not in out


def test_pure_measurement_node_has_no_command_path(env):
    set_active_manifest(load_manifest("replay"))
    assert "bus-634" not in (load_manifest("replay").get("recovery.command_path") or {})
    ref = [1.0, -2.0, 1.0, -122.0, 1.0, 118.0]
    out = ReplayPlant.constant(ref + ref, 4).verify_evidence("bus-634", required=3)
    assert out["verify_clean"] and "command_path" not in out


def test_file_observer_reads_the_isolation_point_log(tmp_path):
    import json as _json

    from agents.healing.plant_session import VOLTAGE, FileObserverPlant
    set_active_manifest(load_manifest("cosim-ieee13"))
    rows = [{"sequence": i, "sim_time_s": 3600.0 + 900 * i, VOLTAGE: CLEAN, "capture_monotonic": time.monotonic(),
             "source_times": {VOLTAGE: 3600.0 + 900 * i}, "pydss.Load.634a.Powers": [0.0]} for i in range(3)]
    (tmp_path / "observer.json").write_text(_json.dumps(rows))
    plant = FileObserverPlant(tmp_path, {"node_id": NODE}, lambda s, **f: None, lambda b: None)
    assert plant.blocked_attempts(NODE) is None                       # no log yet: unavailable (fail closed)
    log = tmp_path / "blocked_attempts.jsonl"
    log.write_text(_json.dumps({"sim_time_s": 7200.0, "node_id": NODE, "source": "attacker", "value": 0.9}) + "\n"
                   + _json.dumps({"sim_time_s": 7200.0, "node_id": "other", "value": 0.9}) + "\n")
    got = plant.blocked_attempts(NODE, since_t=3600.0)
    assert [a["sim_time_s"] for a in got] == [7200.0]                 # scoped to the node and since_t
    assert plant.blocked_attempts(NODE, since_t=9000.0) == []


# --- periodic re-verification of an isolated incident (round 3) -------------------------
#
# The replay site declares recovery.reverify_interval_s = 1800 and
# reverify_max_s = 21600 (plant seconds) and regulator-reg1's command path with
# quiet_steps = 3 (2700 s at 900 s steps).

START = 18_000.0
STEP = 900.0


class _AttackPlant(ReplayPlant):
    """Clean output every plant step from `t0` (the isolation works), and an
    isolation point that records one blocked command attempt per step while
    the attacker commands: from START until stop_s (None: persistent), never
    past the current plant time (the log only holds what already happened)."""

    def __init__(self, stop_s, *, t0=START, n=80, withdraw_at_s=None, incident=None):
        super().__init__([Observation(CLEAN, t0 + i * STEP) for i in range(n)],
                         effects={"reintegrate_node": CONFIRMED, "isolate_node": CONFIRMED})
        self.stop_s = stop_s
        self.withdraw_at_s = withdraw_at_s
        self.incident = incident

    def observe(self):
        obs = super().observe()
        if self.withdraw_at_s is not None and self.plant_time_now() >= self.withdraw_at_s:
            reintegration_commit.mark_withdrawn_by_isolation(self.incident)   # a new isolation superseded it
        return obs

    def command_path_rows(self, node_id, since_t=None):
        """One isolation-point row per plant step up to now: an attempt while
        the attacker commands, none after it stopped (review item 7)."""
        now = self.plant_time_now() or START
        out, t = [], self.recording[0].plant_time_s
        while t <= now:
            attempt = t >= START and (self.stop_s is None or t < self.stop_s)
            if since_t is None or t >= since_t:
                out.append({"sim_time_s": t, "node_id": node_id, "observed": "attempt" if attempt else "none"})
            t += STEP
        return out


def _reverify_app(plant, saver=None):
    intent, dispatched = recovery.restore_hooks("fake-dsn")
    return heal_graph.build_heal_graph(saver or InMemorySaver(), plant, on_restore_intent=intent,
                                       on_restore_dispatched=dispatched)


def test_reverify_config_comes_from_the_manifest(env):
    assert heal_graph.reverify_config() == (1800.0, 21600.0)


def test_stopping_attacker_restores_after_the_quiet_period_without_restart(env):
    stop = START + 4 * 3600.0
    plant = _AttackPlant(stop)
    app = _reverify_app(plant)
    cfg, out = _start(app, "rv1")
    assert out.get("__interrupt__"), out                       # re-verified in the same run, now asks approval
    scheduled = _stages(env["stream"], "reverification_scheduled")
    assert len(scheduled) >= 2 and all(e["quiet_ok"] is False for e in scheduled)
    assert all(e["output_clean"] for e in scheduled)           # output was clean; the command path was not quiet
    st = app.get_state(cfg).values
    assert st["verify_clean"] and st["reverify_count"] >= 2 and st["reverify_started_s"] == START + 2 * STEP
    # the passing verification ends at least quiet_steps after the last blocked attempt
    last_attempt = stop - STEP
    assert st["verify_plant_time_s"] >= last_attempt + 3 * STEP
    out = _approve(app, cfg, env, "rv1")
    assert out["recovery_outcome"] == "reintegrated", out
    assert recovery.status_for(out) == incident_store.REINTEGRATED
    assert [c["action"] for c in env["calls"]] == ["reintegrate_node"]
    assert env["calls"][0]["plant_time_s"] >= last_attempt + 3 * STEP
    assert not _stages(env["stream"], "escalation")


def test_persistent_attacker_is_never_restored_and_escalates_after_reverify_max(env):
    plant = _AttackPlant(None)
    app = _reverify_app(plant)
    cfg, out = _start(app, "rv2")
    assert out["recovery_outcome"] == "not_verified", out
    assert recovery.status_for(out) == incident_store.NOT_RECOVERED
    assert env["calls"] == []                                  # never restored
    esc = _stages(env["stream"], "reverification_escalated")
    assert len(esc) == 1
    assert esc[0]["plant_time_s"] - esc[0]["started_s"] >= 21600.0
    assert any(e.get("reason") == "reverification_exhausted" for e in _stages(env["stream"], "escalation"))
    started = _stages(env["stream"], "reverification_started")
    assert len(started) >= 4                                    # periodic, not single-pass
    # re-verification stops at escalation: nothing after the incident closed
    stages = [e["stage"] for e in env["stream"]]
    assert stages[-1] == "incident_closed" and stages.count("verification_result") == len(started) + 1
    st = app.get_state(cfg).values
    assert st["reverify_escalated"] and not app.get_state(cfg).next


def test_reverification_is_audited(env, monkeypatch):
    records = []
    monkeypatch.setattr(heal_graph, "audit_sink", lambda m: type("S", (), {"submit": lambda self, r: records.append(r)})())
    plant = _AttackPlant(START + 2 * 3600.0)
    app = _reverify_app(plant)
    _start(app, "rv3")
    decisions = [r.extra["decision"] for r in records if r.kind == "reverification"]
    assert "scheduled" in decisions and decisions[-1] == "passed"


@pytest.mark.parametrize("stop_s,outcome", [(START + 4 * 3600.0, "reintegrated"), (None, "not_verified")])
def test_resume_after_restart_continues_the_schedule(env, stop_s, outcome):
    saver = InMemorySaver()
    # the first process sees the plant up to 24300 s, then its window ends
    first = _AttackPlant(stop_s, n=8)
    app = _reverify_app(first, saver)
    cfg = {"configurable": {"thread_id": "rv4"}}
    # the window ends while re-verifying: the graph ends cleanly, nothing raised,
    # the incident open (no log_recovery) with its schedule in the checkpoint
    res = app.invoke({"incident_id": "rv4", "node_id": NODE, "skip_isolate": True, "criticality": "normal"},
                     config=cfg)
    assert heal_graph.reverification_pending(res) and res.get("recovery_outcome") is None
    assert recovery.status_for(res) is None and recovery.close_incident(None, "rv4", res) == incident_store.OPEN
    assert _stages(env["stream"], "reverification_pending")
    snap = app.get_state(cfg)
    assert snap.next == ()                                     # ended, not closed: still in progress
    started, count, target = (snap.values["reverify_started_s"], snap.values.get("reverify_count", 0),
                              snap.values["reverify_next_s"])
    assert not _stages(env["stream"], "incident_closed")
    _restart()
    # the restarted process reads the continuing plant
    second = _AttackPlant(stop_s, t0=START + 8 * STEP, n=80)
    app2 = _reverify_app(second, saver)
    out = recovery.resume(app2, cfg, incident_id="rv4", node_id=NODE, dsn="fake-dsn")
    if out.get("__interrupt__"):
        out = _approve(app2, cfg, env, "rv4")
    assert out["recovery_outcome"] == outcome, out
    st = app2.get_state(cfg).values
    assert st["reverify_started_s"] == started                 # the schedule continued, not restarted
    assert st.get("reverify_count", 0) > count
    first_after = _stages(env["stream"], "reverification_started")[count]
    assert first_after["plant_time_s"] >= target
    if stop_s is None:
        esc = _stages(env["stream"], "reverification_escalated")[0]
        assert esc["started_s"] == started and esc["plant_time_s"] - started < 21600.0 + 1800.0 + 4 * STEP
        assert env["calls"] == []


def test_isolation_during_reverification_supersedes(env):
    plant = _AttackPlant(None, withdraw_at_s=START + 5 * STEP, incident="rv5")
    app = _reverify_app(plant)
    _, out = _start(app, "rv5")
    assert out["recovery_outcome"] == "superseded" and recovery.status_for(out) == incident_store.SUPERSEDED
    assert env["calls"] == []


def test_site_without_reverification_is_single_pass(env, monkeypatch, tmp_path):
    m = load_manifest("replay")
    text = m.path.read_text().replace("reverify_interval_s = 1800.0\n", "").replace("reverify_max_s = 21600.0\n", "")
    p = tmp_path / "single.toml"
    p.write_text(text)
    set_active_manifest(load_manifest(p))
    assert heal_graph.reverify_config() is None
    app = _reverify_app(_AttackPlant(START + 3600.0))
    _, out = _start(app, "rv6")
    assert out["recovery_outcome"] == "not_verified"
    assert not _stages(env["stream"], "reverification_scheduled")


def test_plant_waits(monkeypatch, tmp_path):
    """Each runner's adapter can wait in plant time and reports a window end."""
    from agents.core.plant import PlantWindowEnded
    from agents.stack import SourcePlant
    # HELICS: one time request per step, the window bounds it
    api = FakeHelics({"main": [(CLEAN, True, 900.0)]}, t0=900.0)
    plant = _helics_plant(api, max_sim_time_s=5400.0)
    assert plant.wait_until(3600.0) and api.t == 3600.0 and plant.plant_time_now() == 3600.0
    with pytest.raises(PlantWindowEnded):
        plant.wait_until(9000.0)
    # file observer: rows until the target
    from agents.healing.plant_session import FileObserverPlant
    set_active_manifest(load_manifest("cosim-ieee13"))
    (tmp_path / "observer.json").write_text("[]")
    fo = FileObserverPlant(tmp_path, {"node_id": NODE}, lambda s, **f: None, lambda b: None)
    seen = []

    def next_row():
        t = (fo.latest or {"sim_time_s": 1800.0})["sim_time_s"] + 900.0
        fo.latest = {"sim_time_s": t}
        seen.append(t)
        return fo.latest
    fo.next_row = next_row
    fo.latest = {"sim_time_s": 1800.0}
    assert fo.wait_until(4500.0) and seen == [2700.0, 3600.0, 4500.0]
    assert fo.wait_until(5400.0, should_stop=lambda: True) is False
    # source plant (stack, bench): the run clock; a stopping runner ends the wait
    clock = [0.0]

    def tick():
        clock[0] += 0.05
        return clock[0]
    sp = SourcePlant(lambda: None, poll_seconds=1.0, max_age_s=1.0, plant_time_fn=tick)
    monkeypatch.setattr("agents.stack.time.sleep", lambda s: None)
    assert sp.wait_until(1.0) and clock[0] >= 1.0
    sp.request_stop()
    with pytest.raises(PlantWindowEnded):
        sp.wait_until(10.0)
    assert not SourcePlant(lambda: None, poll_seconds=1.0, max_age_s=1.0).supports_reverification()


def test_live_federate_leaves_a_reverifying_incident_open(env):
    from agents.core.plant import PlantWindowEnded
    from agents.live_federate import _heal_and_close
    log = []

    def ended():
        raise PlantWindowEnded("helics: co-simulation window ends")
    assert _heal_and_close(ended, "lf1", NODE, "fake-dsn", log.append, lambda: 43200.0) is None
    assert "lf1" not in env["store"].status                     # still in progress, not closed
    assert log[-1]["stage"] == "reverification_pending" and _stages(env["stream"], "reverification_pending")
    out = _heal_and_close(lambda: {"recovery_outcome": "not_verified"}, "lf2", NODE, "fake-dsn", log.append,
                          lambda: 0.0)
    assert out and env["store"].status["lf2"][0] == incident_store.NOT_RECOVERED


@pytest.mark.skipif(_pg() is None, reason="agent-checkpoint-db not running")
def test_stack_reverifies_without_restart(env_pg, monkeypatch):
    from agents import stack
    env = env_pg
    dsn = _pg()
    monkeypatch.setattr(stack, "_approval_resume", lambda i, n, t, a, **kw: env["authority"].issue(i, n))
    plant = _AttackPlant(START + 2 * 3600.0)
    out = stack._run_ha(plant, NODE, None, 1.0, START, None, True, plant.plant_time_now)
    try:
        assert out["status"] == incident_store.REINTEGRATED, out
        assert _stages(env["stream"], "reverification_scheduled")
        assert incident_store.get_incident(dsn, out["incident_id"])["status"] == incident_store.REINTEGRATED
    finally:
        if incident_store.get_incident(dsn, out["incident_id"])["status"] == incident_store.OPEN:
            incident_store.record_incident_status(dsn, out["incident_id"], incident_store.BLOCKED, reason="cleanup")


def test_restarted_run_clock_rebases_the_schedule(env):
    """A runner whose plant clock restarts at zero (the stack's run clock):
    the schedule moves with the clock; the downtime extends neither the
    wait nor shortens reverify_max_s."""
    saver = InMemorySaver()
    app = _reverify_app(_AttackPlant(None, n=8), saver)
    cfg = {"configurable": {"thread_id": "rv7"}}
    res = app.invoke({"incident_id": "rv7", "node_id": NODE, "skip_isolate": True, "criticality": "normal"},
                     config=cfg)
    assert heal_graph.reverification_pending(res)
    before = app.get_state(cfg).values
    _restart()
    # new clock starts at 0; this attacker has stopped (no attempts on the new clock)
    second = _AttackPlant(-1.0, t0=0.0, n=80)
    out = recovery.resume(_reverify_app(second, saver), cfg, incident_id="rv7", node_id=NODE, dsn="fake-dsn")
    rebased = _stages(env["stream"], "reverification_rebased")
    assert rebased and rebased[0]["shift_s"] < 0
    st = app.get_state(cfg).values
    assert st["reverify_started_s"] == before["reverify_started_s"] + rebased[0]["shift_s"]
    assert out.get("__interrupt__")


# --- review round 3 follow-up, items 1 to 9 ------------------------------------------------

def _unknown_request(calls):
    """signer -> dispatch where the dispatch reply of a restoration is lost
    (dispatch_unreachable): the record says dispatch_rejected, outcome unknown."""
    def fake(action, node_id, **kw):
        calls.append({"action": action, "node_id": node_id, **kw})
        if action == "reintegrate_node":
            res = {"ok": False, "reason": "dispatch_unreachable: timed out", "outcome_unknown": True}
            return {"decision": {"verdict": "allow"}, "dispatch_result": res,
                    "action_record": {"action_taken": "dispatch_rejected", "node_id": node_id, "dispatch_result": res,
                                      "outcome_unknown": True, "decision_id": kw.get("decision_id")}}
        return {"decision": {"verdict": "allow"}, "dispatch_result": {"ok": True},
                "action_record": {"action_taken": action, "node_id": node_id, "dispatch_result": {"ok": True}}}
    return fake


def test_unknown_restoration_outcome_with_confirmed_effect_is_reintegrated(env, monkeypatch):
    """Item 1: the dispatch reply was lost but the plant shows the restoration."""
    monkeypatch.setattr(heal_graph, "request_action", _unknown_request(env["calls"]))
    app = _app(_plant(restore=CONFIRMED), interrupt=False)
    cfg, _ = _start(app, "u1")
    out = _approve(app, cfg, env, "u1")
    assert out["recovery_outcome"] == "reintegrated", out
    assert out["restoration_effect"]["dispatch_outcome_unknown"] is True
    assert _stages(env["stream"], "restoration_outcome_resolved")
    assert not _stages(env["stream"], "restoration_blocked")


@pytest.mark.parametrize("applied,outcome,status", [
    (True, "reintegrated", incident_store.REINTEGRATED),
    (False, "blocked:restoration_not_applied", incident_store.BLOCKED),
    (None, "blocked:restoration_outcome_unknown", incident_store.ESCALATED)])
def test_unknown_restoration_outcome_stays_open_until_reconciled(env, monkeypatch, applied, outcome, status):
    """Item 1: no reply and no confirmed effect: the incident is never closed
    as blocked without knowing. It stays open with its restoration intent;
    recovery.resume reconciles it with the plant, and a released node is not
    re-isolated meanwhile."""
    monkeypatch.setattr(heal_graph, "request_action", _unknown_request(env["calls"]))
    plant = _plant(restore=NOT_CONFIRMED)
    app = _app(plant, interrupt=False)
    cfg, _ = _start(app, "u2")
    out = _approve(app, cfg, env, "u2")
    assert out.get("recovery_outcome") is None and out["restoration_unresolved"] is True, out
    assert not _stages(env["stream"], "incident_closed")
    assert _stages(env["stream"], "restoration_outcome_unknown")
    assert recovery.close_incident("fake-dsn", "u2", out, default=incident_store.BLOCKED) == incident_store.OPEN
    assert "u2" not in env["store"].status                       # not closed in the store
    assert "u2" in env["store"].intent                           # the intent is kept
    assert not app.get_state(cfg).next
    _restart()
    plant.effects["reintegrate_node"] = CONFIRMED                # the plant now shows the restoration
    reisolated = []
    out = recovery.resume(app, cfg, incident_id="u2", node_id=NODE, dsn="fake-dsn",
                          restoration_applied=lambda: applied, shows_isolated=False,
                          reisolate=lambda: reisolated.append(1) or True)
    assert out["recovery_outcome"] == outcome, out
    assert recovery.status_for(out) == status
    assert reisolated == []                                      # unresolved restoration: never re-isolated
    assert [c["action"] for c in env["calls"]].count("reintegrate_node") == 1     # no second restoration
    assert _stages(env["stream"], "restoration_reconciled")[-1]["phase"] == "outcome_unknown"


def test_dispatch_unreachable_is_outcome_unknown(env, monkeypatch, tmp_path):
    """Item 1, the client side: no reply from dispatch carries outcome_unknown."""
    from agents.core import authority
    from agents.response import actions
    out = authority.dispatch(str(tmp_path / "no.sock"), {}, "", timeout_s=0.2)
    assert out["ok"] is False and out["outcome_unknown"] is True and out["reason"].startswith("dispatch_unreachable")
    monkeypatch.setattr(authority, "authorize", lambda *a, **k: {"decision": {"verdict": "allow"},
                                                                 "envelope": {"x": 1}, "signature": "s"})
    monkeypatch.setattr(authority, "dispatch", lambda *a, **k: {"ok": False, "reason": "dispatch_unreachable: x",
                                                                "outcome_unknown": True})
    rec = actions.request_action("reintegrate_node", NODE, threat_confidence=0.0, decision_id="d-u")["action_record"]
    assert rec["action_taken"] == "dispatch_rejected" and rec["outcome_unknown"] is True
    assert _stages(env["stream"], "dispatch_outcome_unknown")[-1]["decision_id"] == "d-u"
    monkeypatch.setattr(authority, "dispatch", lambda *a, **k: {"ok": False, "reason": "replay"})
    assert actions.request_action("reintegrate_node", NODE, threat_confidence=0.0)["action_record"][
        "outcome_unknown"] is False


def test_restoration_intent_names_its_decision_id(env):
    """Item 2: the decision id exists before the request and the intent hook
    receives it; the request carries the same id."""
    seen = []
    app = _app(_plant(), interrupt=False, on_intent=lambda st, t: seen.append(st.get("restoration_decision_id")))
    cfg, _ = _start(app, "d1")
    _approve(app, cfg, env, "d1")
    assert seen and seen[0] and env["calls"][-1]["decision_id"] == seen[0]


def _fo_plant(tmp_path):
    from agents.healing.plant_session import FileObserverPlant
    set_active_manifest(load_manifest("cosim-ieee13"))
    (tmp_path / "observer.json").write_text("[]")
    events_seen = []
    plant = FileObserverPlant(tmp_path, {"node_id": NODE}, lambda s, **f: events_seen.append((s, f)), lambda b: None)
    return plant, events_seen


def test_file_observer_reconciles_restoration_on_the_relays_durable_records(tmp_path):
    """Item 2: the per-step ack (commands.applied.json) still shows the
    isolation, the relay's durable state and its command log already hold
    the restoration: applied, read from the durable records by decision id."""
    import json as _json
    plant, seen = _fo_plant(tmp_path)
    topic, iso, base = plant.mech.target_topic, plant.mech.isolating_value, plant.mech.baseline_value
    (tmp_path / "commands.applied.json").write_text(_json.dumps({"commands": {topic: {"value": iso,
                                                                                      "decision_id": "iso"}}}))
    durable = {"incident_id": "i1", "restoration_decision_id": "rst"}
    # nothing durable names the restoration yet, the binding holds the isolation: not applied
    assert plant.restoration_applied(durable) is False
    (tmp_path / "commands.state.json").write_text(_json.dumps({"commands": {topic: {"value": base,
                                                                                    "decision_id": "rst"}}}))
    assert plant.restoration_applied(durable) is True               # saved at apply time
    assert seen[-1][1]["source"] == "durable_state"
    (tmp_path / "commands.applied.jsonl").write_text(_json.dumps({"decision_id": "rst", "topic": topic,
                                                                  "outcome": "vetoed", "applied": False}) + "\n")
    assert plant.restoration_applied(durable) is False              # the binding's log: vetoed
    assert seen[-1][1]["source"] == "command_log"
    # an intent without a decision id (written before this rule): the durable value
    assert plant.restoration_applied({"incident_id": "i0"}) is True
    # another decision holds a baseline value: cannot tell
    (tmp_path / "commands.state.json").write_text(_json.dumps({"commands": {topic: {"value": base,
                                                                                    "decision_id": "other"}}}))
    assert plant.restoration_applied({"incident_id": "i2", "restoration_decision_id": "rst2"}) is None


def test_held_isolation_tracks_the_open_incident():
    """Items 4 and 9 (stack runner): a repeat isolation is recorded against
    the node's open incident only while its recovery runs and the plant
    showed the isolation."""
    import threading

    from agents.stack import HeldIsolation
    held = HeldIsolation()
    assert held.incident() is None
    held.open("a")
    stop = threading.Event()
    th = threading.Thread(target=stop.wait)
    held.set_thread("a", th)
    th.start()
    try:
        assert held.incident() is None                            # isolation not shown yet
        held.record_effect("a", True)
        assert held.incident() == "a"
        held.record_effect("other", False)                        # another incident's readback: ignored
        assert held.incident() == "a"
        held.record_effect("a", False)                            # the plant no longer shows it
        assert held.incident() is None
        held.record_effect("a", True)
        held.open("b")                                            # a new incident replaces it
        assert held.incident() is None
    finally:
        stop.set()
        th.join()
    held.open("c")
    done = threading.Thread(target=lambda: None)
    held.set_thread("c", done)
    done.start()
    done.join()
    held.record_effect("c", True)
    assert held.incident() is None                                # recovery finished: incident closed


def test_reflex_graph_answers_a_held_isolation_without_signing(env, monkeypatch):
    """Item 9: a runner that holds the node isolated (confirmed, incident
    open) passes held_isolation; the graph records the repeat against the
    incident and never asks the signer. Without it (E1's load), every
    isolation goes to the signer as before."""
    from agents import graph
    from agents.core import authority
    set_active_manifest(load_manifest("replay"))
    asked = []
    monkeypatch.setattr(authority, "authorize", lambda *a, **k: asked.append(k) or {
        "decision": {"verdict": "allow"}, "envelope": {"e": 1}, "signature": "s"})
    base = {"telemetry": {"node_id": NODE, "features": CLEAN}, "proposed_action": "isolate_node",
            "anomaly_score": 1.0, "detection": {"detector_id": "band_rule"}, "decision_id": "d9", "action_log": []}
    held = graph.check_policy({**base, "held_isolation": {"node_id": NODE, "incident_id": "inc9"}})
    assert held["policy_verdict"] == "already_isolated" and asked == []
    assert held["action_log"][-1]["action_taken"] == "already_isolated"
    assert held["policy_verdict"] not in authority.SIGNED_VERDICTS          # routed to log, not act
    rep = _stages(env["stream"], "isolation_repeated")[-1]
    assert rep["incident"] == "inc9" and rep["deduplicated"] is True
    # another node's hold does not apply
    other = graph.check_policy({**base, "held_isolation": {"node_id": "bus-634", "incident_id": "x"}})
    assert other["policy_verdict"] == "allow" and len(asked) == 1
    plain = graph.check_policy(dict(base))
    assert plain["policy_verdict"] == "allow" and len(asked) == 2


def test_live_federate_evidence_floor_on_resume():
    """Item 6: a resume restores the floor from the incident's isolation time,
    else the reconciliation time; never None."""
    from agents.live_federate import evidence_floor
    assert evidence_floor({"isolation_plant_time_s": 4500.0}, 9000.0) == 4500.0
    assert evidence_floor({"isolation_plant_time_s": None}, 9000.0) == 9000.0
    assert evidence_floor(None, 9000.0) == 9000.0


@pytest.mark.parametrize("shows,reissue_ok,outcome", [(True, None, "open"), (False, True, "reissued"),
                                                      (False, False, "escalated")])
def test_live_federate_reconciles_a_write_ahead_isolation(env, monkeypatch, shows, reissue_ok, outcome):
    """Item 5: a resumed incident still in isolation_requested is reconciled
    with the plant: shown isolated -> opened; not shown -> re-requested under
    the same incident, opened when dispatched, else escalated."""
    from agents.live_federate import reconcile_isolation_request
    started, log, reissued = [], [], []
    monkeypatch.setattr(incident_store, "record_incident_start",
                        lambda dsn, i, t, n, runner, site=None, isolation_plant_time_s=None:
                        started.append((i, isolation_plant_time_s)))
    row = {"incident_id": "w1", "thread_id": "live-heal-bus-634-w1", "node_id": "bus-634",
           "status": incident_store.ISOLATION_REQUESTED}
    got = reconcile_isolation_request("fake-dsn", row, shows, lambda: reissued.append(1) or reissue_ok, 8100.0,
                                      log.append)
    assert got == outcome and log[-1]["outcome"] == outcome
    if outcome == "escalated":
        assert started == [] and env["store"].status["w1"][0] == incident_store.ESCALATED
    else:
        assert started == [("w1", 8100.0)]
    assert len(reissued) == (0 if shows else 1)
    assert reconcile_isolation_request("fake-dsn", {**row, "status": incident_store.OPEN}, False,
                                       lambda: 1 / 0, 0.0, log.append) == "not_requested"


@pytest.mark.skipif(_pg() is None, reason="agent-checkpoint-db not running")
def test_incident_store_write_ahead_isolation():
    import psycopg
    store = incident_store
    dsn = _pg()
    schema = "wa_" + uuid.uuid4().hex[:8]
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(f"CREATE SCHEMA {schema}")
    sdsn = dsn + f"?options=-csearch_path%3D{schema}"
    try:
        store.record_isolation_request(sdsn, "w", "tw", "n1", runner="live_federate", site="s1")
        store.record_isolation_request(sdsn, "w", "tw", "n1", runner="live_federate", site="s1")   # idempotent
        assert [r["incident_id"] for r in store.pending_isolation_requests(sdsn, runner="live_federate",
                                                                            site="s1")] == ["w"]
        assert store.recover_open_incidents(sdsn, site="s1", runner="live_federate") == []   # neither open...
        assert store.ISOLATION_REQUESTED not in store.TERMINAL                                # ...nor closed
        store.record_incident_start(sdsn, "w", "tw", "n1", runner="live_federate", site="s1",
                                    isolation_plant_time_s=4500.0)
        inc = store.get_incident(sdsn, "w")
        assert inc["status"] == store.OPEN and inc["isolation_plant_time_s"] == 4500.0
        assert not store.discard_isolation_request(sdsn, "w")                                # open rows stay
        store.record_incident_status(sdsn, "w", store.BLOCKED, reason="t")
        store.record_incident_start(sdsn, "w", "tw", "n1", runner="live_federate", site="s1")
        assert store.get_incident(sdsn, "w")["status"] == store.BLOCKED                      # closed stays closed
        store.record_isolation_request(sdsn, "x", "tx", "n1", runner="live_federate", site="s1")
        assert store.discard_isolation_request(sdsn, "x") and store.get_incident(sdsn, "x") is None
    finally:
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute(f"DROP SCHEMA {schema} CASCADE")


def test_restart_resumed_at_verify_rebases_the_schedule(env):
    """Item 8: a restart whose checkpoint is at verify (killed after the wait,
    before the verification) on a runner whose plant clock restarted: the
    schedule is rebased as await_reverify does, so reverify_max_s is not
    measured across two clocks."""
    saver = InMemorySaver()
    app = _reverify_app(_AttackPlant(None, n=8), saver)
    cfg = {"configurable": {"thread_id": "rv8"}}
    res = app.invoke({"incident_id": "rv8", "node_id": NODE, "skip_isolate": True, "criticality": "normal"},
                     config=cfg)
    assert heal_graph.reverification_pending(res)
    before = app.get_state(cfg).values
    # killed after the wait, before verify
    app.update_state(cfg, {"reverification_pending": False}, as_node="await_reverify")
    assert app.get_state(cfg).next == ("verify",)
    _restart()
    second = _AttackPlant(None, t0=0.0, n=80)                    # new clock; the attacker still commands

    def every_step_attempt(node_id, since_t=None):
        now = second.plant_time_now() or 0.0
        return [{"sim_time_s": i * STEP, "node_id": node_id, "observed": "attempt"}
                for i in range(int(now // STEP) + 1) if since_t is None or i * STEP >= since_t]
    second.command_path_rows = every_step_attempt
    app2 = _reverify_app(second, saver)
    recovery.resume(app2, cfg, incident_id="rv8", node_id=NODE, dsn="fake-dsn")
    rebased = [e for e in _stages(env["stream"], "reverification_rebased") if e.get("at") == "verify"]
    assert rebased and rebased[0]["shift_s"] < 0
    after = env["stream"][env["stream"].index(rebased[0]):]
    first_sched = [e for e in after if e["stage"] == "reverification_scheduled"][0]
    assert first_sched["started_s"] == pytest.approx(before["reverify_started_s"] + rebased[0]["shift_s"])
    # not escalated on the first verification after the restart (the old clock's
    # start would have made the elapsed time negative or, after a rebase-free
    # comparison, inconsistent)
    esc = _stages(env["stream"], "reverification_escalated")
    assert not esc or esc[0]["plant_time_s"] - esc[0]["started_s"] >= 21600.0


# --- r10: the plant window ending during re-verification ends the graph cleanly ----------

def test_window_end_in_reverification_wait_ends_cleanly(env):
    """r10 E10: a replay recording at one plant time ran out inside
    await_reverify and PlantWindowEnded escaped graph.invoke. The graph now
    ends without log_recovery: reverification_pending, the incident open,
    nothing raised, no restoration dispatched."""
    plant = ReplayPlant.constant(CLEAN, 8, t0=START, step_s=0.0)
    plant.command_path_rows = lambda node_id, since_t=None: [
        {"sim_time_s": START, "node_id": node_id, "observed": "attempt"}]
    app = _reverify_app(plant)
    cfg = {"configurable": {"thread_id": "rv9"}}
    res = app.invoke({"incident_id": "rv9", "node_id": NODE, "skip_isolate": True, "criticality": "normal"},
                     config=cfg)
    assert heal_graph.reverification_pending(res) and "recording ended" in res["reverify_pending_reason"]
    assert not _stages(env["stream"], "incident_closed") and env["calls"] == []
    pend = _stages(env["stream"], "reverification_pending")
    assert pend and pend[0]["at"] == "await_reverify"
    assert recovery.close_incident("fake-dsn", "rv9", res, default=incident_store.BLOCKED) == incident_store.OPEN
    assert "rv9" not in env["store"].status


def test_window_end_inside_a_reverification_read_ends_cleanly(env):
    """The window ends inside a re-verification's own reads (verify node):
    the same clean end, and a restart waits for the same target again."""
    from agents.core.plant import PlantWindowEnded
    saver = InMemorySaver()
    first = _AttackPlant(None, n=80)
    app = _reverify_app(first, saver)
    cfg = {"configurable": {"thread_id": "rv10"}}
    real_observe = first.observe
    started = []

    def observe():
        if _stages(env["stream"], "reverification_started"):
            started.append(1)
            raise PlantWindowEnded("file observer: window ended mid-read")
        return real_observe()
    first.observe = observe
    res = app.invoke({"incident_id": "rv10", "node_id": NODE, "skip_isolate": True, "criticality": "normal"},
                     config=cfg)
    assert started and heal_graph.reverification_pending(res)
    assert _stages(env["stream"], "reverification_pending")[0]["at"] == "verify"
    assert app.get_state(cfg).next == () and not _stages(env["stream"], "incident_closed")
    target = app.get_state(cfg).values["reverify_next_s"]
    _restart()
    second = _AttackPlant(START + 4 * 3600.0, t0=first.plant_time_now(), n=80)
    app2 = _reverify_app(second, saver)
    out = recovery.resume(app2, cfg, incident_id="rv10", node_id=NODE, dsn="fake-dsn")
    resumed = _stages(env["stream"], "reverification_resumed")
    assert resumed and resumed[0]["next_s"] == target
    if out.get("__interrupt__"):
        out = _approve(app2, cfg, env, "rv10")
    assert out["recovery_outcome"] == "reintegrated", out


def test_first_verification_window_end_still_propagates(env):
    """Outside re-verification the runner decides (unchanged): a window end
    in the first verification is raised to it."""
    from agents.core.plant import PlantWindowEnded
    plant = _AttackPlant(None, n=80)

    def ended():
        raise PlantWindowEnded("ended before any verification")
    plant.observe = ended
    with pytest.raises(PlantWindowEnded):
        _reverify_app(plant).invoke({"incident_id": "rv11", "node_id": NODE, "skip_isolate": True,
                                     "criticality": "normal"}, config={"configurable": {"thread_id": "rv11"}})


def test_live_federate_leaves_a_graph_pending_incident_open(env):
    from agents.live_federate import _heal_and_close
    log = []
    res = {"reverification_pending": True, "reverify_pending_reason": "helics: window ends"}
    assert _heal_and_close(lambda: res, "lf3", NODE, "fake-dsn", log.append, lambda: 43200.0) is None
    assert "lf3" not in env["store"].status and log[-1]["stage"] == "reverification_pending"

