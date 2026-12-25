"""Reflex agent: perceive -> classify -> policy_check -> act -> log
(PLAN.md WS1, WS2, WS3, WS5).

Every site runs this same graph; the site manifest (agents/core/manifest.py)
supplies the only site-specific values.

- perceive scores the observation through the detector contract
  (agents/core/detector.py); the Detection carries the detector id and the
  model and calibration hashes into the audit record.
- classify proposes isolate_node when the Detection is anomalous (the
  manifest's detector.cutoff, the same value Detection.anomalous uses),
  outside the manifest's startup grace window. A malformed observation
  (unknown calibration key, wrong channel count) is escalated to a human
  without a signer call: it is neither ignored nor isolated on. A
  non-finite reading inside the grace window is escalated the same way
  (round-3 review, finding 6: it used to be dropped as "in grace").
- policy_check asks the signer service to authorize. The signer derives
  criticality and the repeat flag itself, queries the governance client and
  returns a signed envelope only for "allow". An unreachable signer means
  "escalate": no unreviewed autonomous action.
  A runner that holds the node isolated (its isolation confirmed on the
  plant, its incident open) passes `held_isolation`; a repeat isolation is
  then answered "already_isolated" and audited against that incident without
  a signer call (review item 9). Only runners set it; the reflex campaign
  (E1) never does.
- act forwards the envelope to the dispatch service, the only holder of an
  actuator binding. The graph process cannot actuate on its own.
- log builds one AuditRecord and hands it to the asynchronous audit sink.
  It never waits on Postgres or CometBFT (Invariant 1; the harmonization
  audit found the old log node committing to CometBFT synchronously).

No checkpointer: the reflex graph is compiled without one, so no durable
write sits between policy_check and act. Durable state belongs to the
recovery graph, which needs it for interrupt/resume.

Strategy. The reflex arm ("governed", or the declared E2 baseline
"consensus_in_loop") is a launcher setting: `build_graph(strategy=...)`,
else the manifest's governance.reflex_strategy. It is part of the run's
recorded configuration (`graph_config()`, and every audit record). The old
DAAISA_STRATEGY environment selection is refused unless it agrees with the
declared strategy, so an undeclared switch cannot change the arm silently.

Action classes with a deadline (WS18, sites with a [reqai] section). The
reflex graph proposes only isolate_node. Any other declared class
(set_regulator_tap, reintegrate_node) is proposed through
`build_action_graph()`: route -> policy_check -> act -> log. `route()`
reads where the site's declared strategy enforces the class
(agents/core/reqai.py): a class enforced locally takes the same
policy_check as the reflex path, and a class enforced on the ledger is
authorized only on the verdict the ledger committed (ADR 0019), which the
signer waits for and dispatch reads again for itself. The reflex graph
never takes the ledger route under "bft_decision": build_graph() refuses a
manifest that places isolate_node on the ledger, except under the declared
E16 arm "all_ledger".

Start-up. `build_graph()` builds the measurement detector (including any
model-registry verification, and the cutoff check), the audit sink and
checks the timeouts before the first decision, so none of that happens on
the reflex path.

Session clock (finding 6). The startup grace window and the absence
monitor run on the graph's session clock, not on the elapsed time the
telemetry payload claims, so a source cannot hold the agent in its grace
window by reporting a small elapsed time. A launcher that drives plant
time passes its clock (`build_graph(session_clock=...)`, or
`set_session_clock`), and that clock alone counts. Without one the graph
uses its own monotonic clock from build_graph(), and the payload's
session_elapsed_s can only move the session forward: elapsed =
max(own clock, payload), so a co-simulation running faster than real time
keeps its plant-time grace and a lying source cannot extend it. A payload
without session_elapsed_s (offline harnesses) gets no grace window, as
before. The plant time sent to the signer is still the payload's; the
signer bounds it (ADR 0010).
"""
from __future__ import annotations

import math
import os
import time
from typing import Literal, TypedDict

from dotenv import load_dotenv

from agents.core import authority, events
from agents.core.audit import AuditRecord, audit_sink, new_decision_id, postgres_dsn
from agents.core.detector import measurement_detector
from agents.core.manifest import active_manifest
from agents.core.services import dispatch_socket, signer_socket
from agents.metrics import (
    ABSENCE_MONITOR_FLAGS,
    ACTIONS_TAKEN,
    ANOMALY_SCORE,
    PIPELINE_LATENCY,
    PIPELINE_RUNS,
    POLICY_VERDICTS,
)
from agents.response import actions
from agents.response.absence_monitor import AbsenceMonitor

load_dotenv()

_absence_monitors: dict[str, AbsenceMonitor] = {}
_session_clock = None                 # launcher-supplied: () -> session seconds
_session_t0: float | None = None      # the graph's own clock start (build_graph)


def set_session_clock(clock=None) -> None:
    """Installs the launcher's session clock (() -> seconds since the
    session started), or with None goes back to the graph's own monotonic
    clock, restarted now."""
    global _session_clock, _session_t0
    _session_clock = clock
    _session_t0 = time.monotonic()


def session_elapsed(telemetry: dict) -> float | None:
    """The session time the grace window and the absence monitor use (see
    the module docstring), or None when there is none."""
    global _session_t0
    if _session_clock is not None:
        try:
            v = float(_session_clock())
        except (TypeError, ValueError):
            return None
        return v if math.isfinite(v) else None
    claimed = telemetry.get("session_elapsed_s")
    if claimed is None or isinstance(claimed, bool):
        return None
    try:
        claimed = float(claimed)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(claimed):
        return None
    if _session_t0 is None:
        _session_t0 = time.monotonic()
    return max(time.monotonic() - _session_t0, claimed)


STRATEGIES = ("governed", "consensus_in_loop")
_strategy: str | None = None


def get_postgres_dsn() -> str:
    """The one DSN (agents.core.audit.postgres_dsn). Raises KeyError when no
    password is configured, as callers that need a checkpointer expect."""
    dsn = postgres_dsn()
    if dsn is None:
        raise KeyError("POSTGRES_PASSWORD")
    return dsn


class GridAgentState(TypedDict, total=False):
    telemetry: dict          # node_id, features, session_elapsed_s, optional calibration_key, _ground_truth
    decision_id: str
    anomaly_score: float
    detection: dict
    threat_class: str | None
    proposed_action: str | None
    # WS18, build_action_graph() only: the command of a class that takes one,
    # an operator approval ({"approval_token", "incident_id"}), and where the
    # class is enforced ("local" or "ledger")
    proposed_command: dict | None
    approval: dict | None
    enforcement: str | None
    policy_verdict: Literal["allow", "deny", "escalate", "ungoverned", "already_isolated"] | None
    authorization: dict | None
    dispatch_result: dict | None
    action_log: list[dict]
    _perf_start_time: float | None
    _detect_t: float | None
    _verdict_t: float | None
    _action_t: float | None
    _dispatch_t: float | None
    _session_elapsed_s: float | None
    _consensus_commit: dict | None
    cometbft_commit: dict | None
    # set by a runner only (review item 9): {"node_id", "incident_id"} when the
    # node's isolation is confirmed on the plant and its incident is open
    held_isolation: dict | None


def _manifest():
    return active_manifest()


def declared_strategy(manifest=None, explicit: str | None = None) -> str:
    """The launcher's explicit choice, else the manifest's
    governance.reflex_strategy (default "governed")."""
    m = manifest or _manifest()
    name = explicit or m.get("governance.reflex_strategy", "governed")
    if name not in STRATEGIES:
        raise ValueError(f"unknown reflex strategy {name!r}; expected one of {STRATEGIES}")
    env = os.environ.get("DAAISA_STRATEGY")
    if env and env != name:
        raise ValueError(f"DAAISA_STRATEGY={env!r} disagrees with the declared strategy {name!r}; pass "
                         f"build_graph(strategy=...) or set governance.reflex_strategy in the manifest")
    return name


def strategy() -> str:
    """Declared experiment arm for the reflex path, fixed by build_graph()."""
    return _strategy or declared_strategy()


def graph_config() -> dict:
    """What a run records about its reflex configuration."""
    m = _manifest()
    cfg = {"strategy": strategy(), "site": m.name, "manifest_hash": m.manifest_hash,
           "cutoff": measurement_detector(m).cutoff, "client_timeout_s": authority.client_timeout_s(m)}
    from agents.core import reqai
    if reqai.enabled(m):
        cfg["reqai"] = {"strategy": reqai.strategy(m),
                        "enforcement": {a: reqai.enforcement(m, a) for a in reqai.actions(m)}}
    return cfg


def route(action: str | None, manifest=None) -> str:
    """Where a proposed class is enforced, "local" or "ledger" (WS18). A site
    without a [reqai] section has the local path only. A class with no
    placement (prohibited, or not declared) goes to the local check, which
    refuses it without a ledger call."""
    from agents.core import reqai
    m = manifest or _manifest()
    if not reqai.enabled(m) or not action:
        return "local"
    return "ledger" if reqai.enforcement(m, action) == "ledger" else "local"


def perceive(state: GridAgentState) -> GridAgentState:
    state["_perf_start_time"] = time.perf_counter()
    state["decision_id"] = new_decision_id()
    telemetry = state["telemetry"]
    node_id = telemetry["node_id"]
    detection = measurement_detector(_manifest()).score(node_id, telemetry["features"],
                                                        telemetry.get("calibration_key"))
    state["anomaly_score"] = detection.score
    state["detection"] = detection.as_record()
    state["_detect_t"] = time.perf_counter()
    ANOMALY_SCORE.observe(detection.score)
    elapsed = session_elapsed(telemetry)
    state["_session_elapsed_s"] = elapsed
    if elapsed is not None:
        monitor = _absence_monitors.get(node_id)
        if monitor is None:
            interval = float(_manifest().get("detector.observation_interval_s", 900.0))
            monitor = _absence_monitors[node_id] = AbsenceMonitor(node_id=node_id, expected_interval_s=interval)
        if monitor.observe(elapsed) is not None:
            ABSENCE_MONITOR_FLAGS.labels(node_id=node_id).inc()
    return state


def classify_threat(state: GridAgentState) -> GridAgentState:
    m = _manifest()
    detection = state.get("detection") or {}
    if (detection.get("evidence") or {}).get("rule") == "malformed_input":
        # escalate, never isolate on (or ignore) an input the detector cannot read
        state["threat_class"] = "malformed_input"
        state["proposed_action"] = None
        state["policy_verdict"] = "escalate"
        state["authorization"] = {"decision": {"verdict": "escalate", "reason": "malformed_input"},
                                  "envelope": None, "signature": None}
        events.emit("policy_verdict", node_id=state["telemetry"].get("node_id"), action=None,
                    verdict="escalate", decision_id=state.get("decision_id"), reason="malformed_input")
        return state
    cutoff = float(detection.get("cutoff", measurement_detector(m).cutoff))
    grace = float(m.get("detector.startup_grace_s", 0.0))
    elapsed = state["_session_elapsed_s"] if "_session_elapsed_s" in state else session_elapsed(state["telemetry"])
    in_grace = elapsed is not None and elapsed < grace
    if in_grace and (detection.get("evidence") or {}).get("rule") == "non_finite":
        # finding 6: a non-finite reading is never dropped as "in grace";
        # with no calibrated baseline to isolate on yet, a human decides
        state["threat_class"] = "non_finite_in_grace"
        state["proposed_action"] = None
        state["policy_verdict"] = "escalate"
        state["authorization"] = {"decision": {"verdict": "escalate", "reason": "non_finite_in_grace"},
                                  "envelope": None, "signature": None}
        events.emit("policy_verdict", node_id=state["telemetry"].get("node_id"), action=None,
                    verdict="escalate", decision_id=state.get("decision_id"), reason="non_finite_in_grace")
        return state
    if not (state["anomaly_score"] < cutoff) and not in_grace:
        state["threat_class"] = "anomaly"
        state["proposed_action"] = "isolate_node"
    else:
        state["threat_class"] = None
        state["proposed_action"] = None
    return state


def check_policy(state: GridAgentState) -> GridAgentState:
    m = _manifest()
    telemetry = state["telemetry"]
    detection = state.get("detection") or {}
    held = state.get("held_isolation") or {}
    if (state.get("proposed_action") == "isolate_node" and held.get("incident_id")
            and held.get("node_id") == telemetry.get("node_id")):
        # Repeat isolation of a node a runner holds isolated (review item 9):
        # its isolation is confirmed on the plant and its incident is open, so
        # the detection is recorded against that incident and answered
        # "already_isolated" without a new signed envelope. Only runners set
        # held_isolation; the reflex campaign (E1) never does, so its repeated
        # isolations still go signer -> dispatch every time.
        node_id = telemetry.get("node_id", "unknown")
        state["policy_verdict"] = "already_isolated"
        state["authorization"] = {"decision": {"verdict": "already_isolated", "reason": "isolation_held",
                                               "incident_id": held["incident_id"]},
                                  "envelope": None, "signature": None}
        state["_verdict_t"] = time.perf_counter()
        entry = actions.record_action("already_isolated", node_id, anomaly_score=state.get("anomaly_score"),
                                      policy_verdict="already_isolated",
                                      sim_time_s=(telemetry.get("_ground_truth") or {}).get("sim_time_s"),
                                      decision_id=state.get("decision_id"))
        state["action_log"] = state.get("action_log", []) + [entry]
        events.emit("isolation_repeated", node_id=node_id, incident=held["incident_id"],
                    decision_id=state.get("decision_id"), deduplicated=True,
                    sim_time_s=(telemetry.get("_ground_truth") or {}).get("sim_time_s"))
        return state
    if strategy() == "consensus_in_loop":
        # Declared E2 baseline: the decision waits for BFT finality of its own
        # record before it may be authorized and act (the cost DP1 avoids).
        pre = AuditRecord(decision_id=state.get("decision_id") or new_decision_id(), kind="reflex",
                          node_id=telemetry.get("node_id", "unknown"), site=m.name, plant=m.plant,
                          manifest_hash=m.manifest_hash, proposed_action=state["proposed_action"],
                          anomaly_score=state.get("anomaly_score"), strategy="consensus_in_loop")
        try:
            state["_consensus_commit"] = audit_sink(m).commit_blocking(pre)
        except Exception as e:  # no finality, no action
            state["_consensus_commit"] = {"error": str(e)}
            state["authorization"] = {"decision": {"verdict": "escalate", "reason": f"no_finality: {e}"},
                                      "envelope": None, "signature": None}
            state["policy_verdict"] = "escalate"
            state["_verdict_t"] = time.perf_counter()
            return state
    approval = state.get("approval") or {}
    try:
        auth = authority.authorize(
            signer_socket(m), timeout_s=authority.client_timeout_s(m),
            decision_id=state.get("decision_id") or new_decision_id(),
            node_id=telemetry.get("node_id", "unknown"),
            action=state["proposed_action"],
            threat_confidence=state["anomaly_score"],
            detector_id=detection.get("detector_id"),
            model_hash=detection.get("model_hash"),
            calibration_hash=detection.get("calibration_hash"),
            plant_time_s=telemetry.get("session_elapsed_s"),
            command=state.get("proposed_command"),
            approval_token=approval.get("approval_token"), incident_id=approval.get("incident_id"),
        )
    except authority.AuthorityUnavailable as e:
        auth = {"decision": {"verdict": "escalate", "reason": f"signer_unavailable: {e}"},
                "envelope": None, "signature": None}
    state["authorization"] = auth
    state["policy_verdict"] = auth["decision"]["verdict"]
    state["_verdict_t"] = time.perf_counter()
    POLICY_VERDICTS.labels(verdict=state["policy_verdict"]).inc()
    events.emit("policy_verdict", node_id=telemetry.get("node_id"), action=state["proposed_action"],
                verdict=state["policy_verdict"], decision_id=state.get("decision_id"),
                sim_time_s=(telemetry.get("_ground_truth") or {}).get("sim_time_s"))
    return state


def act(state: GridAgentState) -> GridAgentState:
    state["_action_t"] = time.perf_counter()
    m = _manifest()
    telemetry = state["telemetry"]
    node_id = telemetry.get("node_id", "unknown")
    auth = state.get("authorization") or {}
    if actions.withholding():
        # monitor-only strategy: decided and authorized, not dispatched
        result = {"ok": False, "reason": "withheld"}
        events.emit("command_withheld", node_id=node_id, action=state["proposed_action"],
                    decision_id=state.get("decision_id"))
    else:
        result = authority.dispatch(dispatch_socket(m), auth.get("envelope") or {}, auth.get("signature") or "",
                                    timeout_s=authority.client_timeout_s(m))
    state["_dispatch_t"] = time.perf_counter()
    state["dispatch_result"] = result
    ok = bool(result.get("ok"))
    entry = actions.record_action(
        state["proposed_action"] if ok else ("withheld" if result.get("reason") == "withheld" else "dispatch_rejected"),
        node_id,
        anomaly_score=state.get("anomaly_score"), policy_verdict=state.get("policy_verdict"),
        sim_time_s=(telemetry.get("_ground_truth") or {}).get("sim_time_s"),
        dispatch_result=result, decision_id=state.get("decision_id"))
    state["action_log"] = state.get("action_log", []) + [entry]
    ACTIONS_TAKEN.labels(action_taken=str(entry["action_taken"])).inc()
    if ok:
        events.emit("isolation_command" if state["proposed_action"] == "isolate_node" else "action_command",
                    node_id=node_id, decision_id=state.get("decision_id"),
                    sim_time_s=(telemetry.get("_ground_truth") or {}).get("sim_time_s"),
                    **({} if state["proposed_action"] == "isolate_node" else {"action": state["proposed_action"]}))
    return state


def log_to_ledger(state: GridAgentState) -> GridAgentState:
    from agents.core import reqai
    decision_complete_t = time.perf_counter()
    m = _manifest()
    telemetry = state["telemetry"]
    detection = state.get("detection") or {}
    auth = state.get("authorization") or {}
    decision = auth.get("decision") or {}
    action_taken = state["action_log"][-1].get("action_taken") if state.get("action_log") else None
    start = state.get("_perf_start_time")

    def _ms(key):
        t = state.get(key)
        return None if (t is None or start is None) else (t - start) * 1e3

    record = AuditRecord(
        decision_id=state.get("decision_id") or new_decision_id(), kind="reflex",
        node_id=telemetry.get("node_id", "unknown"), site=m.name, plant=m.plant, manifest_hash=m.manifest_hash,
        detector_id=detection.get("detector_id"), model_hash=detection.get("model_hash"),
        calibration_hash=detection.get("calibration_hash"), calibration_key=detection.get("calibration_key"),
        anomaly_score=state.get("anomaly_score"), evidence=detection.get("evidence"),
        threat_class=state.get("threat_class"), proposed_action=state.get("proposed_action"),
        policy_verdict=state.get("policy_verdict"), policy_version=decision.get("policy_version"),
        policy_endpoint=decision.get("endpoint"), policy_reason=decision.get("reason"),
        action_taken=action_taken, dispatch_result=state.get("dispatch_result"),
        plant_time_s=telemetry.get("session_elapsed_s"), strategy=strategy(),
        stage_times={"detect_ms": _ms("_detect_t"), "verdict_ms": _ms("_verdict_t"),
                     "dispatch_ms": _ms("_dispatch_t"),
                     "decision_ms": None if start is None else (decision_complete_t - start) * 1e3},
        extra={**reqai.audit_fields(m, state.get("proposed_action"), decision),
               "sim_time_s": (telemetry.get("_ground_truth") or {}).get("sim_time_s"),
               **({"held_incident_id": (state.get("held_isolation") or {}).get("incident_id")}
                  if state.get("policy_verdict") == "already_isolated" else {}),
               **({"enforcement": state["enforcement"], "command": state.get("proposed_command")}
                  if state.get("enforcement") else {})},
        incident_id=(state.get("held_isolation") or {}).get("incident_id")
        if state.get("policy_verdict") == "already_isolated" else None,
    )
    sink = audit_sink(m)
    sink.submit(record)
    # the key the sink queued it under (its manifest's ledger site, audit.ledger_site)
    key_for = getattr(sink, "key_for", None)
    state["cometbft_commit"] = {"queued": key_for(record.kind, record.decision_id) if key_for else record.ledger_key}
    PIPELINE_RUNS.inc()
    if start is not None:
        PIPELINE_LATENCY.observe(decision_complete_t - start)
    return state


def check_reflex_placement(manifest) -> None:
    """Invariant 1 for a site with action classes (WS18): the class the
    reflex graph proposes is enforced on the local path. The one exception
    is the declared E16 arm "all_ledger", which measures what the ledger
    costs that class."""
    from agents.core import reqai
    if route("isolate_node", manifest) == "ledger" and reqai.strategy(manifest) != "all_ledger":
        raise ValueError(f"site {manifest.name}: isolate_node is placed on the ledger; the reflex path takes no "
                         f"consensus call (Invariant 1)")


def enter(state: GridAgentState) -> GridAgentState:
    """Entry of the action graph: checks the proposal and records where its
    class is enforced."""
    if not state.get("proposed_action"):
        raise ValueError("the action graph needs a proposed_action")
    state.setdefault("decision_id", new_decision_id())
    state["_perf_start_time"] = time.perf_counter()
    state["enforcement"] = route(state["proposed_action"])
    return state


def check_ledger_policy(state: GridAgentState) -> GridAgentState:
    """policy_check of a class enforced on the ledger. The call is the same
    one the local path makes: the signer submits the request to the ledger
    and signs only on the verdict 2f+1 validators return, and dispatch reads
    that verdict again. Kept as its own node so that a run's trace and the
    tests show which route a decision took."""
    return check_policy(state)


def build_action_graph():
    """The graph for a proposed action class other than the reflex one
    (WS18): enter -> local_policy_check | ledger_policy_check -> act -> log.
    Input: {"telemetry": {"node_id", "session_elapsed_s"}, "proposed_action",
    "anomaly_score" (the confidence the proposal carries), optional
    "proposed_command", "approval", "detection"}. Only for a site with a
    [reqai] section; build_graph() must have run (it fixes the strategy and
    prepares the audit sink)."""
    from langgraph.graph import END, StateGraph
    from agents.core import reqai
    m = _manifest()
    if not reqai.enabled(m):
        raise ValueError(f"site {m.name} declares no action classes ([reqai]); it has the reflex graph only")
    reqai.check_manifest(m)
    authority.check_timeouts(m)
    audit_sink(m)
    after = lambda s: "act" if s["policy_verdict"] in authority.SIGNED_VERDICTS else "log"  # noqa: E731
    graph = StateGraph(GridAgentState)
    graph.add_node("enter", enter)
    graph.add_node("local_policy_check", check_policy)
    graph.add_node("ledger_policy_check", check_ledger_policy)
    graph.add_node("act", act)
    graph.add_node("log", log_to_ledger)
    graph.set_entry_point("enter")
    graph.add_conditional_edges("enter", lambda s: f"{s['enforcement']}_policy_check")
    graph.add_conditional_edges("local_policy_check", after)
    graph.add_conditional_edges("ledger_policy_check", after)
    graph.add_edge("act", "log")
    graph.add_edge("log", END)
    return graph.compile()


def build_graph(checkpointer=None, *, strategy: str | None = None, session_clock=None):
    """Builds the reflex graph and everything it needs before the first
    decision: the detector (with any model-registry verification), the
    audit sink, the timeout check, and the declared strategy.

    `checkpointer` must be None: the reflex graph is compiled without
    durable checkpoints (ADR 0012). A caller that still passes one gets a
    DeprecationWarning and the checkpointer is not used.

    `session_clock` (() -> seconds since the session started) is the clock
    of the grace window and the absence monitor; without one the graph's
    own monotonic clock starts now (module docstring)."""
    import warnings
    from langgraph.graph import END, StateGraph

    global _strategy
    if checkpointer is not None:
        warnings.warn("build_graph(checkpointer) is ignored: the reflex graph has no checkpointer (ADR 0012)",
                      DeprecationWarning, stacklevel=2)
    m = _manifest()
    _strategy = declared_strategy(m, strategy)
    set_session_clock(session_clock)
    authority.check_timeouts(m)
    check_reflex_placement(m)
    measurement_detector(m).prepare()
    audit_sink(m)

    graph = StateGraph(GridAgentState)
    graph.add_node("perceive", perceive)
    graph.add_node("classify", classify_threat)
    graph.add_node("policy_check", check_policy)
    graph.add_node("act", act)
    graph.add_node("log", log_to_ledger)
    graph.set_entry_point("perceive")
    graph.add_edge("perceive", "classify")
    graph.add_conditional_edges("classify", lambda s: "policy_check" if s.get("proposed_action")
                                else ("log" if s.get("threat_class") in ("malformed_input", "non_finite_in_grace")
                                      else END))
    graph.add_conditional_edges("policy_check",
                                lambda s: "act" if s["policy_verdict"] in authority.SIGNED_VERDICTS else "log")
    graph.add_edge("act", "log")
    graph.add_edge("log", END)
    return graph.compile()
