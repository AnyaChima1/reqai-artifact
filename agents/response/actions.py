"""Agent-side actuation requests (PLAN.md WS2, ADR 0010).

The agent process holds no actuator. Every isolate or reintegrate goes
signer -> dispatch through `request_action()`; `act_locally()` and
`reintegrate_node()` are kept as thin wrappers for existing call sites.

`set_live_context(publish_fn, ...)` used to install a direct publish
function, which made the agent process an actuator. Passing a publish
function now raises: the actuator binding lives only in the dispatch
service (HELICS: simulation/network_harness/actuator_relay.py, GOOSE:
hil/dispatch_binding.py, tests: agents/core/dispatch.RecordingBinding).

Rule 1 still holds: nothing here calls into coordination/; the two calls
are local Unix-socket requests to the signer and the dispatch service.
"""
from __future__ import annotations

import time
from typing import Optional

from agents.core import authority, events
from agents.core.audit import new_decision_id
from agents.core.manifest import active_manifest
from agents.core.services import dispatch_socket, signer_socket
from agents.response.mechanize import mechanize_isolate
from agents.response.response_log import ResponseActionLogger

_response_logger: Optional[ResponseActionLogger] = None
_withhold = False


def set_live_context(publish_fn=None, response_logger: ResponseActionLogger | None = None,
                     withhold: bool = False) -> None:
    """withhold=True is the monitor-only strategy for every action this
    process requests, the reflex graph's included."""
    global _response_logger, _withhold
    if publish_fn is not None:
        raise RuntimeError(
            "direct publish from the agent process was removed (PLAN.md WS2): start the dispatch "
            "service for this site and route actions through agents.response.actions.request_action")
    _response_logger = response_logger
    _withhold = withhold


def withholding() -> bool:
    return _withhold


def clear_live_context() -> None:
    global _response_logger, _withhold
    _response_logger = None
    _withhold = False


def record_action(action_taken: str, node_id: str, *, anomaly_score=None, policy_verdict=None,
                  sim_time_s=None, dispatch_result: dict | None = None, decision_id: str | None = None) -> dict:
    mech = mechanize_isolate(node_id)
    published = bool((dispatch_result or {}).get("ok"))
    if _response_logger is not None:
        _response_logger.log(sim_time_s=sim_time_s, node_id=node_id, action=action_taken,
                             mechanization=mech.kind, mechanism_detail=mech.description,
                             anomaly_score=anomaly_score, policy_verdict=policy_verdict,
                             published_live=published)
    return {"action_taken": action_taken, "node_id": node_id, "timestamp": time.time(),
            "mechanization": mech.kind, "mechanism_detail": mech.description,
            "target_topic": mech.target_topic, "published_live": published,
            "dispatch_result": dispatch_result, "decision_id": decision_id,
            # no reply from dispatch: the action may have been executed (item 1)
            "outcome_unknown": dispatch_outcome_unknown(dispatch_result),
            "stub": mech.kind != "real_switch"}


def dispatch_outcome_unknown(dispatch_result: dict | None) -> bool:
    """A dispatch request without a reply (authority.dispatch's
    dispatch_unreachable): whether it was executed is unknown, so it is
    neither a success nor a refusal (review item 1)."""
    r = dispatch_result or {}
    return not r.get("ok") and bool(r.get("outcome_unknown") or str(r.get("reason", "")).startswith("dispatch_unreachable"))


def request_action(action: str, node_id: str, *, threat_confidence: float, detection: dict | None = None,
                   plant_time_s: float | None = None, approval_id: str | None = None,
                   incident_id: str | None = None, sim_time_s: float | None = None,
                   decision_id: str | None = None, withhold: bool = False,
                   approval_token: dict | None = None) -> dict:
    """authorize -> dispatch. Returns {"decision", "dispatch_result",
    "action_record"}; action_record.action_taken is the action on success,
    otherwise "blocked" (no signed envelope) or "dispatch_rejected". A
    dispatch_rejected record with outcome_unknown True had no reply from
    dispatch: the action may have run (the recovery graph reads a
    restoration's effect back before it decides, heal_graph.confirm_restoration).

    withhold=True is the monitor-only strategy: detection and the policy
    decision run exactly as for the governed strategy, and the signed
    envelope is discarded instead of dispatched ("withheld")."""
    m = active_manifest()
    detection = detection or {}
    decision_id = decision_id or new_decision_id()
    try:
        auth = authority.authorize(
            signer_socket(m), decision_id=decision_id, node_id=node_id, action=action,
            threat_confidence=threat_confidence, detector_id=detection.get("detector_id"),
            model_hash=detection.get("model_hash"),
            calibration_hash=detection.get("calibration_hash", m.calibration_hash),
            plant_time_s=plant_time_s, approval_id=approval_id, incident_id=incident_id,
            approval_token=approval_token)
    except authority.AuthorityUnavailable as e:
        auth = {"decision": {"verdict": "escalate", "reason": f"signer_unavailable: {e}"},
                "envelope": None, "signature": None}
    decision = auth["decision"]
    events.emit("policy_verdict", node_id=node_id, action=action, verdict=decision.get("verdict"),
                incident=incident_id, decision_id=decision_id, sim_time_s=sim_time_s)
    if auth.get("envelope") is None:
        rec = record_action("blocked", node_id, anomaly_score=threat_confidence,
                            policy_verdict=decision.get("verdict"), sim_time_s=sim_time_s, decision_id=decision_id)
        return {"decision": decision, "dispatch_result": None, "action_record": rec}
    if withhold or _withhold:
        rec = record_action("withheld", node_id, anomaly_score=threat_confidence,
                            policy_verdict=decision.get("verdict"), sim_time_s=sim_time_s, decision_id=decision_id)
        events.emit("command_withheld", node_id=node_id, action=action, incident=incident_id,
                    decision_id=decision_id, sim_time_s=sim_time_s)
        return {"decision": decision, "dispatch_result": None, "action_record": rec}
    result = authority.dispatch(dispatch_socket(m), auth["envelope"], auth["signature"])
    ok = bool(result.get("ok"))
    rec = record_action(action if ok else "dispatch_rejected", node_id, anomaly_score=threat_confidence,
                        policy_verdict=decision.get("verdict"), sim_time_s=sim_time_s,
                        dispatch_result=result, decision_id=decision_id)
    if ok:
        events.emit("isolation_command" if action == "isolate_node" else "restoration_command",
                    node_id=node_id, incident=incident_id, decision_id=decision_id, sim_time_s=sim_time_s)
    elif rec["outcome_unknown"]:
        events.emit("dispatch_outcome_unknown", node_id=node_id, action=action, incident=incident_id,
                    decision_id=decision_id, sim_time_s=sim_time_s, reason=result.get("reason"))
    return {"decision": decision, "dispatch_result": result, "action_record": rec}


def act_locally(action: str, node_id: str, anomaly_score: float | None = None, policy_verdict: str | None = None,
                sim_time_s: float | None = None, plant_time_s: float | None = None) -> dict:
    """Compatibility wrapper: requests the action through signer -> dispatch.
    `policy_verdict` is ignored (the signer decides)."""
    out = request_action(action, node_id, threat_confidence=anomaly_score or 0.0,
                         plant_time_s=plant_time_s if plant_time_s is not None else sim_time_s,
                         sim_time_s=sim_time_s)
    return out["action_record"]


def reintegrate_node(node_id: str, anomaly_score: float | None = None, sim_time_s: float | None = None,
                     approval_id: str | None = None, incident_id: str | None = None,
                     plant_time_s: float | None = None) -> dict:
    out = request_action("reintegrate_node", node_id, threat_confidence=anomaly_score or 0.0,
                         plant_time_s=plant_time_s if plant_time_s is not None else sim_time_s,
                         approval_id=approval_id, incident_id=incident_id, sim_time_s=sim_time_s)
    return out["action_record"]
