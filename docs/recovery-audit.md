# Recovery audit

These two functions from the simulation driver show how a recovery entry links to the original authority decision. They require the full plant adapter. The offline check uses the saved ledger readback.

```python
def reintegrate(state: HealState, plant=None, ablate_sustained_verify: bool = False,
                ablate_freshness_lag_steps: int = 0, ablate_policy_recheck: bool = False,
                on_restore_intent=None, on_restore_dispatched=None) -> dict:
    from agents.healing import reintegration_commit

    last_evidence: dict = {}

    def verify_fn():
        # gate 3: fresh evidence from the same adapter, the same routine
        result = _verify(plant, state, ablate_sustained_verify, ablate_freshness_lag_steps)
        last_evidence.update(result)
        return result
    version_fn = plant.version
    anomaly = state.get("verify_live_score")

    def write():
        # Plant time of the freshest verification evidence (gate 3), else the
        # verify node's.
        plant_t = last_evidence.get("plant_time_s", state.get("verify_plant_time_s"))
        # the restoration's decision id exists before the request, so the
        # durable intent names the envelope a restart reconciles on (item 2)
        decision_id = new_decision_id()
        if on_restore_intent is not None:
            # durable restoration intent before the request (round 3)
            on_restore_intent({**state, "restoration_decision_id": decision_id}, plant_t)
        response = request_action("reintegrate_node", state["node_id"], threat_confidence=anomaly or 0.0,
                                  plant_time_s=plant_t, approval_id=state.get("approval_id"),
                                  approval_token=state.get("approval_token"), incident_id=_incident(state),
                                  sim_time_s=plant_t, decision_id=decision_id)
        record = response["action_record"]
        from agents.core import reqai
        if reqai.enabled(active_manifest()) and response.get("decision"):
            # Retain only decision metadata, never approval tokens or signatures.
            dec = response["decision"]
            record = dict(record, authority_decision={k: dec[k] for k in
                          ("tier", "quorum", "verdict", "policy_version", "endpoint", "reason") if k in dec})
        if on_restore_dispatched is not None:
            on_restore_dispatched(state, record)
        return record

    t0 = time.perf_counter()
    result = reintegration_commit.commit_and_write(
        _incident(state), state.get("criticality") or None, governance_client(), verify_fn, version_fn, write,
        node_id=state["node_id"], ablate_policy_recheck=ablate_policy_recheck)
    latency = time.perf_counter() - t0
    if not result.committed:
        return {"reintegrate_result": {"action_taken": "blocked", "reason": result.reason, "verdict": result.verdict},
                "reintegrate_latency_s": latency}
    return {"reintegrate_result": result.detail["write_result"], "reintegrate_latency_s": latency}

def log_recovery(state: HealState) -> dict:
    m = active_manifest()
    rr = state.get("reintegrate_result") or {}
    effect = state.get("restoration_effect") or {}
    if restoration_outcome_unknown(state) and effect.get("status") == "confirmed":
        # the reply was lost, the plant shows the restoration (item 1)
        outcome = "reintegrated"
    elif rr.get("action_taken") == "reintegrate_node" and effect.get("status") == "confirmed":
        outcome = "reintegrated"
    elif rr.get("action_taken") == "reintegrate_node":
        # dispatched, effect not confirmed: never counted as restored (round 3)
        outcome = "restore_unconfirmed"
        events.emit("escalation", incident=_incident(state), node_id=state["node_id"], reason="restore_unconfirmed",
                    effect_status=effect.get("status"), effect_reason=effect.get("reason"))
    elif state.get("isolation_dispatched") is False:
        outcome = "isolation_not_dispatched"
    elif state.get("reverify_stopped") == "superseded":
        outcome = "superseded"
    elif rr:
        outcome = f"blocked:{rr.get('reason') or rr.get('action_taken')}"
    elif state.get("reintegrate_policy_verdict") not in (None, "allow"):
        outcome = f"policy_{state.get('reintegrate_policy_verdict')}"
    elif state.get("approved") is False:
        outcome = "approval_rejected"
    elif state.get("verify_clean") is False:
        outcome = "not_verified"
    else:
        outcome = "unknown"
    from agents.core import reqai
    dec = rr.get("authority_decision") or {}
    fields = reqai.audit_fields(m, "reintegrate_node", dec) if dec else {}
    record = AuditRecord(
        decision_id=new_decision_id(), kind="recovery", node_id=state["node_id"], site=m.name, plant=m.plant,
        manifest_hash=m.manifest_hash, anomaly_score=state.get("verify_live_score"),
        proposed_action="reintegrate_node", policy_verdict=dec.get("verdict", state.get("reintegrate_policy_verdict")),
        policy_version=dec.get("policy_version"), policy_reason=dec.get("reason"), policy_endpoint=dec.get("endpoint"),
        action_taken=rr.get("action_taken"), dispatch_result=rr.get("dispatch_result"),
        approval_id=state.get("approval_id"), incident_id=_incident(state),
        extra={**fields, **({"authority_decision_id": rr.get("decision_id")} if dec else {}),
               "outcome": outcome, "verify_clean": state.get("verify_clean"), "approved": state.get("approved"),
               "restoration_effect": effect or None,
               "isolation_decision_id": state.get("isolation_decision_id"),
               "reverify_count": state.get("reverify_count"), "reverify_started_s": state.get("reverify_started_s"),
               "reverify_escalated": state.get("reverify_escalated")})
    sink = audit_sink(m)
    sink.submit(record)
    events.emit("incident_closed", incident=_incident(state), node_id=state["node_id"], outcome=outcome)
    # the key the sink queued it under (its manifest's ledger site, audit.ledger_site)
    key_for = getattr(sink, "key_for", None)
    return {"recovery_outcome": outcome, "reintegrate_ledger_commit": {
        "queued": key_for(record.kind, record.decision_id) if key_for else record.ledger_key}}
```
