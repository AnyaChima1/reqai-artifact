"""The plant adapter protocol (PLAN.md WS4, ADR 0014).

A plant is where observations come from and where the effect of an
actuation can be seen. The site manifest declares the plant type
(ADR 0011); an adapter implements the five operations the core needs from
it, and nothing else differs between plants:

  observe()          one Observation (agents/core/verify.py), None when
                     nothing arrived, or verify.STOP when the plant has no
                     further observations. The adapter sets
                     Observation.fresh with its own freshness rule.
  freshness(raw)     that rule, on the adapter's raw observation: capture
                     age and order on the bench, an advancing valid HELICS
                     read, an advancing source stamp on the file observer.
  verify_evidence()  sustained recovery evidence for one node. Implemented
                     once, here, on verify.sustained_verify and the node's
                     verification detector from the manifest
                     (verify.verification_score_fn). Adapters do not
                     override it (agents/core/test_plant.py checks this).
  confirm_effect()   an independent readback of an actuation's effect,
                     returning confirmed, not_confirmed or unavailable. One
                     per adapter. "unavailable" is recorded as unconfirmed,
                     never treated as confirmed.
  resume()           reconcile an open incident against the plant after a
                     restart, before the recovery graph continues it.
  restoration_applied()  after a restart with a durable restoration intent:
                     True when the plant shows the restoration was applied,
                     False when it shows it was not, None when it cannot
                     tell (round 3; the default reads confirm_effect).
  plant_time_now(), wait_until(t)  the plant's current time and a wait
                     until plant time t, for the recovery graph's periodic
                     re-verification of an isolated incident whose evidence
                     was not clean (recovery.reverify_interval_s and
                     reverify_max_s, round 3). wait_until raises
                     PlantWindowEnded when the plant has no further time to
                     give (the observation window ended, the co-simulation
                     window ended, or the runner is stopping); the incident
                     then stays open and a restart continues its schedule.
                     An adapter without them is verified single-pass.

Adapters: HelicsPlant (agents/live_federate.py), FileObserverPlant
(agents/healing/plant_session.py, the E4/E14 campaigns), SourcePlant
(agents/stack.py, any perception source) with BenchPlant
(hil/bench_plant.py, breaker readback on the station bus), and
ReplayPlant below (recorded observations, for tests).

The registry maps a manifest plant type to its adapter and its runner;
agents/core/agent.py dispatches through it.
"""
from __future__ import annotations

import importlib
import time
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from agents.core import events
from agents.core.manifest import active_manifest
from agents.core.verify import STOP, Observation, sustained_verify, verification_score_fn

class PlantWindowEnded(EOFError):
    """The plant cannot advance further in this process: its observation or
    co-simulation window ended, or the runner asked the adapter to stop. A
    recovery graph waiting to re-verify stops at its checkpoint, so the
    incident stays open (in progress) and a restart resumes the schedule."""


CONFIRMED = "confirmed"
NOT_CONFIRMED = "not_confirmed"
UNAVAILABLE = "unavailable"


@dataclass
class EffectConfirmation:
    status: str                     # confirmed | not_confirmed | unavailable
    action: str                     # isolate_node | reintegrate_node
    node_id: str
    plant_time_s: float | None = None
    reason: str | None = None
    evidence: dict = field(default_factory=dict)

    @property
    def confirmed(self) -> bool:
        return self.status == CONFIRMED

    def stage(self) -> str:
        what = "isolation" if self.action == "isolate_node" else "restoration"
        return f"{what}_effect_{'confirmed' if self.confirmed else 'unconfirmed'}"


@runtime_checkable
class PlantAdapter(Protocol):
    kind: str
    version_cell: list

    def observe(self): ...

    def freshness(self, raw) -> bool: ...

    def verify_evidence(self, node_id: str, *, required: int, lag_steps: int = 0, incident: str | None = None,
                        calibration_key: str | None = None, bounds: tuple | None = None,
                        command_path: bool = True, sustained: bool = True) -> dict: ...

    def blocked_attempts(self, node_id: str, since_t: float | None = None) -> list | None: ...

    def command_path_rows(self, node_id: str, since_t: float | None = None) -> list | None: ...

    def confirm_effect(self, action: str, node_id: str, **kwargs) -> EffectConfirmation: ...

    def resume(self, incident: dict, **kwargs) -> dict: ...

    def plant_time_now(self) -> float | None: ...

    def wait_until(self, plant_time_s: float, should_stop=None) -> bool: ...


def row_is_attempt(row: dict) -> bool:
    """A command-path row that observed a command attempt. A row without an
    `observed` field is an attempt (the pre-item-7 log held attempts only)."""
    return row.get("observed", "attempt") == "attempt"


def command_quiet(rows: list, q: int, step_s: float, now_t: float | None) -> dict:
    """The quiet rule on isolation-point rows (Plant._command_quiet): the run
    of consecutive observed-quiet steps that ends at the latest row at or
    before now_t must be at least q long, and that latest row must be
    current (within one step of now_t). Rows at one plant time are merged
    (an attempt wins); a gap of more than one step between rows breaks the
    run."""
    tol = 1e-6 * max(1.0, step_s)
    by_t: dict[float, bool] = {}
    for r in rows:
        t = r.get("sim_time_s")
        if not isinstance(t, (int, float)) or isinstance(t, bool):
            continue
        t = float(t)
        if now_t is not None and t > now_t + tol:
            continue                    # not yet observed at the evidence's time
        by_t[t] = by_t.get(t, False) or row_is_attempt(r)
    times = sorted(by_t)
    attempts = [t for t in times if by_t[t]]
    run, prev = 0, None
    for t in reversed(times):
        if by_t[t] or (prev is not None and prev - t > step_s + tol):
            break
        run += 1
        prev = t
    latest = times[-1] if times else None
    current = now_t is not None and latest is not None and latest >= now_t - step_s - tol
    quiet_ok = current and run >= q
    if quiet_ok:
        reason = None
    elif latest is None or not current:
        reason = "command_path_not_observed"
    else:
        reason = "command_attempts_not_quiet"
    return {"quiet_ok": quiet_ok, "blocked_attempts": len(attempts), "quiet_steps": q, "observed_quiet_steps": run,
            "last_attempt_s": attempts[-1] if attempts else None, "last_observed_s": latest, "reason": reason}


class Plant:
    """Base for every adapter: the one verify_evidence, the version cell the
    commit point compares, and the one way an effect confirmation is
    recorded. Subclasses implement observe, freshness, confirm_effect and
    resume, and may use the verification hooks below."""

    kind = "base"

    def __init__(self, version_cell: list | None = None, calibration_key: str | None = None):
        self.version_cell = version_cell if version_cell is not None else [0]
        self.calibration_key = calibration_key
        self._stop_requested = False

    # -- adapter operations -------------------------------------------------
    def observe(self):
        raise NotImplementedError

    def freshness(self, raw) -> bool:
        raise NotImplementedError

    def confirm_effect(self, action: str, node_id: str, **kwargs) -> EffectConfirmation:
        return EffectConfirmation(UNAVAILABLE, action, node_id, reason=f"{self.kind}: no effect readback")

    def resume(self, incident: dict, **kwargs) -> dict:
        return {"reconciled": False, "reason": f"{self.kind}: no restart reconciliation"}

    def blocked_attempts(self, node_id: str, since_t: float | None = None) -> list | None:
        """Command-path evidence (PLAN.md WS4, round 3): the command attempts
        the isolation point blocked for this node while it was isolated, each
        {sim_time_s, source, topic, value}. This is an observation from the
        plant/isolation point, never the attacker's self-report. None means
        the evidence is unavailable; a node that declares a command path
        (recovery.command_path) and reads None is verified as not clean (fail
        closed). An adapter that cannot see the command path leaves this as
        None. The bench's command path is the GOOSE stream the isolated
        source still sends to the opened bay (its adapter reads it; ADR 0014);
        without that stream a bench node declaring a command path fails
        closed. The default reads command_path_rows() and keeps the rows
        that observed an attempt."""
        rows = self.command_path_rows(node_id, since_t)
        return None if rows is None else [r for r in rows if row_is_attempt(r)]

    def command_path_rows(self, node_id: str, since_t: float | None = None) -> list | None:
        """The isolation point's per-step observation of the node's command
        channel while it holds the node isolated (round 3, review item 7):
        one row per plant step, {sim_time_s, observed: "attempt" | "none",
        ...}. A step with no row was not observed, which is not quiet. None
        means no isolation point is recording (fail closed)."""
        return None

    def restoration_applied(self, incident: dict, **kwargs) -> bool | None:
        """Restart reconciliation of a restoration intent: did the plant
        apply it? Read from the adapter's own effect readback; an
        unavailable readback is "cannot tell" (None), never "applied"."""
        conf = self.record_effect(self.confirm_effect("reintegrate_node", incident["node_id"]),
                                  incident=incident.get("incident_id"), phase="restoration_reconciliation")
        if conf.status == UNAVAILABLE:
            return None
        return conf.confirmed

    # -- plant time and re-verification waits ----------------------------------
    def plant_time_now(self) -> float | None:
        """The plant's current time, None when this adapter has no plant
        clock (then an incident whose evidence is not clean is verified
        single-pass and closed not_verified, as before re-verification)."""
        return None

    def wait_until(self, plant_time_s: float, should_stop=None) -> bool:
        """Advance (or wait) until plant time reaches plant_time_s. Returns
        False when should_stop() turned true first (an isolation superseded
        the incident); raises PlantWindowEnded when the plant cannot get
        there in this process. Adapters with a plant clock override it."""
        raise NotImplementedError(f"{self.kind}: no plant-time wait")

    def supports_reverification(self) -> bool:
        return type(self).wait_until is not Plant.wait_until and self.plant_time_now() is not None

    def request_stop(self) -> None:
        """The runner is shutting down: a pending wait_until raises
        PlantWindowEnded, leaving the incident open for the next start."""
        self._stop_requested = True

    def _check_stop(self) -> None:
        if self._stop_requested:
            raise PlantWindowEnded(f"{self.kind}: runner stopping")

    # -- verification hooks (defaults: nothing to do) -----------------------
    def verification_bounds(self) -> tuple[float, int | None]:
        """(wall-clock budget, maximum reads) for one verification."""
        return float(active_manifest().require("recovery.poll_duration_s")), None

    def evidence_node(self, node_id: str) -> str:
        """The node whose declared verification detector judges this plant's
        observations; the actuated node itself unless the plant observes a
        different quantity (the file observer: bus 634 voltage, band rule)."""
        return node_id

    def begin_verification(self, node_id: str, incident: str | None) -> None:
        pass

    def end_verification(self) -> None:
        pass

    def on_sample(self, obs: Observation, accepted: bool) -> None:
        pass

    def verification_event_fields(self, lag_steps: int) -> dict:
        return {}

    def verification_rule(self) -> dict:
        """The site's continuous-verification parameters (ADR 0014 amendment
        2026-10-26): min_clean_s (recovery.verify_min_clean_s), the observation
        time a clean run must span in addition to recovery.verify_consecutive,
        and detector_quiet_s (recovery.detector_quiet_s), how long the
        measurement detector must not have flagged the node. Every site
        manifest declares both; 0 keeps the count rule alone (the
        co-simulation sites, one observation per 900 s step)."""
        m = active_manifest()
        return {"min_clean_s": float(m.get("recovery.verify_min_clean_s", 0.0) or 0.0),
                "detector_quiet_s": float(m.get("recovery.detector_quiet_s", 0.0) or 0.0)}

    # -- the core's part ----------------------------------------------------
    def version(self) -> int:
        return self.version_cell[0]

    def command_path_spec(self, node_id: str) -> dict | None:
        """The node's declared control channel ([recovery.command_path."<node>"]):
        {attempt_topic, quiet_steps}. None for a pure measurement attack, which
        is verified on plant output alone."""
        return (active_manifest().get("recovery.command_path") or {}).get(node_id)

    def _command_quiet(self, node_id: str, spec: dict, now_t: float | None, since_t: float | None) -> dict:
        """Fresh output alone is not recovery evidence on a control channel:
        the isolation makes the output clean while a persistent attacker keeps
        commanding. Clean also needs quiet_steps consecutive plant steps that
        the isolation point observed quiet (a row with observed "none"),
        ending at the current evidence (the latest row no more than one step
        before now_t). A step without a row was not observed and breaks the
        run: missing rows are not quiet (round 3, review item 7). Unavailable
        evidence (no isolation-point log) is not clean (fail closed)."""
        q = int(spec.get("quiet_steps", 3))
        step_s = float(active_manifest().get("detector.step_s")
                       or active_manifest().get("detector.observation_interval_s") or 900.0)
        rows = self.command_path_rows(node_id, since_t=since_t)
        if rows is None:
            return {"quiet_ok": False, "blocked_attempts": None, "quiet_steps": q, "observed_quiet_steps": 0,
                    "reason": "command_path_unavailable", "last_attempt_s": None, "last_observed_s": None}
        return command_quiet(rows, q, step_s, now_t)

    def verify_evidence(self, node_id: str, *, required: int, lag_steps: int = 0, incident: str | None = None,
                        calibration_key: str | None = None, bounds: tuple | None = None,
                        command_path: bool = True, sustained: bool = True) -> dict:
        """bounds overrides verification_bounds() for one call (the file
        plant's ungoverned baselines wait for band re-entry without a read cap).
        command_path (default True): also require the node's declared control
        channel to be quiet (recovery.command_path); the ungoverned baselines
        pass False, so only DAAISA's recovery gate and the commit point apply
        it (PLAN.md WS4, round 3).

        Continuous verification (ADR 0014 amendment 2026-10-26): the clean
        run must span recovery.verify_min_clean_s of observation time with no
        missing window, the measurement detector must not have flagged the
        node within recovery.detector_quiet_s (agents/core/detector_flags.py,
        reason detector_still_flagging), and an observation the adapter marks
        integrity_ok False resets the run (reason stream_integrity).
        sustained=False is the sustained-verification ablation: the count
        rule alone, as the ablated required=1 already implies."""
        from agents.core import detector_flags

        score = verification_score_fn(self.evidence_node(node_id), calibration_key or self.calibration_key)
        budget_s, max_reads = bounds if bounds is not None else self.verification_bounds()
        spec = self.command_path_spec(node_id) if command_path else None
        rule = self.verification_rule() if sustained else {"min_clean_s": 0.0, "detector_quiet_s": 0.0}
        quiet_s = float(rule["detector_quiet_s"])
        veto = (lambda: detector_flags.flagged_within(node_id, quiet_s)) if quiet_s > 0 else None
        self.begin_verification(node_id, incident)
        try:
            result = sustained_verify(self.observe, score, required=required, budget_s=budget_s,
                                    version_cell=self.version_cell, lag_steps=lag_steps, max_reads=max_reads,
                                    node_id=node_id, incident=incident, on_sample=self.on_sample,
                                    event_fields={**self.verification_event_fields(lag_steps),
                                                  "detector_quiet_s": quiet_s},
                                    min_clean_s=float(rule["min_clean_s"]), veto=veto)
        finally:
            self.end_verification()
        # recorded with the veto on or off, for the evidence the operator reviews
        last_flag = detector_flags.last_flag(node_id)
        result["detector_last_flag_age_s"] = None if last_flag is None else time.monotonic() - last_flag
        result["detector_quiet_s"] = quiet_s
        if spec is not None:
            cq = self._command_quiet(node_id, spec, result.get("plant_time_s"), getattr(self, "evidence_after_s", None))
            result["verify_clean"] = bool(result["verify_clean"] and cq["quiet_ok"])
            if not cq["quiet_ok"] and result.get("reason") is None:
                result["reason"] = cq["reason"]
            result["command_path"] = cq
            events.emit("command_path_evidence", node_id=node_id, incident=incident,
                        output_clean=result["consecutive_clean"] >= required, quiet_ok=cq["quiet_ok"],
                        blocked_attempts=cq["blocked_attempts"], quiet_steps=cq["quiet_steps"],
                        reason=cq["reason"])
        return result

    def record_effect(self, conf: EffectConfirmation, incident: str | None = None, audit: bool = True,
                      **fields) -> EffectConfirmation:
        """Emits the confirmation on the event stream (stage
        isolation_effect_confirmed / _unconfirmed, restoration_...) and, by
        default, audits it. An unavailable readback is recorded as
        unconfirmed with its reason, never as confirmed."""
        # Evidence keys that name one of the event's own fields are kept under
        # evidence_<key>: a bench readback carries its own "reason", and
        # passing it beside reason= raised TypeError when an open incident was
        # resumed on the [HIL institution removed] bench (2026-10-26, dsn-core-r12).
        own = {"stage", "node_id", "incident", "action", "status", "reason", "plant"}
        payload = {(f"evidence_{k}" if k in own else k): v for k, v in {**conf.evidence, **fields}.items()}
        events.emit(conf.stage(), node_id=conf.node_id, incident=incident, action=conf.action, status=conf.status,
                    reason=conf.reason, plant=self.kind, **payload)
        if audit:
            from agents.core.audit import AuditRecord, audit_sink, new_decision_id
            m = active_manifest()
            audit_sink(m).submit(AuditRecord(
                decision_id=new_decision_id(), kind="effect_confirmation", node_id=conf.node_id, site=m.name,
                plant=m.plant, manifest_hash=m.manifest_hash, proposed_action=conf.action, incident_id=incident,
                plant_time_s=conf.plant_time_s,
                extra={"status": conf.status, "reason": conf.reason, "adapter": self.kind, "evidence": payload}))
        return conf


class ReplayPlant(Plant):
    """Recorded observations, for tests and offline harnesses. The cursor
    continues across verifications (a recording is one continuing plant);
    STOP when it runs out. Effects and reconciliations are recorded too:
    `effects` maps an action to its status (default unavailable)."""

    kind = "replay"

    def __init__(self, recording: list, *, effects: dict | None = None, reconciliation: dict | None = None,
                 budget_s: float = 5.0, blocked_attempts: list | None = None, command_rows="recorded",
                 max_reads: int | None = None, **kwargs):
        super().__init__(**kwargs)
        self.recording = [r if isinstance(r, Observation) else Observation(**r) for r in recording]
        self.cursor = 0
        self._now = None
        self.effects = effects or {}
        self.reconciliation = reconciliation
        self.budget_s = budget_s
        # reads one verification may spend (None: until the budget or the
        # recording ends); a harness replaying a re-verification schedule
        # bounds it as a live plant does (recovery.verify_max_reads)
        self.max_reads = max_reads
        # recorded command-path evidence: the isolation point is taken to have
        # observed the channel at every recorded plant step, quiet except at
        # the steps listed in blocked_attempts (default none); command_rows
        # replaces that with explicit isolation-point rows (None: unavailable)
        self._blocked = list(blocked_attempts) if blocked_attempts is not None else []
        self._command_rows = command_rows

    def command_path_rows(self, node_id: str, since_t: float | None = None) -> list | None:
        if self._command_rows != "recorded":
            if self._command_rows is None:
                return None
            rows = list(self._command_rows)
        else:
            attempt_t = {float(a["sim_time_s"]) for a in self._blocked if a.get("sim_time_s") is not None}
            rows = [{"sim_time_s": float(a["sim_time_s"]), "node_id": node_id, "observed": "attempt"}
                    for a in self._blocked if a.get("sim_time_s") is not None]
            rows += [{"sim_time_s": float(o.plant_time_s), "node_id": node_id, "observed": "none"}
                     for o in self.recording if o.plant_time_s is not None and float(o.plant_time_s) not in attempt_t]
        return [r for r in rows if since_t is None or r.get("sim_time_s", 0) >= since_t]

    @classmethod
    def constant(cls, features: list, n: int, *, t0: float = 0.0, step_s: float = 900.0, **kwargs) -> "ReplayPlant":
        return cls([Observation(list(features), t0 + i * step_s) for i in range(n)], **kwargs)

    def observe(self):
        if self.cursor >= len(self.recording):
            return STOP
        obs = self.recording[self.cursor]
        self.cursor += 1
        if obs.plant_time_s is not None:
            self._now = obs.plant_time_s
        return obs

    def plant_time_now(self):
        if self._now is None and self.cursor < len(self.recording):
            return self.recording[self.cursor].plant_time_s
        return self._now

    def wait_until(self, plant_time_s, should_stop=None):
        """Consumes recorded observations until plant time reaches the
        target; the recording running out is the window ending."""
        while (self.plant_time_now() or 0.0) < plant_time_s:
            self._check_stop()
            if should_stop is not None and should_stop():
                return False
            if self.observe() is STOP:
                raise PlantWindowEnded("replay: recording ended")
        return True

    def freshness(self, raw) -> bool:
        return bool(raw.fresh)

    def verification_bounds(self):
        return self.budget_s, self.max_reads

    def confirm_effect(self, action: str, node_id: str, **kwargs) -> EffectConfirmation:
        status = self.effects.get(action, UNAVAILABLE)
        return EffectConfirmation(status, action, node_id,
                                  reason=None if status == CONFIRMED else "replay: recorded status")

    def resume(self, incident: dict, **kwargs) -> dict:
        return dict(self.reconciliation or {"reconciled": False, "reason": "replay: none recorded"})


# --- registry -------------------------------------------------------------------

@dataclass(frozen=True)
class AdapterEntry:
    name: str
    plant: str            # manifest site.plant this adapter serves
    adapter: str          # "module:Class"
    runner: str | None    # module run by daaisa-agent, None if test-only
    note: str = ""


ADAPTERS = {e.name: e for e in (
    AdapterEntry("helics", "helics", "agents.live_federate:HelicsPlant", "agents.live_federate",
                 "in-process HELICS federate (co-simulation, full-stack test)"),
    AdapterEntry("file_observer", "helics", "agents.healing.plant_session:FileObserverPlant",
                 "agents.healing.plant_session", "independent observer rows (E4/E14 restoration campaigns)"),
    AdapterEntry("bench", "iec61850_sv", "hil.bench_plant:BenchPlant", "hil.run_full_stack_hil",
                 "SV in, breaker-position GOOSE readback"),
    AdapterEntry("replay", "replay", "agents.core.plant:ReplayPlant", None, "recorded observations; test-only"),
)}
DEFAULT_ADAPTER = {"helics": "helics", "iec61850_sv": "bench", "replay": "replay"}


def adapter_entry(plant: str, name: str | None = None) -> AdapterEntry:
    entry = ADAPTERS.get(name or DEFAULT_ADAPTER.get(plant, ""))
    if entry is None:
        raise KeyError(f"no plant adapter {name!r} for plant {plant!r} (known: {sorted(ADAPTERS)})")
    if entry.plant != plant:
        raise ValueError(f"adapter {entry.name!r} serves plant {entry.plant!r}, the site declares {plant!r}")
    return entry


def adapter_class(entry: AdapterEntry) -> type:
    module, _, cls = entry.adapter.partition(":")
    return getattr(importlib.import_module(module), cls)
