"""
Node-aware dispatch for the isolate_node action: determines whether a real
switch exists for the target, or whether the setpoint-zeroing approximation
must be used instead.

simulation/pydss_models/ieee13/DSSfiles/IEEE13Nodeckt.dss has exactly one
real switch, Line.671692 (matching the standard published IEEE 13-bus test
feeder, which has exactly one normally-closed tie switch). Verified
directly with opendssdirect: setting `Line.671692.enabled = False`
collapses bus 692's voltage to numerical zero (~1e-99) while the circuit
stays converged -- a genuine disconnect. But it isolates the 692/675
branch specifically (`Line.692675` -> bus 675 -> `Load.675a/b/c`,
`Capacitor.Cap1`), NOT `Load.671`, despite sitting at the same bus (671).
Today's two scenarios (bus-634 FDI, Load.671 GOOSE-spoof) both fall back
to the approximation, since neither target matches what the real switch
actually controls -- see docs/adr/ discussion in this session's history
for the full investigation.

BASELINE_KW values below are read from the static DSS declarations
(`New Load.634a ... kW=160`) -- the load doesn't vary during a QSTS run
here (no load-shape/profile manager configured), so this constant is an
accurate baseline to republish when *not* isolating, so the live
federate doesn't accidentally leave the load zeroed by default just
because nothing's been explicitly published yet. Load.671's own real
baseline (1155kW, IEEE13Nodeckt.dss:108) is republished by
network_harness itself, not by this module -- see LOAD671_NODE_ID below
for why a direct zeroing-approximation on Load.671's own topic isn't
possible.
"""
from dataclasses import dataclass

# Nodes the real switch (Line.671692) actually isolates when opened.
REAL_SWITCH_TARGETS = {"692", "675", "bus-692", "bus-675"}
REAL_SWITCH_TOPIC = "agent.isolate.Line671692.enabled"

# node_id -> (element.property description, HELICS topic, baseline value to
# publish when NOT isolating). Only nodes listed here have a wired
# Subscriptions.toml entry and can actually be approximated live via
# direct value-zeroing; anything else just gets a decision recorded,
# nothing published. load-671 is NOT listed here -- see LOAD671_NODE_ID
# below and mechanize_isolate()'s own special case for why a direct
# zeroing-approximation on load-671's own topic doesn't work.
APPROXIMATION_TARGETS = {
    "bus-634": ("Load.634a.kw", "agent.isolate.Load634a.kw", 160.0),
}

# load-671's real HELICS constraint, found and fixed via direct testing
# (agents/e2e_test_live_federate_load671.py, wiring agents/live_federate.py
# for live load-671 observation for the first time), not assumed: this
# dict used to point load-671 at harness.attack.Load671.kw -- the
# GOOSE-spoof scenario's own injection topic -- reasoning (now known
# wrong) that "whichever publishes most recently within a timestep wins,
# a coin-flip, not a hidden race." In fact HELICS refuses this outright:
# a second federate registering a GLOBAL publication under an
# already-claimed name raises a hard registration-time error ("Duplicate
# Publication names"), confirmed directly. live_federate.py's own
# pre-existing registration loop already attempted this (APPROXIMATION_
# TARGETS included load-671 before this fix) and would have crashed any
# real 3-federate run (PyDSS + network_harness + grid_agent) with a
# goose_spoof profile before ever entering executing mode -- this was
# always broken, just never previously exercised end-to-end.
#
# The only real, working mechanism is the one G2's own fix already built
# and validated (simulation/network_harness/harness.py's
# `isolation_state_topic` param, proven in
# simulation/network_harness/test_goose_isolation_fix.py): the agent
# raises a flag on its OWN topic, and network_harness -- the shared
# topic's real, sole authoritative publisher -- self-suppresses and
# republishes the real baseline once it observes the flag. This only
# closes the race in a real run where network_harness is itself launched
# with --isolation-state-topic set to this exact topic string; that's an
# operator/launch-command concern this module can't enforce.
LOAD671_NODE_ID = "load-671"
LOAD671_ISOLATION_STATE_TOPIC = "agent.isolation_state.Load671"

# Consequence-bearing attack (real precedent: malicious RTU/regulator
# setpoint injection, the same attack class as the 2015 Ukraine grid
# attack's malicious breaker operations, not a sensor spoof). The
# attacker disables RegControl.Reg1's own local automatic control and
# forces its transformer to a malicious tap, dropping bus-634 to a
# real, sustained ANSI C84.1 violation (confirmed directly:
# 0.987 pu -> 0.838 pu). Isolation here means neutralizing the
# malicious override and letting the regulator's own real automatic
# control correct itself, the same self-suppression pattern as
# LOAD671_ISOLATION_STATE_TOPIC above -- see
# simulation/network_harness/reg_tap_attack.py's own module docstring
# for the full mechanism and the exact before/after voltage numbers.
REGULATOR_NODE_ID = "regulator-reg1"
REGULATOR_ISOLATION_STATE_TOPIC = "agent.isolation_state.Reg1"


@dataclass
class Mechanization:
    kind: str  # "real_switch" or "approximation" or "unmechanized"
    target_topic: str
    description: str
    data_type: str  # "boolean" or "double"
    isolating_value: object  # published when the agent is actively isolating
    baseline_value: object  # published every other timestep, so nothing drifts to an unintended state by default


# Runtime-registered real switches, keyed by node_id. Populated by deployment
# adapters (e.g. hil.actuation.register_hil_switch) so a node whose
# isolate is a real field trip -- not one of the two in-repo co-sim targets --
# resolves a target_topic here and is actuated through set_live_context's
# publish_fn, without hardcoding any lab-specific value in this module. Checked
# first, so an explicit registration wins over the co-sim defaults below.
_RUNTIME_SWITCHES: dict[str, "Mechanization"] = {}


def register_real_switch(node_id: str, topic: str, description: str,
                         isolating_value: object = False,
                         baseline_value: object = True,
                         data_type: str = "boolean") -> None:
    _RUNTIME_SWITCHES[node_id] = Mechanization(
        kind="real_switch",
        target_topic=topic,
        description=description,
        data_type=data_type,
        isolating_value=isolating_value,
        baseline_value=baseline_value,
    )


def mechanize_isolate(node_id: str) -> Mechanization:
    if node_id in _RUNTIME_SWITCHES:
        return _RUNTIME_SWITCHES[node_id]

    if node_id in REAL_SWITCH_TARGETS:
        return Mechanization(
            kind="real_switch",
            target_topic=REAL_SWITCH_TOPIC,
            description="opened Line.671692 (isolates the 692/675 branch)",
            data_type="boolean",
            isolating_value=False,  # enabled=False -> open
            baseline_value=True,  # enabled=True -> closed, the switch's normal state
        )

    if node_id == LOAD671_NODE_ID:
        return Mechanization(
            kind="approximation",
            target_topic=LOAD671_ISOLATION_STATE_TOPIC,
            description=(
                "raised isolation-state flag for Load.671 -- APPROXIMATION, "
                "not a real disconnect. network_harness's own goose_spoof "
                "federate (harness.attack.Load671.kw's sole authoritative "
                "publisher) self-suppresses and republishes Load.671's real "
                "baseline kW once it observes this flag, rather than the "
                "agent trying to out-race it on that shared topic directly "
                "-- confirmed impossible under HELICS (a second global "
                "publisher there is a hard registration conflict, not a "
                "race; see this module's own header comment)."
            ),
            data_type="double",
            isolating_value=1.0,
            baseline_value=0.0,
        )

    if node_id == REGULATOR_NODE_ID:
        return Mechanization(
            kind="approximation",
            target_topic=REGULATOR_ISOLATION_STATE_TOPIC,
            description=(
                "raised isolation-state flag for RegControl.Reg1's "
                "transformer -- APPROXIMATION, not a direct DSS command. "
                "The actuator relay is the regulator's command input gate "
                "(actuator_relay.py RegulatorGate): while this flag is "
                "raised it stops forwarding the attacker's "
                "attacker.regcontrol.Reg1.tap/.mintap/.maxtap commands to "
                "PyDSS, publishes the safe tap range instead, and records "
                "each step's observed command attempts. RegControl.Reg1 "
                "itself is never touched (disabling it directly is not "
                "possible through PyDSS's HELICS subscription mechanism "
                "-- see Subscriptions.toml's own comment); it stays "
                "enabled throughout and corrects the tap back to normal "
                "on its own next solve once the range is no longer "
                "clamped."
            ),
            data_type="double",
            isolating_value=1.0,
            baseline_value=0.0,
        )

    if node_id in APPROXIMATION_TARGETS:
        element_desc, topic, baseline_kw = APPROXIMATION_TARGETS[node_id]
        return Mechanization(
            kind="approximation",
            target_topic=topic,
            description=(
                f"zeroed {element_desc} -- APPROXIMATION, not a real "
                f"disconnect (no switch exists near {node_id} in this model)"
            ),
            data_type="double",
            isolating_value=0.0,
            baseline_value=baseline_kw,
        )

    return Mechanization(
        kind="unmechanized",
        target_topic="",
        description=(
            f"no wired mechanization for node_id={node_id!r} -- decision "
            "recorded only, nothing published"
        ),
        data_type="double",
        isolating_value=None,
        baseline_value=None,
    )
