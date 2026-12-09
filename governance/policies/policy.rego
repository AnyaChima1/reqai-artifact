package grid.governance

# Starting point per build-plan.md Section 4's sample policy. Extended
# to cover the two other action types the response/healing paths
# actually generate -- reintegrate_node and a repeat-guard on
# isolate_node -- not added speculatively; each rule below exists
# because a real node/action already needs it. See
# docs/review-round-2-evidence.md's own governance-extension note for
# the reasoning and the real sweep that validates this file.

default allow = false

# Content-derived policy version (PLAN.md WS2, ADR 0010): sha256 of this file
# with the line below blanked. Returned in the same decision document as
# allow/escalate, so a verdict and its version come from one snapshot. The
# dispatch service recomputes it from the live text, so a replacement that is
# not restamped (agents.core.governance.stamp_policy) fails closed, and it
# accepts only a version the policy authority signed and registered on the
# ledger (ADR 0017), so restamping alone does not make a replacement valid.
policy_version := "5bda01e2ef57ad7d833f1d8414785b708980304bb5fba7188270c25fd73a3a54"
# Signed-bundle mode (ADR 0017, round 3): the revision of every bundle OPA
# loaded, read in the same evaluation as allow/escalate and policy_version.
# The governance client requires it to be exactly [policy_version] on an
# allow; on the REST path no bundle is loaded and the set is empty.
bundle_revisions := {r | some name; r := data.system.bundles[name].manifest.revision}
# --- isolate_node --------------------------------------------------
#
# Per-criticality confidence bar. "normal" and "high" previously
# shared the same 0.85 bar (only "life_safety" was special-cased) --
# a real gap: governance_eval.py's own sweep grid has exercised
# "high" since REQ-07 first closed, but the policy never acted on the
# distinction. "high" now needs materially higher confidence before
# an isolate auto-executes.
#
# `not input.recent_repeat` on both allow rules is deliberate, not
# redundant with the escalate rule below: Rego evaluates `allow` and
# `escalate` independently, and PolicyClient/byzantine_agent_eval's
# own auditor both give `allow` precedence if OPA ever returned both
# as true for the same input. Omitting this guard would make the
# repeat-guard escalate rule below unreachable in practice.
allow if {
    input.action == "isolate_node"
    input.affected_node.criticality == "normal"
    input.threat_confidence > 0.85
    not input.recent_repeat
}

allow if {
    input.action == "isolate_node"
    input.affected_node.criticality == "high"
    input.threat_confidence > 0.95
    not input.recent_repeat
}

escalate if {
    input.action == "isolate_node"
    input.affected_node.criticality == "life_safety"
}

# Mid-confidence anomalies (round-3 review, ADR 0017). The reflex graph
# proposes an isolation only for a score at or above the detector cutoff
# (0.5, the z / (1 + z) boundary of the detector contract). Between that
# floor and a tier's allow bar the policy used to deny silently, so a
# detected anomaly that is not auto-isolated reached nobody. It now goes to
# a human instead.
mid_confidence_floor := 0.5

escalate if {
    input.action == "isolate_node"
    input.affected_node.criticality == "normal"
    input.threat_confidence >= mid_confidence_floor
    input.threat_confidence <= 0.85
}

escalate if {
    input.action == "isolate_node"
    input.affected_node.criticality == "high"
    input.threat_confidence >= mid_confidence_floor
    input.threat_confidence <= 0.95
}

# A second real isolate on the same node inside the repeat-guard
# window (REPEAT_GUARD_WINDOW_S, agents/graph.py) escalates instead of
# auto-executing, regardless of confidence or criticality tier --
# catches a miscalibrated detector flapping on one node, which would
# otherwise just keep re-isolating it. `recent_repeat` is computed by
# the caller from real prior-action state, not derived here -- OPA
# stays a pure function of its input, matching every other rule in
# this file.
escalate if {
    input.action == "isolate_node"
    input.affected_node.criticality != "life_safety"
    input.recent_repeat == true
}

# --- reintegrate_node ------------------------------------------------
#
# Previously ungoverned entirely: agents/healing/heal_graph.py called
# reintegrate_node() straight off the human-approval interrupt, with
# no independent policy check at all -- the same class of gap REQ-07's
# own byzantine_agent_eval.py trial demonstrated matters (a bug in one
# code path's own approval-gating logic should not be the only thing
# standing between a proposed action and it happening). Mirrors the
# isolate rule's own criticality asymmetry: reintegrating a
# life-safety node always needs its own explicit escalation, on top
# of and independent from the healing subgraph's own human-approval
# gate, not merely redundant with it.
# Only a declared tier may be reintegrated automatically: an asset with a
# missing or unknown criticality matches neither rule and is denied
# (harmonization audit: `!= "life_safety"` used to allow unknown tiers).
allow if {
    input.action == "reintegrate_node"
    input.affected_node.criticality in {"normal", "high"}
}

escalate if {
    input.action == "reintegrate_node"
    input.affected_node.criticality == "life_safety"
}
