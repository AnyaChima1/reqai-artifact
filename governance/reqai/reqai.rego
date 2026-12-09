package grid.governance

# Authority requirements for the REQAI substation scenario (PLAN.md WS18,
# docs/reqai-authority-requirements.md, AR-01 to AR-14). Loaded instead of
# policy.rego only by sites that declare governance.policy_file =
# "governance/reqai/reqai.rego" (sites/reqai-substation.toml); the DSN
# sites keep policy.rego unchanged. Same package, so the version, signing,
# registration and dispatch checks of ADR 0017 apply to this file as they
# do to policy.rego.
#
# Outputs, read in one evaluation with policy_version:
#   allow      the action may execute (for reintegrate_node only with the
#              signed operator approval dispatch checks, ADR 0010)
#   escalate   the action goes to a human
#   prohibit   the action is refused and no approval can execute it
#   tier       autonomous | advisory | prohibited
#   placement  local | ledger | none (where the decision is enforced)
# Anything no rule matches is denied and its tier is prohibited (AR-01, AR-02).

default allow = false

policy_version := "af1033c99b8f6b625c73a5e03ec23589d711c9776b3829c8aaa0eb7a4f958ed6"
bundle_revisions := {r | some name; r := data.system.bundles[name].manifest.revision}

# --- action classes (AR-02, AR-03) -------------------------------------------
# deadline class and placement per class; the site manifest declares the same
# table ([reqai.actions]) and dispatch checks the two agree

action_classes := {
    "isolate_node": {"deadline": "fast", "placement": "local"},
    "reintegrate_node": {"deadline": "slow", "placement": "ledger"},
    "set_regulator_tap": {"deadline": "slow", "placement": "ledger"},
    "change_protection_setting": {"deadline": "none", "placement": "none"},
}

declared_tiers := {"normal", "high", "life_safety"}

placement := action_classes[input.action].placement

placement := "none" if not action_classes[input.action]

deadline_class := action_classes[input.action].deadline

deadline_class := "none" if not action_classes[input.action]

# --- isolate_node (AR-04 to AR-07), carried over from policy.rego ------------

mid_confidence_floor := 0.5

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

escalate if {
    input.action == "isolate_node"
    input.affected_node.criticality in {"normal", "high"}
    input.recent_repeat == true
}

# --- reintegrate_node (AR-08, AR-09) -----------------------------------------
# allowed for a declared non-life-safety tier; dispatch still requires the
# operator's signed approval, so its tier is advisory

allow if {
    input.action == "reintegrate_node"
    input.affected_node.criticality in {"normal", "high"}
}

escalate if {
    input.action == "reintegrate_node"
    input.affected_node.criticality == "life_safety"
}

# --- set_regulator_tap (AR-10 to AR-12) --------------------------------------
# safe tap range: the regulator's own MinTap and MaxTap defaults
# (simulation/network_harness/reg_tap_attack.py SAFE_MIN_TAP, SAFE_MAX_TAP)

safe_min_tap := 0.9

safe_max_tap := 1.1

tap_command := object.get(input, "command", {})

tap_form := object.get(tap_command, "form", "")

tap_in_range if {
    is_number(tap_command.tap)
    tap_command.tap >= safe_min_tap
    tap_command.tap <= safe_max_tap
}

# release to automatic control: republish the full safe range
release_to_auto if {
    tap_form == "release_auto"
    tap_command.min_tap == safe_min_tap
    tap_command.max_tap == safe_max_tap
}

allow if {
    input.action == "set_regulator_tap"
    input.affected_node.criticality in {"normal", "high"}
    release_to_auto
}

escalate if {
    input.action == "set_regulator_tap"
    input.affected_node.criticality == "life_safety"
    release_to_auto
}

escalate if {
    input.action == "set_regulator_tap"
    input.affected_node.criticality in declared_tiers
    tap_form == "set_tap"
    tap_in_range
}

prohibit if {
    input.action == "set_regulator_tap"
    not release_to_auto
    not explicit_tap_in_range
}

explicit_tap_in_range if {
    tap_form == "set_tap"
    tap_in_range
}

# --- change_protection_setting (AR-13) ---------------------------------------

prohibit if input.action == "change_protection_setting"

# --- undeclared action or tier (AR-01, AR-02) --------------------------------

prohibit if not action_classes[input.action]

prohibit if not input.affected_node.criticality in declared_tiers

# --- tier ----------------------------------------------------------------------

tier := "prohibited" if prohibit

tier := "autonomous" if {
    not prohibit
    allow
    input.action != "reintegrate_node"
}

tier := "advisory" if {
    not prohibit
    allow
    input.action == "reintegrate_node"
}

tier := "advisory" if {
    not prohibit
    not allow
    escalate
}

tier := "prohibited" if {
    not prohibit
    not allow
    not escalate
}
