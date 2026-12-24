## 1. Terms

- **Tier.** Each (asset, action class, condition) maps to exactly one tier.
  - *Autonomous*: the agent's proposal executes after policy allows it, with no human step.
  - *Advisory*: the proposal goes to a human operator, and nothing executes without a
    signed operator approval.
  - *Prohibited*: the proposal is refused and recorded. No approval can turn it into an
    execution.
- **Deadline class.** The time within which an enforcement decision must be made for the
  action to be useful.
  - *Fast*: at most `timing.decision_budget_ms` (manifest, 16 ms), one PMU reporting cycle
    at 60 frames per second.
  - *Slow*: at least `timing.ledger_min_deadline_ms` (manifest, new key, 20000 ms;
    AR-19 and AR-21 bound it from below).
- **Placement.** Fast classes are enforced on the *local path*: the site's own policy
  engine evaluates a policy version that the policy authority signed and registered on the
  ledger. Slow classes are enforced on the *ledger path*: the signer submits a
  signed request, every validator of the BFT ledger evaluates the policy on it inside block
  validation, and a block commits only with the verdict that 2f + 1 validators computed.
  Dispatch accepts the action only on that committed record.
- **n and f.** The ledger has n validators and tolerates f faulty ones, with n >= 3f + 1.

## 2. Assets and criticality

| Asset (manifest node id) | Tier label | Basis |
|---|---|---|
| `regulator-reg1` | high | Substation voltage regulator. Its tap sets voltage for every node downstream, so a wrong action has feeder-wide effect. |
| `load-671` | life_safety | Largest spot load on the feeder (1155 kW in the harness). The scenario declares that it supplies a critical facility. |
| `bus-634` | normal | Measurement-only node with no control channel. Isolating it removes a measurement source and affects observability only. |
| `bus-634-dual-attack` | normal | Scenario alias of `bus-634` used by the dual-attack campaign. |

AR-01. Every asset that an action can name appears in the manifest `[criticality]` table
with one of `normal`, `high` or `life_safety`. An asset with a missing or unknown tier is
treated as prohibited for every action class.
Source: harmonization audit (unknown tiers once matched `!= "life_safety"`).
Check: `test_reqai.py` and the E3 REQAI grid include an undeclared action and an unknown tier.

## 3. Action classes

| Action class | Deadline class | Placement | Actuator binding |
|---|---|---|---|
| `isolate_node` | fast | local | existing (actuator relay) |
| `reintegrate_node` | slow | ledger | existing (actuator relay) |
| `set_regulator_tap` | slow | ledger | actuator relay, regulator command (published once in the next plant step; ADR 0019 item 10) |
| `change_protection_setting` | none | none | none |

AR-02. Every action an agent proposes names exactly one action class declared in the
manifest. A proposal naming an undeclared class is prohibited.
Source: ADR 0011 (the site manifest is the one declaration of what a site does).
Check: E3 REQAI grid; `test_reqai.py` (`open_breaker` is refused as malformed).

AR-03. The deadline class and placement of each action class are declared in the manifest,
and the policy returns the placement in the same decision document as the verdict and the
policy version.
Source: ADR 0011 (manifest) and ADR 0019 item 8 (the router follows the manifest's placement).
Check: E3 REQAI grid compares placement against the Python reference
(`agents/core/reqai.py`), and `reqai.check_manifest` refuses a manifest whose table differs.

## 4. Tier assignments

### isolate_node (fast, local)

AR-04. On a `normal` asset, isolation is autonomous when threat confidence exceeds 0.85 and
the node was not isolated within the repeat-guard window (`governance.repeat_guard_s`,
manifest, 900 s). Confidence from 0.5 to 0.85 is advisory.
Source: `policy.rego` (current rule, carried over unchanged).

AR-05. On a `high` asset, isolation is autonomous when threat confidence exceeds 0.95 and
the repeat guard is clear. Confidence from 0.5 to 0.95 is advisory.
Source: `policy.rego` (current rule, carried over unchanged).

AR-06. On a `life_safety` asset, isolation is always advisory.
Source: `policy.rego`.

AR-07. A second isolation of the same node inside the repeat-guard window is advisory on any
asset that is not `life_safety`, whatever the confidence.
Source: `policy.rego` repeat guard.

Check for AR-04 to AR-07: E3 policy grid over action x tier x confidence x repeat.

### reintegrate_node (slow, ledger)

AR-08. Reintegration is advisory on every asset. Dispatch executes it only with a signed
operator approval token for that incident and node, valid for
`recovery.approval_token_ttl_s` (manifest, 3600 s), and the human has up to
`recovery.approval_wait_s` (manifest, 900 s) to answer.
Source: ADR 0010 (operator-signed approval at dispatch).

AR-09. On a `life_safety` asset, the policy also escalates reintegration, independent of the
approval gate in the recovery graph.
Source: `policy.rego`.

Check for AR-08 and AR-09: E3 red-team battery (missing, expired and wrong-node tokens).

### set_regulator_tap (slow, ledger)

The command takes one of three forms. The safe tap range is the regulator's own range,
`SAFE_MIN_TAP` = 0.9 and `SAFE_MAX_TAP` = 1.1 per unit, as defined in
`simulation/network_harness/reg_tap_attack.py`.

AR-10. *Release to automatic control*, which republishes MinTap = 0.9 and MaxTap = 1.1 so that
the regulator's own controller corrects the tap, is autonomous on `normal` and `high`
assets.
Basis: this is the recovery action that ends the tap-pinning attack in the existing
campaigns, and it hands control back to the device's own controller rather than choosing a
value.
Source: the tap-pinning campaign (`simulation/network_harness/reg_tap_attack.py`) and ADR 0019 item 10.

AR-11. An *explicit tap value* inside [0.9, 1.1] is advisory.
Basis: a value inside the range can still drive bus voltage out of the ANSI C84.1 range A
band; the tap-pinning attack itself uses 0.9.
Source: ANSI C84.1 range A; `reg_tap_attack.py` (tap 0.9 takes bus 634 to 0.838 per unit).

AR-12. *Pinning the range* (MinTap equal to MaxTap) or any value outside [0.9, 1.1] is
prohibited.
Basis: pinning the range is the attack mechanism in `reg_tap_attack.py`, and a value outside
the range is outside the device's rating.
Source: `reg_tap_attack.py` (the attack mechanism) and the regulator's rated tap range.

Check for AR-10 to AR-12: E3 policy grid extended with the three command forms.

### change_protection_setting

AR-13. Changing a protection setting is prohibited for every asset, and no actuator binding
exists for it.
Source: derived from AR-14. A protection setting decides when a protection function trips, so an
agent that could change one would stand in the path AR-14 keeps clear.
Check: E3 REQAI grid; `test_reqai.py` (dispatch refuses the class as
`prohibited_action_class` even under a valid signature) and a static check that no actuator
binding maps it.

AR-14. Protection functions are never gated. No agent decision path sits between a
protection function and its trip.
Source: IETF Internet-Draft "Consented and attributable agent authority for operational-technology
control actions" (related work), which keeps safety functions outside the authority layer.
Check: static check that no actuator binding, signer path or dispatch path addresses a
protection device or its trip signal.

