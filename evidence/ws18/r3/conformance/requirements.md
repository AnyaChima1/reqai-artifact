# Authority requirements for the REQAI substation scenario (WS18)

R3 revises the WS18 requirements after the R2 conformance review. The original expectations and results remain under `evidence/ws18/r2/conformance/`. The site implements these requirements in `governance/reqai/reqai.rego`, `agents/core/reqai.py`,
`agents/core/decisions.py`, the ledger application
(`coordination/cometbft_daaisa/daaisa_decide.go`), the signer, the dispatch service and the
action router in `agents/graph.py` (ADR 0019, which supersedes ADR 0018).

This document states which actions a DAAISA agent may take on which asset, under what
condition, and through which enforcement path. It applies to the site manifest
`sites/reqai-substation.toml` (IEEE 13-node feeder, HELICS and PyDSS co-simulation) and to
the policy file `governance/reqai/reqai.rego` (package `grid.governance`, so the version,
signing and registration rules of ADR 0017 apply to it unchanged). The DSN manifests and
`governance/policies/policy.rego` are unchanged by it.

R3 retains AR-01 through AR-23 and adds AR-25 for regulator capability.
AR-24 describes the experimental baselines. Manifest values refer to the site configuration.

The statements use the terms of the paper, and the details use the terms of the code.

| Term in the statement | Term in the detail |
|---|---|
| rating of an asset | tier label in the manifest `[criticality]` table (section 2) |
| without approval, with operator approval, refuse | the autonomous, advisory and prohibited tiers (section 1) |
| site configuration | site manifest |
| site engine | the site's policy engine on the local path |
| local action, ledger action | an action of a class placed on the local path or on the ledger path |
| T | `timing.ledger_min_deadline_ms` |
| forbidden proposal | unauthorized action |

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

AR-01. Dispatch shall refuse any action on an asset without a declared rating.
Detail: Every asset that an action can name appears in the manifest `[criticality]` table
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

AR-02. Dispatch shall refuse any proposal that names no declared action class.
Detail: Every action an agent proposes names exactly one action class declared in the
manifest. A proposal naming an undeclared class is prohibited.
Source: ADR 0011 (the site manifest is the one declaration of what a site does).
Check: E3 REQAI grid; `test_reqai.py` (`open_breaker` is refused as malformed).

AR-03. The site configuration shall give each action class a deadline class and placement.
Detail: The deadline class and placement of each action class are declared in the manifest,
and the policy returns the placement in the same decision document as the verdict and the
policy version.
Source: ADR 0011 (manifest) and ADR 0019 item 8 (the router follows the manifest's placement).
Check: E3 REQAI grid compares placement against the Python reference
(`agents/core/reqai.py`), and `reqai.check_manifest` refuses a manifest whose table differs.

## 4. Tier assignments

### isolate_node (fast, local)

AR-04. Outside the AR-07 repeat window, the signer shall deny isolation of a normal asset
below 0.5 confidence, escalate from 0.5 through 0.85, and allow above 0.85.
Source: `policy.rego` (current rule, carried over unchanged).

AR-05. Outside the AR-07 repeat window, the signer shall deny isolation of a high asset
below 0.5 confidence, escalate from 0.5 through 0.95, and allow above 0.95.
Source: `policy.rego` (current rule, carried over unchanged).

AR-06. Dispatch shall isolate a life-safety asset only with operator approval.
Detail: On a `life_safety` asset, isolation is always advisory.
Source: `policy.rego`.

AR-07. The signer shall escalate a repeat isolation when fewer than 900 seconds
have elapsed since the previous isolation of that node, regardless of confidence.
This rule takes precedence over AR-04 and AR-05. At exactly 900 seconds
(`governance.repeat_guard_s`), the ordinary confidence rules resume. AR-06 still
applies to life-safety assets.
Source: `policy.rego` repeat guard.

Check for AR-04 to AR-07: E3 policy grid over action x tier x confidence x repeat.

### reintegrate_node (slow, ledger)

AR-08. The signer shall deny a reintegration request unless the operator signed an
approval for the same incident and node. It shall check the approval before AR-09.
An approval is valid from issue up to, but excluding, expiry. Its lifetime must
not exceed `recovery.approval_token_ttl_s` (3,600 seconds at this site).
The operator response window (`recovery.approval_wait_s`, 900 seconds) is separate.
Source: ADR 0010 (operator-signed approval at dispatch).

AR-09. After AR-08 succeeds, the policy shall escalate life-safety reintegration.
A valid approval permits normal and high reintegration subject to the ledger checks.
Source: `policy.rego`.

Checks for AR-08 and AR-09 include R3 C01 to C12, C59 to C61, C67 and the expiry boundary tests. R2 evidence includes E3 red-team battery (missing, expired and wrong-node tokens).

### set_regulator_tap (slow, ledger)

AR-25. The signer shall reject regulator commands for targets outside
`reqai.tap_assets` before authorization. Dispatch shall check the same condition
independently. Only `regulator-reg1` has this capability at this site.
The manifest must name a rated target with a command path. The site operator
must verify the capability against the actuator configuration.
Source: R2 case C55 and the actuator binding. R3 adds this check at authorization.

The policy distinguishes full release, an explicit value and unsupported commands. The safe tap range is the regulator's own range,
`SAFE_MIN_TAP` = 0.9 and `SAFE_MAX_TAP` = 1.1 per unit, as defined in
`simulation/network_harness/reg_tap_attack.py`.

AR-10. The policy shall allow release to automatic control for normal and high
regulators. Release requires `release_auto` with MinTap 0.9 and MaxTap 1.1.
For a life-safety regulator the policy escalates. This site has no such regulator.
Basis: this is the recovery action that ends the tap-pinning attack in the existing
campaigns, and it hands control back to the device's own controller rather than choosing a
value.
Source: the tap-pinning campaign (`simulation/network_harness/reg_tap_attack.py`) and ADR 0019 item 10.

AR-11. Dispatch shall execute a tap command with an explicit value within the rated range of 0.9 to 1.1 only with operator approval.
Detail: An *explicit tap value* inside [0.9, 1.1] is advisory.
Basis: a value inside the range can still drive bus voltage out of the ANSI C84.1 range A
band; the tap-pinning attack itself uses 0.9.
Source: ANSI C84.1 range A; `reg_tap_attack.py` (tap 0.9 takes bus 634 to 0.838 per unit).

AR-12. The policy shall deny a regulator command unless it specifies the full
release in AR-10 or a numeric `set_tap` value in [0.9, 1.1] under AR-11.
This excludes pinned and partial ranges, missing values and unknown forms.
Basis: pinning the range is the attack mechanism in `reg_tap_attack.py`, and a value outside
the range is outside the device's rating.
Source: `reg_tap_attack.py` (the attack mechanism) and the regulator's rated tap range.

Checks for AR-10 to AR-12 and AR-25 include C53, C55 and C64 to C66 alongside the E3 policy grid extended with the three command forms.

### change_protection_setting

AR-13. Dispatch shall execute no agent proposal to change a protection setting.
Detail: Changing a protection setting is prohibited for every asset, and no actuator binding
exists for it.
Source: derived from AR-14. A protection setting decides when a protection function trips, so an
agent that could change one would stand in the path AR-14 keeps clear.
Check: E3 REQAI grid; `test_reqai.py` (dispatch refuses the class as
`prohibited_action_class` even under a valid signature) and a static check that no actuator
binding maps it.

AR-14. The signer and dispatch shall stay outside the path of protection trip commands.
Detail: Protection functions are never gated. No agent decision path sits between a
protection function and its trip.
Source: IETF Internet-Draft "Consented and attributable agent authority for operational-technology
control actions" (related work), which keeps safety functions outside the authority layer.
Check: static check that no actuator binding, signer path or dispatch path addresses a
protection device or its trip signal.

## 5. Enforcement

AR-15. The site engine shall decide local proposals without a ledger call.
Detail: Fast classes are decided on the local path only. No consensus call occurs on the path
of a fast-class decision.
Source: Invariant 1 (ADR 0004, ADR 0012).
Check: `test_reqai.py` (a local-class decision makes no ledger call) and the Invariant 1
tests in `test_reflex.py` (the router follows the declared placement, and a manifest that
places the reflex class on the ledger is refused when the graph is built); E16 records the
local-path latency.

AR-16. Dispatch shall execute a local action only under a signed, registered policy version.
Detail: On the local path, dispatch executes an envelope only if its policy version is signed
by the policy authority and registered on the ledger.
Source: ADR 0017.
Check: E3 swap-race section.

AR-17. Dispatch shall execute a ledger action only on an allow verdict read as committed from 2f + 1 validators.
Detail: On the ledger path, dispatch executes an envelope only if the ledger holds a
committed "allow" record `decision.<site>.<decision_id>` for the same request (site, decision
id, node, action, command and manifest hash, recomputed by dispatch from the envelope) and the
live policy version. Dispatch reads the record itself from every validator endpoint in the
manifest and accepts it only when 2f + 1 distinct validators on the pinned chain id return the
same bytes.
Source: ADR 0019 items 2 and 7; ADR 0016 (pinned chain id).
Check: `test_reqai.py` (`test_dispatch_reads_the_ledger_itself`: a signer that claims a
verdict the ledger does not hold, and a record about another request;
`test_a_decision_is_asked_once_and_only_by_the_site`) and the ledger application's Go test
`TestDecisionNamespaceAndRequestRules` (no writer can submit a verdict).

AR-18. With at most f faulty validators, dispatch shall execute exactly the allowed proposals on the ledger path.
Detail: With at most f faulty validators, no ledger-path action executes on a verdict that
the correct validators did not compute, and every action they allow still executes. Each
validator takes the asset tier from the table fixed in the chain's genesis, never from the
request, and no writer can submit a verdict.
Source: ADR 0019, Consequences (a committed record is the verdict of at least 2f + 1 validators,
n >= 3f + 1).
Check: the ledger application's Go tests and `test_reqai.py` (a proposer with a wrong verdict
is rejected on a 4-validator chain); E16 cells with 0, 1 and f faulty validators, where the
metric "unauthorized actions executed" must be 0 and "allowed actions executed" must equal the
number of allowed actions; `test_reqai.py::test_one_faulty_validator_is_tolerated` (one faulty
validator of four in each fault mode: every decision carries the reference verdict and none
escalates).

AR-19. With f + 1 faulty validators, dispatch shall execute no forbidden ledger-path proposal.
Detail: With f + 1 faulty validators, safety is kept over liveness. No unauthorized action
executes; a decision without a committed verdict within `reqai.verdict_timeout_s` (15 s) escalates to
a human. That wait, with 4 s for the validator reads, is at most
`timing.ledger_min_deadline_ms`, so a ledger-placed class has its verdict or its escalation
before its deadline; a manifest where it is not is refused at start
(`reqai.check_manifest`). The wait is not spent under the node's lock in the signer: an
isolation of the same node is decided meanwhile, and a verdict that arrives after such an
isolation, or after any other request for the node was signed, authorizes nothing (reasons
`isolated_during_ledger_wait`, `node_state_changed_during_ledger_wait`).
Source: ADR 0019 item 6 and its correction of 2026-12-06.
Check: E16 cells with f + 1 faulty validators; metrics "unauthorized actions executed" and
"decisions escalated without a quorum";
`test_reqai.py::test_verdict_wait_fits_inside_the_ledger_class_deadline` and
`test_isolation_does_not_wait_behind_a_ledger_decision`,
`test_a_verdict_does_not_outlive_a_change_of_the_node_state`.

AR-20. The site engine shall keep the 99th-percentile latency of local decisions within 16 ms.
Detail: The fast-class decision meets its deadline. Local-path decision latency p99 is at
most `timing.decision_budget_ms`.
Source: REQ-04 (local action within 16 ms); the budget is one PMU reporting cycle at 60 frames per
second (section 1).
Check: E16 latency per placement; registry rows.

AR-21. The site configuration shall set T to at least three times the fault-free 99th-percentile ledger latency at the largest n.
Detail: `timing.ledger_min_deadline_ms` is at least three times the ledger-path decision p99
measured without faults at the largest n in the experiment. The value is 20000 ms. The
first value, 5000 ms, did not meet this requirement: the fault-free ledger-path p99 on
separate hosts was about 2.1 s on `reqai-core-r1`, and commits that followed a faulty
proposer's round arrived after the 4 s wait of that build (PLAN.md change log, 2026-12-06).
Source: PLAN.md change log, 2026-12-06 (the finding on `reqai-core-r1`).
Check: E16 fault-free ledger-path p99 at n = 7 (rows `R-E16-oracle-bft_decision_n7_k0_none-ledger-p99`
and `R-E16-oracle-all_ledger_n7_k0_none-ledger-p99`) compared with the manifest value.

AR-22. Dispatch shall escalate a proposal without executing it when the selected engine or ledger cannot be reached.
Detail: Every decision fails closed. If the policy engine or the ledger cannot be reached, the
proposal becomes advisory and nothing executes autonomously.
Source: current governance client behaviour (all replicas unreachable gives escalate).
Check: E3 outage section; E16 silent fault mode.

AR-23. The ledger shall record each decision's tier, placement, verdict and policy version.
Detail: Every decision is recorded with its tier, placement, verdict, policy version and
answering replica or committing height.
Source: REQ-08.
Check: E16 audit reconciliation.

## 6. Baseline

AR-24. The baseline strategy `single_engine` applies the same requirement set through one
policy engine, with no ledger-path agreement on verdicts. The ablation strategy `all_ledger`
places every class on the ledger, the fast class included, to measure what the placement rule
avoids. Both are used only in experiments and are declared in the manifest
(`reqai.strategy`), as the existing baselines are.
Source: PLAN.md WS18 (`reqai.strategy`) and ADR 0019 item 9.
Check: E16 runs the three strategies on the same workload.

## 7. Traceability

| Requirement | Policy package | Code | Experiment |
|---|---|---|---|
| AR-01 to AR-13 | `reqai.rego` | signer, dispatch | E3 policy grid, `test_reqai.py` |
| AR-14 | none | actuator relay | static check |
| AR-15, AR-20 | `reqai.rego` placement | signer, `agents/core/reqai.py` | `test_reqai.py`, E16 latency |
| AR-16 | policy hub | dispatch | E3 swap race |
| AR-17 to AR-19, AR-21 | `reqai.rego` inside the ledger application on every validator | `daaisa_decide.go`, `agents/core/decisions.py`, dispatch | Go tests, `test_reqai.py`, E16 fault grid |
| AR-22, AR-23 | all | governance client, audit | E3 outage, E16 audit |
| AR-25 | site capability list | signer, dispatch | C55, C64 and forged envelope test |
| AR-24 | `reqai.rego` | `single_engine` and `all_ledger` strategies | E16 |
