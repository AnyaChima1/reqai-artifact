# R3 local regression record

The original R2 review found 42 matches, 10 differences and six unresolved cases.
After reviewing those results, the authors agreed on outcomes for the 16 cases.
R3 keeps the first 58 inputs in order and adds nine controls. The revised tests
measure agreement with the clarified rules. They cannot establish independent
validation or an improvement in accuracy.

| Cases | Requirement and expected outcome |
|---|---|
| C01–03, C05–07, C09–11 | AR-08 denies reintegration on missing, expired or wrong-asset approval before the life-safety check. The action remains advisory. |
| C12 | AR-09 escalates life-safety reintegration even with valid approval. |
| C13, C25 | AR-04 and AR-05 deny isolation at 0.49 outside the repeat window. |
| C38, C41 | At 900 seconds AR-07 ends and the ordinary rules allow isolation at 0.99. |
| C53 | AR-12 denies partial ranges even when both endpoints fall inside the rating. |
| C55 | AR-25 rejects a regulator release on load-671 before policy evaluation. |

Only C55 changed the observed verdict, from escalation to denial. Neither run executed
it. C19 and C31 retain the priority of recent repeats at low confidence. C59–67 cover
wrong incidents, a repeat at 899.999 seconds, a second unsupported target, missing
or unknown tap forms and an overlong token. Component tests cover exact expiry.
The signer and dispatch check target capability separately. For a capability refusal,
the harness assigns the effective tier prohibited from the refusal reason. It records
the rating-only policy probe separately as policy_tier. An advisory tier can yield
a denial when the approval check fails.

## Evidence and limits

- conformance/ contains the requirements, inputs, expectations, 67 matching rows
  and placement checks (8 rule cases, 16 startup configurations, runtime mismatch).
- policy-tests.json records 3,000 policy comparisons, 50 outage requests and 32 component tests.
  The Python vector check reproduced the 1,500 ledger inputs. go-tests.txt records
  local Go tests on CometBFT 9722b6dfa1d0da3c3d4f73c1c779479971959d94 with the project
  patch, including the fault build. The local Go toolchain differs from the Docker build.
- The full system supplied the 48 shared tests in authority-tests.txt and the plant
  simulation in cosim.json. The reduced artifact omits the HIL manifest and human
  operator module needed by two shared tests. The final simulation used the project
  PostgreSQL schema, a calibration ledger and a fresh four-validator chain. It recorded
  15 of 15 audit entries on the ledger and in PostgreSQL. An earlier setup lacked
  the action_log_stub table and counted 16 failed database writes despite a passing
  ledger check. Verify pg_failed and pg_dropped separately.
- regression/ holds eight decisions from each of 33 standard and four missing-approval
  conditions. comparison.json compares the first eight records of R2 run 0 per condition.
  All 296 match on the listed fields. The wrong-allow site engine caused two unauthorized
  local isolations with bft_decision. The single_engine baseline executed four unauthorized
  actions under wrong_allow. No unauthorized execution used ledger enforcement in this
  sample. Concurrent runs share one host. Their timing cannot support deadline claims.

These are working-tree runs. Each harness records its base commit and available diff
metadata. The export replaces local host names and removes temporary folder prefixes.
R2 remains the source of the original timing and fault-frequency measurements.

## Repeat the checks

Use the repository root and the local binaries and keys from the main README.
The graph startup check also imports numpy, python-dotenv, prometheus-client and
langgraph. Use their versions in agents/requirements.txt. Choose a new output directory.

    E=evidence/ws18/r3
    O=$(mktemp -d)
    python -m agents.evaluation.e16_conformance conformance --cases "$E/conformance/cases.json" --expected "$E/conformance/expected.json" --out "$O/cases.json"
    python -m agents.evaluation.e16_conformance placement --out "$O/placement.json"
    python scripts/reqai/ledger_vectors.py --check
    python scripts/reqai/r3_regression.py --out "$O/grid" --workers 4
    python scripts/reqai/r3_regression.py --compare-only --out "$E/regression"

Inspect the conformance and placement summaries even if the commands exit successfully.
