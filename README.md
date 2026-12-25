# Deadline-Aware Placement of Authority Requirements for Autonomous Agents in Cyber-Physical Systems

Run the following command at the repository root with Python 3.11. The offline check uses the standard library and takes no cloud credentials.

```sh
python3.11 verify.py
```

The check verifies input hashes, exercises the placement rule, compares the recorded decisions and recomputes response times. It prints each cell of Table 2 and exits with status zero and **PASS** when the results match. It reads recorded measurements. The optional commands below run the implementation.

[Table 1 and trace links](docs/reqai-authority-requirements.md) · [Study inputs](evidence/paper/) · [Table 2 group membership and ranges](evidence/paper/table2.json) · [Policy](governance/reqai/reqai.rego) · [Site configuration](sites/reqai-substation.toml)

## Evidence by research question

| Question | Observations | How to check |
|---|---|---|
| RQ1. Which checks follow from the requirements? | The initial reading assigned 52 of 58 cases and matched 42 verdicts. The implementation matched 67 agreed cases including nine controls. | Compare the [initial reading](evidence/ws18/r2/conformance/conformance.json) with [case inputs](evidence/paper/cases.json), [expectations](evidence/paper/expected.json) and [outcomes](evidence/paper/conformance-final.json). C55 concerns a load without a regulator. |
| RQ1. Which components enforce the rules? | 36 component tests, 3,000 site inputs, 1,500 ledger vectors, three valid and 13 invalid configurations. | [Run log](evidence/paper/local-checks.txt), [ledger vectors](coordination/cometbft_daaisa/testdata/reqai_vectors.json), [configuration checks](evidence/paper/placement-final.json). The offline check reads the test log and counts the vectors. |
| RQ1. What reached the audit ledger? | 12 authorization decisions among 15 entries. | [Readback](evidence/paper/readback-plant_verified.json), [co-simulation](evidence/paper/cosimulation.json) and [recovery code](docs/recovery-audit.md). One incident already isolated and two effect confirmations account for the other entries. The checker links applied commands to authorizations. |
| RQ2. What executed under faults? | With a site engine that allowed every proposal, dispatch accepted 150 of 186 forbidden proposals with a single engine and 78 with deadline-aware placement. | The 33 standard cloud cells contain 9,900 requests. The checker groups them by placement and fault count. It separately checks 144 requests without approval. |
| RQ3. Which decisions met the budget? | 22 of 26 deadline-aware cells met the isolation objective. On a dedicated host, 12 of 13 runs met it and 30 of 13,000 replies exceeded 16 ms. | [Observations](evidence/paper/observations.csv) contains the dedicated isolation runs and the four approval conditions. The checker groups isolation times by condition and run. The four-validator idle run with 26 late replies had p99 24.780 ms. |

The signer or dispatch response ends the measured interval. The timer excludes detection, operator deliberation and physical actuation. For each sorted sample of length N, the checker uses zero-based index `round(0.99 * (N - 1))`. Table 2 pools the three 100-request runs within each cell before computing each action's p99. Its ranges cover the cell values. In the dedicated workload, each run has 1,000 eligible isolation requests for bus 634 at confidence 0.95. The site host runs separately from the validators.

### Data selection

[The input manifest](evidence/paper/SHA256SUMS) pins the files used for this paper. The standard workload comes from the original 33-cell campaign under `evidence/ws18/r2/e16*-oracle`. For records without an authorization flag the reference verdict determines eligibility in this workload. The [functional replay](evidence/paper/replay/) compares eight requests per condition against the first local run in 33 standard and four approval conditions. It compares eight fields including verdict and execution, without comparing wall-clock times. The recorded standard campaign predates the dispatch and audit fixes. The replay checks 296 outcomes. It does not remeasure those cloud latencies.

The dedicated measurements, four missing-approval runs and implementation checks use study source commit `c60e164c16c1ee9c6d156d047b4723815b4afc51`. The paper uses only the dedicated measurements in `evidence/paper/observations.csv`. The other timing campaigns and suite totals under `evidence/ws18/` remain available for provenance. Do not pool them. The file names in that archive identify data sources.

## Running the implementation

Use Python 3.11, OPA 1.18.1 and the CometBFT 0.38.12 application and fault binaries. See [build instructions](coordination/cometbft_daaisa/build.sh). Use a disposable working directory for live runs. The tests create local validators and keys. Check the pytest summary for skipped integration tests when binaries are missing.

```sh
python3.11 -m venv .venv
. .venv/bin/activate
pip install requests cryptography pytest
export DAAISA_OPA_BIN=/absolute/path/to/opa
export DAAISA_COMETBFT_BIN=/absolute/path/to/cometbft
export DAAISA_COMETBFT_FAULTS_BIN=/absolute/path/to/cometbft-faults
python -m pytest -o addopts="" -q agents/core/test_reqai.py -rs
python scripts/reqai/ledger_vectors.py --check
python -m scripts.reqai.paired
python -m scripts.reqai.boundary_check
python -m scripts.reqai.check_ar07 > ar07-live.csv
diff -u evidence/paper/ar07.csv ar07-live.csv
python -m agents.evaluation.e16_conformance conformance --cases evidence/paper/cases.json --expected evidence/paper/expected.json --out cases-live.json
python -m agents.evaluation.e16_conformance placement --out placement-live.json
python scripts/reqai/r3_regression.py --out replay-live
```

The [supplementary AR-07 checks](evidence/paper/ar07.csv) use simulated plant time. The signer flagged repeats at 1 and 899.999 s on both assets. The ordinary engine (none) escalated all four. Under the injected fault (wrong_allow), the engine allowed all four flagged repeats and the recording interface accepted all four signed commands. At 900 and 900.001 s the signer cleared the repeat flag. The 38 rows include 17 initial isolations, 16 timing probes and five controls. They remain separate from the paper’s component and cloud totals.

The ledger vector command regenerates the reference inputs in memory. The Go tests in [the ledger application](coordination/cometbft_daaisa/) evaluate them. The [co-simulation driver](agents/evaluation/e16_cosim.py) requires the full plant environment. The offline checker uses its saved outputs. The recording interface captures a dispatched command and supplies no evidence of physical network isolation.

For the two manuscript figures, install matplotlib and run `python figures/make_figures.py` from the repository root.
