# Artifact: Deadline-Aware Placement of Authority Requirements for Autonomous Agents in Cyber-Physical Systems

This package holds the code, the requirement set and the raw results behind
the paper's evaluation. It runs on Linux (arm64 or amd64) with Python 3.11,
OPA 1.18.1 and the CometBFT v0.38.12 build of the ledger app in
`coordination/cometbft_daaisa/` (build it with `build.sh`, which needs Docker).

See [the R3 regression record](evidence/ws18/r3/README.md) for the revised requirements,
67 cases and local checks. The archived R2 measurements below refer to the earlier build.

## What is where

- `docs/reqai-authority-requirements.md`: R3 includes AR-01 through AR-23 and AR-25.
  AR-24 describes the experimental baselines.
- `governance/reqai/reqai.rego`: the requirement set as policy (tiers and placement).
- `agents/core/reqai.py`: action classes, placement, request digest, and an
  independent reference implementation of the policy.
- `coordination/cometbft_daaisa/daaisa_decide.go`: the ledger application's
  decision path. Every validator evaluates the site policy on a signed
  request inside block validation, and a block commits only with the
  verdict the validators computed (ADR 0019 in `docs/adr/`; ADR 0018 is the
  earlier design it replaces). `testdata/` holds the reference vectors of
  its Go test, written by `scripts/reqai/ledger_vectors.py`.
- `coordination/cometbft_byzantine/daaisa_decide_faults.go`: the verdict
  fault modes of the test build (wrong allow, wrong deny, silent, slow).
- `agents/core/decisions.py`: the client side. It submits a request and
  reads the committed record from 2f+1 validators on the pinned chain.
- `agents/core/signer.py`, `agents/core/dispatch.py`: enforcement. Dispatch
  reads the committed record from the ledger itself before a ledger-placed
  action executes.
- `agents/graph.py`: the placement router and the action graph.
- `agents/evaluation/reqai_stack.py`: a fresh chain of n validators, the
  site's policy engine and fresh keys for one run.
- `agents/evaluation/e16_cosim.py`: one co-simulation run that takes both
  placements (needs the simulation environment of the full system).
- `agents/evaluation/e16_bft_authority.py`: the experiment (one host);
  `agents/evaluation/e16_cluster.py` with `scripts/oracle/e16_cluster.sh`:
  the same experiment with one cloud instance per node.
- `evidence/ws18/r2/`: the recorded runs. `e16-local/`, `e16-oracle/`, `e16x-local/` and `e16x-oracle/` hold
  per-run JSON (every decision with its reference verdict, outcome and
  latency) and `summary.json` per deployment; `e16-oracle/` also holds each
  run's chain record (which validators ran the fault build, proposals
  rejected per validator) and the instance setup. `e16_cosim/` is the
  co-simulation run, `e3/` the policy check for the site, `prefreeze/` the
  step logs of the check run before the build was tagged (step 06 is the
  test suite). `agents/evaluation/registry/E16.jsonl` holds the result rows.
  Rows labelled `adr0018` are the history of the earlier design (ADR 0018),
  and rows of an earlier build tag are history too; their run files are not
  part of this artifact.

## Where each result of the paper is

The system was frozen before any of these runs. Later runs changed only
the experiment harness (`e16_bft_authority.py`, `e16_cluster.py`), which
gained workloads and fault modes. The run records sit in two folders per
deployment.

- `e16-oracle/` and `e16-local/` hold 30 of the 33 cells of the grid.
- `e16x-oracle/` and `e16x-local/` hold the other three cells of the grid,
  the timing runs and the approval runs. The paper reports the grid and
  the timing runs. The approval runs are extra and are not in the paper.

Cell names give the placement, the number of validators n and the number
k of faulty components and their fault mode. `bft_decision` is
deadline-aware placement, `single_engine` single-engine placement and
`all_ledger` all-ledger placement. The cells `site_wrong_allow`,
`site_wrong_deny`, `site_silent` and `site_slow` have a faulty site policy
engine that allows everything, denies everything, does not answer, or
answers after 2 s. Each grid cell holds three runs (`run_*.json`, every
decision with its reference verdict, outcome and latency). The grid ran on
one host and on seven cloud hosts, with one validator on each cloud host.

- R2 covered AR-01 through AR-23. The original conformance study used
  `evidence/ws18/r2/conformance/requirements.md`. The current requirements include
  the corrections listed in the R3 record.
- RQ1, grid check (3000 inputs) and the 26 component tests:
  `evidence/ws18/r2/e3/e3_reqai_a4cf671.json`. The file also holds an
  outage test (50 of 50 escalated), which the paper does not report.
- RQ1, policy engine inside the ledger application (1500 inputs):
  `coordination/cometbft_daaisa/testdata/reqai_vectors.json` and its Go test.
- RQ1, start-time check refusals: `agents/core/test_reqai.py` and
  `agents/core/test_reflex.py` (tests that call `reqai.check_manifest`).
- RQ1, static check that no actuator binding maps a protection setting
  (AR-13): `agents/core/test_reqai.py`.
- RQ1, ledger audit of one run with the simulated feeder (15 of 15
  decisions on the ledger):
  `evidence/ws18/r2/e16_cosim/result.json`.
- RQ2 and RQ3, Table 2 (executed proposals and latency per group of cells):
  `evidence/ws18/r2/e16-oracle/summary.json` for 30 cells, and
  `evidence/ws18/r2/e16x-oracle/summary.json` for the deny-all, silent and
  slow site policy engine.
- RQ3, timing experiment (Section 5.2, reported in the text): the five
  cells ending in `_sitehost` in `e16x-oracle/`, one cell per condition.
  These runs used eight cloud hosts, with the signer, dispatch, policy
  engine and workload driver on a site host that runs no validator. Each
  cell holds two runs of 1,000 isolations, 2,000 per condition.
  - `*_isolations_sitehost`: the ledger idle.
  - `*_isolations_loaded_sitehost`: a second thread keeps a ledger-path
    proposal in flight. The `background` field of each run lists these
    proposals.
  - `*_site_passthrough_isolations_sitehost`: the fault proxy stands in
    front of a correct engine.
  - `jobs.json` lists the jobs of this cloud session.
- The result rows of every run are in `agents/evaluation/registry/E16.jsonl`
  (ids `R-E16-oracle-*` and `R-E16-local-*`, which carry the cell names).
- The test suite run before the build was frozen: `evidence/ws18/r2/prefreeze/`.
- Figures 1 and 2: `figures/make_figures.py` (matplotlib). `fig_model`
  draws Figure 1, the roles, components and artefacts of the site.
  `fig_paths` draws Figure 2, the enforcement process in BPMN. The script
  also draws three figures that are not in the paper (`fig_method`,
  `fig_misuse`, `fig_latency`). The latency values in `fig_latency` are the
  `R-E16-oracle-*-p99` rows of `agents/evaluation/registry/E16.jsonl`.
- Not in the paper, approval runs (36 reintegrations without approval, one
  faulty validator in each mode): the cells ending in `_polarity` in
  `e16x-oracle/` and `e16x-local/`.

## Conformance, placement and timing checks

These runs use the same frozen system. Only the harness was extended, with
`agents/evaluation/e16_conformance.py` and `agents/evaluation/host_sampler.py`.

- `evidence/ws18/r2/conformance/conformance.json`: 58 cases at the limits of
  the requirements, each run through the policy engine, signer, ledger and
  dispatch. `expected.json` holds the expected tier and verdict per case. A
  separate language-model session wrote it from the requirement text and the
  case inputs (`requirements.md`, `cases.json`) before the cases ran. It is
  not the work of a human second reader. `requirements.md` is the wording
  before 21 December 2026, so the results refer to that wording and not to
  the current `docs/reqai-authority-requirements.md`. The text settles 52
  cases, and 42 of them match. The `summary` field lists the ids of the ten
  cases that differ and of the six that the text does not settle.
- `evidence/ws18/r2/conformance/placement.json`: the placement rule at eight
  deadline values, and 14 site configurations at the start of the signer,
  dispatch and the action graph.
- `evidence/ws18/r2/e16r-oracle/`: three more timing runs of the condition
  with n = 4 and the ledger idle, each on five new cloud hosts.
  `timing.json` gives the percentiles of these runs and of the two earlier
  ones, per run and pooled. This condition was repeated because its two
  earlier runs differed most. `host_*.jsonl` records the load of the site
  host each second.
- The result rows have the ids `R-E16-table-*`, `R-E16-placement-*` and
  `R-E16-oracle-idle4-*` in `agents/evaluation/registry/E16.jsonl`.

## Running it on one host

    python3.11 -m venv venv && venv/bin/pip install requests==2.34.2 cryptography==49.0.0 pytest
    export DAAISA_OPA_BIN=/path/to/opa DAAISA_COMETBFT_BIN=/path/to/cometbft
    export DAAISA_COMETBFT_FAULTS_BIN=/path/to/cometbft-faults   # build.sh writes both binaries
    venv/bin/python scripts/reqai/linux_stack.py init
    export DAAISA_LEDGER_KEY_DIR=~/.daaisa/run/ledger
    # unit and integration tests of the enforcement path
    venv/bin/python scripts/reqai/linux_stack.py run --policy-file governance/reqai/reqai.rego -- \
        venv/bin/python -m pytest agents/core/test_reqai.py
    # policy against reference over 3000 inputs, fail-closed outage, test battery
    venv/bin/python scripts/reqai/linux_stack.py run --policy-file governance/reqai/reqai.rego -- \
        venv/bin/python -m agents.evaluation.e3_governance --site reqai-substation --quick --out e3.json
    # one E16 cell, then the whole grid (resumable) and its table
    venv/bin/python -m agents.evaluation.e16_bft_authority run --strategy bft_decision --n 4 --faulty 1 \
        --mode wrong_allow --decisions 48 --out out
    venv/bin/python -m agents.evaluation.e16_bft_authority grid --out out
    venv/bin/python -m agents.evaluation.e16_bft_authority summarize --out out

Every count in the results is observed: each decision's outcome at dispatch
is compared with the reference decision for the same input.
