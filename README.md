# Artifact: Deadline-Aware Placement of Authority Requirements for Autonomous Agents in Cyber-Physical Systems

This package holds the code, the requirement set and the raw results behind
the paper's evaluation. It runs on Linux (arm64 or amd64) with Python 3.11,
OPA 1.18.1 and the CometBFT v0.38.12 build of the ledger app in
`coordination/cometbft_daaisa/` (build it with `build.sh`, which needs Docker).

## What is where

- `docs/reqai-authority-requirements.md`: the 23 requirements of the paper, AR-01 to AR-23
  (AR-24 states the baselines of the experiment design).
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
- `evidence/ws18/r2/`: the recorded runs. `e16-local/` and `e16-oracle/` hold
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

Cell names in `evidence/ws18/r2/` give the placement, the number of
validators n and the number k of faulty components and their fault mode:
`bft_decision` is deadline-aware placement, `single_engine` single-engine
placement and `all_ledger` all-ledger placement; `site_wrong_allow` is the
cell with an allow-all site policy engine. Each cell holds three runs
(`run_*.json`, every decision with its reference verdict, outcome and
latency). The paper's latency values come from `e16-oracle/` (seven cloud
hosts); `e16-local/` is the same grid on one host.

- Table 3 (the 23 requirements, their sources and checks):
  `docs/reqai-authority-requirements.md`.
- RQ1, grid check (3000 inputs), outage (50 of 50 escalated) and the 26
  component tests: `evidence/ws18/r2/e3/e3_reqai_a4cf671.json`.
- RQ1, policy engine inside the ledger application (1500 inputs):
  `coordination/cometbft_daaisa/testdata/reqai_vectors.json` and its Go test.
- RQ1, start-time check refusals: `agents/core/test_reqai.py` and
  `agents/core/test_reflex.py` (tests that call `reqai.check_manifest`).
- RQ1, run with the simulated feeder (15 decisions on the ledger):
  `evidence/ws18/r2/e16_cosim/result.json`.
- RQ2 and RQ3, Table 4 (executed proposals and latency per cell):
  `evidence/ws18/r2/e16-oracle/summary.json`, and the result rows in
  `agents/evaluation/registry/E16.jsonl` (ids `R-E16-oracle-*`).
- The test suite run before the build was frozen: `evidence/ws18/r2/prefreeze/`.
- The figures: `figures/make_figures.py` (matplotlib; the latency values in it are the
  `R-E16-oracle-*-p99` rows of `agents/evaluation/registry/E16.jsonl`).

## Supplementary runs

These runs came after the reported grid, on the same build. Only the
experiment harness changed: `e16_bft_authority.py` and `e16_cluster.py`
gained the workloads and fault modes below. The cell names carry a suffix,
and the rows of the original grid are unchanged.

- `evidence/ws18/r2/e16x-oracle/` has 8 cloud hosts. In the cells ending in
  `_sitehost`, the site (signer, dispatch, policy engine and workload
  driver) runs on a host with no validator.
  - `*_isolations_sitehost`: 2 runs of 1,000 allowed isolations each, at
    n = 4 and n = 7, with the ledger idle.
  - `*_isolations_loaded_sitehost`: the same, with a second thread sending
    ledger-path proposals throughout the run. The `background` field of
    each run lists these proposals.
  - `bft_decision_n4_k0_site_passthrough_isolations_sitehost`: the fault
    proxy passes every request through to a correct engine, which measures
    the overhead of the proxy.
  - `site_wrong_deny`, `site_silent`, `site_slow`: the site policy engine
    denies everything, does not answer, or answers after 2 s. These cells
    use the standard workload and the hosting layout of the original grid.
  - `*_polarity`: 36 reintegrations without operator approval, with one
    faulty validator in each of the four fault modes.
- `evidence/ws18/r2/e16x-local/` holds the fault-mode and polarity cells
  run on one host.
- `jobs.json` in `e16x-oracle/` lists the jobs of the cloud session.
- The result rows are in `agents/evaluation/registry/E16.jsonl`. Their ids
  carry the suffixed cell names.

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
