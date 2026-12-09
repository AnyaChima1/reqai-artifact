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
