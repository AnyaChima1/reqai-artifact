# 0019. Ledger-path enforcement: the ledger application computes the verdict

## Status: accepted 2026-12-06 (PLAN.md WS18); supersedes 0018. Implemented in coordination/cometbft_daaisa/daaisa_decide.go, agents/core/decisions.py, agents/core/signer.py, agents/core/dispatch.py and agents/graph.py

## Context

WS18 states authority requirements per asset and action class
(`docs/reqai-authority-requirements.md`) and enforces each class where its
deadline allows. Fast classes (isolation, 16 ms) keep the local path of
ADR 0010 and ADR 0017. Slow classes (reintegration, regulator tap commands,
deadlines of 30 s and more) can wait for BFT finality.

ADR 0018 placed the slow classes' verdict in n separate engine processes,
each committing a signed record, with dispatch counting 2f+1 matching
records. It was chosen because the host that first built WS18 could not
rebuild the ledger binary. That design leaves the agreement on the verdict
outside consensus: the validators order and store the records, and a
second set of n keys and processes decides. The WS18 plan asks for the
other design, policy evaluation inside the ledger application, and the
ledger binary can now be built (linux-arm64 through Docker, darwin-arm64
natively, `coordination/cometbft_daaisa/build.sh`).

## Decision

1. **Request.** For a ledger-placed class the signer writes one signed
   transaction (an ordinary ADR 0016 write by the site's `decide` writer) to
   `decide.<site>.<decision_id>`. Its value is the canonical JSON request:
   action, command, decision id, manifest hash, node id, policy version,
   site, threat confidence.
2. **Verdict.** The proposer evaluates the site's policy on the request
   with the OPA Go library and places the verdict transaction directly
   after the request. Every validator recomputes the verdict in
   ProcessProposal and rejects a block whose request has no verdict, a
   verdict that differs byte for byte from its own, or a verdict with no
   request. FinalizeBlock recomputes it and stores the record under the
   write-once key `decision.<site>.<decision_id>`. No writer can submit a
   verdict: CheckTx refuses it and the namespace is reserved.
3. **Determinism.** Builtins whose result depends on the clock, the
   network, randomness or the host are removed from the compiler's
   capabilities, so a policy that uses one does not load. The validators
   take the asset's tier from their own table, never from the request.
4. **Configuration.** The policy text, its version, the manifest hash, the
   asset tiers and the classes decided on the ledger are fixed at InitChain
   (genesis `app_state.daaisa_decisions`, built by
   `agents/core/decisions.py::genesis_config`). A request naming another
   manifest hash or policy version is refused. A change of policy or
   manifest for a site therefore needs a new chain or a later governance
   transaction; WS18 uses a fresh chain per run.
5. **Scope.** A decision is bound to its site by the key, by the writer's
   scope (`decide.<site>.>`) and by the site named inside the request. One
   chain can serve several sites; a site without an entry in the decision
   configuration gets no ledger decisions.
6. **Signer.** `decisions.decide` submits the request and waits up to
   `reqai.verdict_timeout_s` (15 s; 4 s until `reqai-core-r1`) for the
   committed record. Without one the proposal escalates with reason
   `no_ledger_quorum`. The wait covers the rounds f faulty proposers can
   spoil at the default consensus timeouts; with 4 s for the validator
   reads it must fit inside `timing.ledger_min_deadline_ms`
   (`reqai.check_manifest`). The signer gives up the node's lock for the
   wait, so an isolation of the same node (the local path, Invariant 1) is
   not queued behind it; a verdict that arrives after the node's guard
   state moved (an isolation, or another request signed for the node)
   escalates (`isolated_during_ledger_wait`,
   `node_state_changed_during_ledger_wait`).
   A committed record counts only when the request 2f+1 validators hold
   under the decision id is byte for byte the one the signer built
   (`decisions.request_problem`). The record does not carry the confidence
   the policy was evaluated on, so a decision id asked before with other
   values cannot lend its verdict to a later request.
7. **Dispatch.** Dispatch does not take the signer's word. For a ledger
   class it calls `decisions.read_committed`, which reads the record from
   every validator endpoint the manifest names and accepts it only when
   2f+1 distinct validators on the pinned chain id return the same bytes.
   It executes only when that record is "allow" for the request it
   recomputes from the envelope (node, action, normalized command, manifest
   hash) under the live, accepted policy version. It refuses an envelope
   whose placement differs from the manifest's for its class and every
   class with placement "none".
8. **Routing.** `agents/graph.py::route` sends a class to the local or the
   ledger path from the manifest's placement. A manifest that places the
   reflex class (`isolate_node`) on the ledger is refused when the graph is
   built, unless the strategy is the declared ablation `all_ledger`
   (Invariant 1, `test_reflex.py`).
9. **Strategies** (`reqai.strategy`, part of the manifest hash):
   `bft_decision` as above; `single_engine`, the declared baseline, where
   the site's one policy engine decides every class; `all_ledger`, the
   placement ablation, where every class with a placement is decided on the
   ledger, the 16 ms class included.
10. **Regulator command at the plant.** An executed `set_regulator_tap`
    reaches the feeder through the actuator relay: the command is held
    durably and published once in the next plant step (release to automatic
    control as MinTap 0.9 and MaxTap 1.1, an explicit value as the tap).
    After that step the regulator's own controller is the authority again.
    A modeled plant fault on the regulator is not overridden. An action
    class the relay has no binding for is refused there
    (`unsupported_action`) instead of being treated as a release.

## Consequences

- A committed record is the verdict of at least 2f+1 validators. With at
  most f faulty validators (n >= 3f+1) a wrong verdict cannot commit: a
  faulty proposer's block is rejected by the correct validators, and a
  faulty voter cannot outvote them. With f+1 faulty validators no block
  commits, the signer times out, the decision escalates and nothing
  executes (safety over liveness).
- The engine processes, their keys and the per-engine allowlist scopes of
  ADR 0018 are removed (`agents/core/verdicts.py` is deleted). Faults for
  E16 are injected at the validators through a separate build
  (`coordination/cometbft_byzantine/daaisa_decide_faults.go`, selected by
  `DAAISA_VERDICT_FAULT`), which is never the reported binary.
- The ledger application embeds OPA v0.70.0 as a Go library; the site's
  sidecar is OPA v1.18.1. Both are held to the independent Python
  reference (`agents/core/reqai.py`): the ledger application's Go test
  evaluates 1500 vectors written from the reference
  (`scripts/reqai/ledger_vectors.py`, kept current by `test_reqai.py`) and
  must agree on every one, and E3's REQAI grid compares the sidecar with
  the same reference.
- The ledger application has no view of the site's recent actions, so it
  evaluates with `recent_repeat` false. The slow classes' rules do not read
  it. Under `all_ledger` the isolation rule's repeat guard is therefore not
  applied; the E16 workload spaces plant times beyond the guard window so
  no decision is a repeat, and the ablation is not offered as a deployment
  option.
- Consensus timeouts are the CometBFT testnet defaults. E16 reports the
  ledger-path latency it measures under them; AR-21 compares
  `timing.ledger_min_deadline_ms` with that measurement.
- Correction, 2026-12-06 (`reqai-core-r2`). On `reqai-core-r1` the wait was
  4 s. A commit that follows a faulty proposer's round takes about 4.4 to
  4.8 s at those timeouts, so with 1 to f faulty validators some allowed
  actions escalated instead of executing (on Oracle, 4 to 26 of 114 in 9 of
  the 12 such cells); no unauthorized action executed. The wait is 15 s
  and the ledger threshold 20000 ms from r2. The same review found that
  the signer held the node's lock through the wait; that is removed as
  item 6 states.
- The ledger covers the classes placed on it. A site policy engine that
  answers allow to everything still gets the local class signed (E16 cell
  `bft_decision_n4_k0_site_wrong_allow`); the protection of that path is
  the signed, registered policy version of ADR 0017, not the validators.
- A compromised signer cannot execute a ledger class: it can only submit a
  request, and the validators compute the verdict. A compromised dispatch
  service remains outside the model, as in ADR 0010.
- The threat confidence is the agent's claim, as on the local path. The
  slow classes' rules do not read it.
- The ledger binary changes (new files under
  `coordination/cometbft_daaisa`), so the DSN results stay on the binary
  built at `dsn-core-r15` and E16 rows are reportable only on the WS18
  freeze tag (`EXPERIMENT_REPORTING_TAGS` in
  `agents/evaluation/registry.py`). The ledger application's behaviour for
  a chain without a decision configuration is unchanged
  (`daaisa_app_test.go`).
- Deviation from the WS18 sheet's naming, kept: the REQAI policy is package
  `grid.governance` in `governance/reqai/reqai.rego`, so the version,
  signing and registration rules of ADR 0017 apply to it unchanged.
