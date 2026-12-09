# 0018. Ledger-path enforcement: a 2f+1 quorum of engine verdict records

## Status: superseded by 0019 on 2026-12-06 (PLAN.md WS18). The engine processes were removed; the ledger application computes the verdict. Kept as the record of the first design and of the local runs made on it (`evidence/ws18/e16-local`, stated build, never current)

## Context

WS18 states authority requirements per asset and action class
(`docs/reqai-authority-requirements.md`) and enforces each class where its
deadline allows. Fast classes (isolation, 16 ms) keep the local path of
ADR 0010 and ADR 0017: one policy engine per site decides, against a policy
version the policy authority signed and registered on the ledger. Slow
classes (reintegration, regulator tap commands, deadlines of 30 s and
more) can wait for BFT finality, measured at about 1.5 s on the WAN ledger
(registry row `R-E2-e2_consensus_in_loop_wan-p99`). For them the question is
who decides: on the local path a single compromised policy engine that
reports the correct version while returning a wrong verdict is the one
component an attacker needs.

The first design evaluated the policy inside the ledger app
(`daaisa_app.go`), so every validator recomputes a verdict in
ProcessProposal. Building that ledger app requires Docker and the Go module
proxy (`coordination/cometbft_daaisa/build.sh`); the host that built and
tested WS18 has neither, and the existing build
(`build/cometbft-0.38.12-daaisa-linux-arm64`) must stay the one the DSN
results were measured on.

## Decision

1. One verdict engine per validator host (`python -m agents.core.verdicts
   serve`), each with its own policy engine serving the site's policy file
   and its own ledger writer key. The genesis allowlist gives each engine
   the scope `decision.{site}.{self}.>`, so the ledger app of ADR 0016
   refuses a record under another engine's key and every key is
   write-once. The ledger app is unchanged.
2. An engine derives the policy input itself: the asset's tier from its own
   copy of the manifest (a request naming another manifest hash is
   refused), the command from the request. It commits one record
   `{decision_id, request_digest, verdict, tier, placement, policy_version,
   engine}` to `decision.<site>.<engine pubkey>.<decision_id>`.
3. The request digest is sha256 over site, decision id, node, action,
   normalized command and manifest hash. The signer, every engine and
   dispatch compute it from their own copies, so a record about one request
   cannot authorize another.
4. The signer asks every engine and waits until the ledger holds 2f+1
   records that agree on (verdict, policy version) for the request, or
   `reqai.verdict_timeout_s` passes; without a quorum the proposal
   escalates to a human. The quorum's verdict replaces the local engine's
   for ledger classes.
5. Dispatch does not take the signer's word. For a ledger class it reads
   the n records itself with `ledger.verified_query` (signature checked
   locally against the pinned chain id, writer checked against the engine
   list) and executes only with 2f+1 matching "allow" records for the
   digest it recomputes from the envelope, under the live, accepted policy
   version. It also refuses an envelope whose placement differs from the
   manifest's for its class, and every class with placement "none".
6. `reqai.strategy = "single_engine"` is the declared E16 baseline: the
   local engine decides every class and dispatch reads no quorum.

## Consequences

- With at most f faulty engines (n >= 3f+1), a wrong verdict reaches at
  most f matching records and the correct one reaches at least 2f+1. With
  f+1 silent or lying engines no quorum forms for either, the decision
  escalates, and nothing executes (safety over liveness).
- The ledger orders and stores the records and makes them tamper-evident,
  but the agreement on the verdict is the engines', not the validators'
  consensus logic. Validator faults are covered by E6 (crash at f and f+1,
  equivocation); E16 injects faults at the engines.
- A compromised signer cannot execute a ledger class: dispatch's own read
  finds no quorum (`test_reqai.py::test_dispatch_reads_the_ledger_itself`).
  A compromised dispatch service remains outside the model, as in ADR 0010.
- The threat confidence is the agent's claim, as on the local path
  (`agents/core/authority.py`, residual trust); the slow classes' rules do
  not read it.
- Evaluating the policy inside the ledger app remains possible later; it
  would remove the engine processes but needs a rebuilt ledger binary and
  new E6 runs on it.
