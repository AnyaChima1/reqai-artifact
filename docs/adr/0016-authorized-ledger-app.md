# ADR 0016: An authorized ledger application: signed, scoped, write-once writes and no validator transactions

## Status

Accepted 2026-10-25 (PLAN.md round 3, part B). Amends ADR 0015: the audit
ledger no longer runs the kvstore example app. Amended 2026-10-25 after a
review of this ADR's own code (key squatting, whole-keyspace scopes,
envelope malleability, reader trust, an unpinned build): see "Amendment:
identity-bound scopes" below. Amended 2026-10-26 twice: quorum and
verified reads (round-4 review), and readers verify against a pinned chain
id (post-r10 security review, in dsn-core-r11 and later). The consensus engine and
version (CometBFT v0.38.12, ADR 0009) and ADR 0015's evidence fixes are
unchanged.

## Context

The round 3 code review found that the ledger application accepted any
transaction from anyone who could reach a node's RPC:

- `kvstore` treats `val=<type>!<pubkey>!<power>` as a validator update.
  `CheckTx` checks only the format and `FinalizeBlock` applies it, so any
  client could add a validator, change a power, or remove one, which
  breaks the f < n/3 assumption every E6 result rests on.
- Any key could be written again, so an audit record, a model or policy
  registration, or a federated-learning update could be replaced after it
  was committed. Readers query by key and see only the latest value.
- Writes carried no writer identity. Audit batches were unsigned, and the
  ledger could not tell a site's audit sink from any other client.

Signatures inside some values (model and policy authorities, federated
learning participants) protect those records' content, but not the key
space: an unauthorized write could still occupy or overwrite the key.

## Decision

The ledger runs a DAAISA ABCI application compiled into CometBFT
v0.38.12, selected with `--proxy_app=daaisa` (persistent, in the node's
data directory) or `daaisa_memory` (in memory, rebuilt by block replay).
Sources: `coordination/cometbft_daaisa/daaisa_app.go` (package `kvstore`, so
it reuses kvstore's validator bookkeeping and key layout),
`patch_proxy.py` (registers the two names in the proxy client creator and
refuses to apply if upstream differs), `apply.sh`, `build.sh`,
`deploy/scale/Dockerfile.cometbft`.

Rules, applied identically in `CheckTx`, `PrepareProposal`,
`ProcessProposal` and `FinalizeBlock`:

1. **No validator transactions.** Any transaction starting with `val=` is
   refused (code 7). The validator set comes from genesis. It changes only
   by evidence punishment (ADR 0015's deduplicated, non-panicking loop,
   kept) or by a coordinated chain upgrade with a new genesis, which is an
   operator procedure outside the ledger, recorded in the PLAN.md change log.
2. **Signed writes.** A transaction is a JSON envelope
   `{"key", "value", "writer_pubkey", "sig"}`, optionally with
   `"authority_pubkey", "authority_sig"`, and nothing else, in its canonical
   encoding: sorted keys, no whitespace, no escapes, no bytes after the
   object (code 2 otherwise; the app re-encodes the decoded envelope and
   compares bytes, so one write has exactly one transaction). `sig` is
   Ed25519 over
   `"DAAISA-LEDGER-WRITE-v1" || u32be(len) chain_id || u32be(len) key || u32be(len) value`.
   `authority_sig`, when present, is the record authority's Ed25519
   signature over
   `"DAAISA-LEDGER-AUTHORITY-v1" || chain_id || key || value || writer_pubkey`
   (each length-prefixed); it names the writer, so a co-signature copied
   from the mempool is useless to another writer. The chain id prevents
   replaying a write onto another chain. A bad signature is code 4.
3. **Allowlisted writers with identity-bound scopes.** `writer_pubkey`
   must be on the allowlist (code 3), and the key must match one of that
   writer's scope patterns (code 9). Patterns are dot-separated: `*` is one
   segment, `abc*` one segment starting with `abc`, a final `>` one or more
   segments, and three identity tokens, each a whole segment: `{self}` (the
   writer's public key, hex), `{site}` (the site the allowlist entry
   declares) and `{authority}` (the public key of an authority whose
   co-signature on this write verified). The allowlist parser refuses a
   scope whose first segment is `*`, `>` or a token (the whole key space:
   `*`, `*.*`, `*.>`), a first-segment prefix shorter than three characters
   or covering `audit`, `model` or `policy`, and any audit, model or policy
   scope that does not bind its identity segment: `audit.{site}.…` (or
   `{self}`, or the declared site literally), `model.{authority}.…` or
   `model.{self}.…`, `policy.{authority}.…`, `policy.revoked.{authority}.…`
   (or `{self}`). A pubkey listed twice in any letter case is refused.
   Keys starting with `_` are reserved (code 8). Keys match
   `[A-Za-z0-9][A-Za-z0-9._-]{0,255}`.
4. **Write-once keys.** A key that is committed, or written earlier in the
   same block, is refused (codes 6 and 10). `PrepareProposal` drops such
   transactions; `ProcessProposal` rejects a block holding any transaction
   that breaks a rule, so a byzantine proposer cannot get one committed;
   `FinalizeBlock` checks again and returns the code without changing state.
5. **Queries unchanged.** `abci_query` with the key returns the stored
   value, the same base64 JSON string kvstore stored, so existing readers
   work. The signer's provenance (`writer`, `writer_pubkey`, `sig`,
   `height`, and `site`, `authority_pubkey`, `authority_sig` when present)
   is stored under `_w.<key>`; path `/daaisa/allowlist` returns the
   allowlist. A reader can re-verify a signature locally
   (`agents/core/ledger.py verify_provenance`, which requires the set of
   trusted writer keys) instead of trusting the node.
6. **App hash.** A running SHA-256 over the previous hash, the height and
   each transaction's result code and hash, seeded at `InitChain` with the
   chain id and the allowlist. Nodes that disagree on the allowlist or on
   any result diverge at the first block instead of silently.

The allowlist (`{"version": 1, "writers": [{"name", "pubkey", "site"?, "scopes"}]}`)
is read once, at `InitChain`, from genesis `app_state.daaisa_ledger`, else
from the file named by `DAAISA_LEDGER_ALLOWLIST` (single-node development
only), else it is empty and every write is refused. It is then stored in
the app's database, so a restart does not depend on the file. Changing
writers means a new chain (development: reset the dev chain; deployment:
the coordinated upgrade of rule 1). Multi-node clusters must use genesis,
so that every validator has the same list.

Writer keys and roles (agents/core/ledger.py). `ledger.commit()` keeps its
signature and signs every write with the key of a role picked from the
key's first segment (`audit`, `model`, `policy`, `fl` (also `req12fed*`),
`decoy`, otherwise `default`; `role=` or `writer=` override it). Key files
hold the hex Ed25519 seed, mode 0600, owned by the process user; they are
never created by `commit()`. A retry of a write that did commit (the first
attempt timed out at the client) returns success, so the audit sink does
not dead-letter a record that is on the ledger. Development scopes:

| Role | Scope |
|---|---|
| audit writer of site S (entry declares site S) | `audit.{site}.>` |
| model writer | `model.{authority}.*` (records the model authority co-signed) |
| policy writer | `policy.{authority}.*`, `policy.revoked.{authority}.*` |
| FL participant of site S | `fl.*.*.S`, `fl.*.*.aggregate.S`, `fl.*.*.snapshot.S`, `req12fed*` |
| decoy forwarder of site S | `decoy.S.>` |
| bench (E6) | `e6.>`, `bench.>` |

`ledger.default_scopes(role, site)` and `ledger.role_entry(name, pubkey,
role, site)` produce these entries.

Alternatives considered: patching kvstore further (its tx format, query
path and validator transaction handling are interleaved; a separate file
with its own tests is easier to review and keeps kvstore available for
reproducing upstream results); signing inside values only (does not
protect the key space or the validator set); an on-chain allowlist update
transaction under k-of-m governance signatures (more code in the trusted
app; deferred until a deployment needs writer changes without a new
chain).

## Consequences

- Every in-repo writer signs through `agents/core/ledger.py`: the audit
  sink (unchanged code; the audit role's key signs single records and
  batches), the model registry and policy hub (role by key prefix),
  federated learning (per-participant `fl` writers), the decoy forwarder
  (the decoy process itself has no ledger access), E6 (bench writer) and
  E15b (one audit writer per agent, all in the genesis allowlist).
- Audit records are namespaced by site (amendment below): a site's audit
  writer may write `audit.<its site>.…` only. The provenance record also
  names the writer key, and readers check it.
- Write-once changes behaviour for callers that wrote one key twice: a
  second registration of the same model digest or policy version with a
  different value is refused (code 6). Tests that register fixed digests
  pass once per chain unless they use fresh keys.
- The compose ledger is a new chain (volume `cometbft_daaisa_data`): blocks
  of the old kvstore chain hold unsigned writes and would not replay. Its
  allowlist is `build/dev-ledger/allowlist.json` from
  `scripts/dev_ledger_keys.py` (ENVIRONMENT.md, ledger section).
- `coordination/cometbft_local/testnet.py` defaults to this build and app
  (it used to default to the upstream image); consensus-only experiments run
  with an empty allowlist.
- E6 gains an `authz` step on the cluster (validator, unsigned, forged,
  unlisted, overwrite and out-of-scope transactions refused with their
  codes, a valid write committed and verified, validator set unchanged);
  rows are recorded only if every check passes. Finality, crash, halt,
  equivocation and safety steps are unchanged; their rows name the app.
- The coordination evaluation tooling in `coordination/cometbft_finality_eval/`
  writes unsigned kvstore transactions and keeps running against
  `persistent_kvstore` clusters; it cannot write to a DAAISA ledger.
- Revisit when upgrading CometBFT: `patch_proxy.py` and the package-level
  reuse of kvstore internals refuse or fail to build if upstream changes.

## Amendment: identity-bound scopes (2026-10-25)

A review of the first version found that the decision above did not hold
in five places. Each is fixed in code and tested
(`coordination/cometbft_daaisa/daaisa_app_test.go`,
`agents/core/test_ledger_app.py`, `test_audit.py`, `test_policy_hub.py`,
`test_policy_integrity.py`).

1. Key squatting. Scopes were per role (`audit.>`, `model.>`, `policy.>`),
   so any writer of a role could write first at a key another writer
   needed: an audit record id seen in the mempool, a policy registration
   `policy.<authority>.<version>`, or the revocation
   `policy.revoked.<authority>.<version>`, which made that version
   unrevocable. Fixed by the identity tokens and the authority
   co-signature (rules 2 and 3): audit keys are
   `audit.<site>.<kind>.<id>` under `audit.{site}.>`, and a policy or
   model key can only be written with its authority's co-signature.
   Readers also check `_w.<key>`: a key held by another writer or authority
   (possible only on a chain created with an unbound allowlist) is reported
   as squatted (`LedgerSquatted` on commit, `registration_key_squatted`,
   `revocation_key_squatted`, the audit reconcile's `squatted` list) and
   never trusted. A revocation key held by anyone else makes the version
   not accepted (fail closed).
2. Whole-keyspace scopes. `*`, `*.*` and `*.>` parsed, and `*.>` matched
   `model.digest.abc`. The parser now refuses a wildcard or token as the
   first segment, and unbound audit, model and policy scopes. The duplicate
   pubkey check now lowercases, as the lookup does.
3. Envelope malleability. Trailing whitespace or a closing `}` or `]`
   after a valid envelope was accepted (the decoder's `More()` reports
   false for those), and any JSON encoding of the same fields was a
   different transaction. The app now requires the
   canonical encoding (rule 2). `authz_probe` (E6 step `authz`) checks it
   (`trailing_bytes`, code 2).
4. Reader trust. `verify_provenance` without trusted keys proved only that
   some key signed. It now requires the trusted writer keys. Absence
   checks are the weak point: one RPC node can hide a record. The policy
   registry reads every configured endpoint and concludes "not revoked"
   only when a majority answered (`ledger.quorum_answers`); a signed
   revocation on any node revokes. With one configured endpoint the reader
   relies on that node, which is the development and single-site case. The
   federated-learning snapshot height (`agents/federation/decentralized.py`
   `snapshot_views`) is read from one endpoint and relies on that node for
   which views exist; the views themselves are signed by the participants.
5. Client robustness. The chain id cache is dropped and the write retried
   once on a signature refusal (a reset dev chain has a new id). Key files
   are opened with `O_NOFOLLOW` and checked with `fstat` on the open
   descriptor. Responses are capped at 8 MiB.
6. Pinned build. `build.sh` and `deploy/scale/Dockerfile.cometbft` fetch
   CometBFT by the commit v0.38.12 points to
   (`9722b6dfa1d0da3c3d4f73c1c779479971959d94`) and use
   `golang:1.22.6-bookworm` by index digest
   (`sha256:d31e093e3aeaee68ccee6c4c96e554ef0f192ea37ae684d91b206bec17377f19`);
   the runtime image `debian:bookworm-slim` is pinned the same way.

Consequences of the amendment: every chain created before it has an
unbound allowlist and must be recreated (development: reset the dev chain
after `scripts/dev_ledger_keys.py`; E6 and E15b create their chains per
run). Every allowlist builder must declare the site for an audit writer
(`ledger.role_entry`, or `allowlist_entry(..., site=...)`); one using
`audit.>`, `model.>` or `policy.>` is refused at InitChain. Readers of
audit keys use the new key format (`agents.core.audit.ledger_key`).

## Amendment 2026-10-26: quorum reads and verified reads (round-4 review)

Finding. `quorum_answers` required a majority of the configured endpoints,
but it counted endpoints, not nodes: an address listed twice (or two
spellings of it) answered twice, so with three entries naming two nodes,
one reachable node made the quorum for "not revoked" alone (the policy hub
test asserted exactly that). An endpoint serving another chain also
counted. Separately, audit reconciliation trusted the node it queried for
who wrote a record.

Decision.
- `endpoints()` keeps each address once (scheme and host in lower case,
  default port explicit, no trailing slash).
- `quorum_answers()` asks each endpoint for its status first. One answer
  per node id (a node that reports none is identified by its address), and
  only answers from the chain most answering endpoints serve, count; the
  rest go to `errors` (`quorum_answers_detail()` also returns them as
  `excluded`, so a reader may still act on an answer that proves itself by
  signature, such as a signed revocation, never on one that claims an
  absence). The quorum stays a majority of the configured endpoints; an
  unreachable endpoint is no answer, never agreement. A tie between chains
  cannot reach that majority.
- `verified_query(rpc, key, trusted)` reads value and provenance from one
  endpoint and checks locally that a trusted writer's signature covers the
  stored value: (value, None), or (None, "absent" | "squatted" |
  "unverified" | "malformed"). The audit reconciliation uses it (ADR 0012).

Consequences. A quorum read costs one extra status call per endpoint; it
runs only off the reflex path (the accepted-set refresher, reconcile).
With two endpoints both must answer to conclude an absence. Tests:
agents/core/test_ledger_app.py `test_quorum_counts_each_node_once`,
`test_verified_query_checks_the_signature_locally`.

## Amendment 2026-10-26: readers verify against a pinned chain id (post-r10 security review)

Finding. `verified_query()` and `verify_provenance()` checked a write's
signature against the chain id that the queried node reported in its
status. The signed envelope covers the chain id (Decision, the canonical
envelope encoding), so a node could serve a record that a trusted writer
signed for another chain (a reset development chain, a test chain whose
allowlist lists the same key), report that chain's id, and the record
verified.

Decision. Readers check signatures against `ledger.expected_chain_id()`,
never against the id a node reports. The pin comes, in order, from env
`DAAISA_LEDGER_CHAIN_ID`, the manifest's `ledger.chain_id`, or the file
`<key dir>/chain_id` (0600, owner only) that scripts/dev_ledger_keys.py
writes from `--chain-id`, the chain's genesis file (`--genesis`) or the
running node (`--chain-rpc`, default the site's
`governance.policy_ledger_rpc`). A recorded id is replaced only with
`--repin`. Without a pin nothing verifies (`chain_unpinned`).
`verified_query()` reads only from an endpoint that reports the pinned id
(`chain_mismatch` when none does); `verify_provenance()` needs every
endpoint that answers to report it. Writes still sign for the id the node
reports, and the app refuses a write signed for another chain.

Consequences.
- A development chain reset needs `scripts/dev_ledger_keys.py --repin`
  once the new node is up, before verified reads (audit reconciliation,
  E15b provenance) succeed again.
- Every harness that runs its own chain pins that chain's id: the E2 WAN
  run pins the E6 cluster's id on node 0 (scripts/oracle/e1_remote.sh
  `e2wan`), and the Kubernetes operator sets a fixed id per site
  (deploy/k8s/site_operator.py `ledger_chain_id`, passed as
  `DAAISA_LEDGER_CHAIN_ID`). The harness smoke found the E6 and E15b
  readers using the local development pin against their own testnets
  (PLAN.md change log, 2026-10-26, harness breaks).
- `quorum_answers()` still decides which answers count by the chain that
  most answering endpoints serve, not by the pin; a reader that verifies
  signatures on those answers applies the pin there.
- The full text of this change is in ADR 0017, "Round 5 addendum: the
  ledger chain id is pinned". Tests: agents/core/test_ledger_app.py
  `test_verified_reads_use_the_pinned_chain_id`,
  `test_chain_pin_file_must_be_private`,
  `test_chain_id_cache_invalidated_on_signature_error`.
