# 0017. Policy integrity: authenticated OPA, the whole module set, signed and registered versions

## Status: accepted 2026-10-25 (PLAN.md change log, Round 3), implemented in agents/core; amended 2026-10-25 (key squatting, revocation, staleness, OPA restart, install restore, caps); amended 2026-10-26 (disputed revocation records judged by the quorum); amended 2026-10-26 (integrity reads moved off the reflex path by a policy-state watcher; pinned ledger chain id); amended 2026-10-26 (stale watcher state read once on the caller's thread; background threads off the isolated core; signer placement per request)

## Context

ADR 0010 made the dispatch service recompute the policy version from the
live policy text, so a replaced policy that was not restamped failed
closed. The round-3 code review showed that this protected against
mistakes, not against an attacker:

- the OPA REST API was unauthenticated, so any local process could PUT a
  policy (docker-compose.yml started OPA with no authentication flags);
- the version is a public content hash and `stamp_policy` is a public
  function, so a replacement that is stamped passes the version check;
- dispatch hashed only the first module of package `grid.governance` that
  `/v1/policies` returned, in no fixed order, so a second module in the
  package could add `allow` rules while the stamped module, and the
  version dispatch compared, stayed unchanged;
- the policy hub (signed bundles, ledger registration) existed but nothing
  consumed it; its installer wrote to a module id that need not match the
  boot module, `sync_once` could raise, and rollback protection lived only
  in the caller's memory.

## Decision

1. Authenticated OPA. The sidecar runs with `--authentication=token
   --authorization=basic` and the system policy
   `governance/system/authz.rego`. A reader token may only POST
   `/v1/data/grid/governance` and GET `/v1/policies`; the writer token, held
   by the policy installer, may do everything; anyone may GET `/health`.
   The authz policy compares sha256 hashes from a data file outside the
   repository, so the file reveals no token. Tokens are 0600 files that the
   manifest declares (`governance.read_token_file`, `write_token_file`);
   `python -m agents.core.governance opa-tokens` creates them and the hash
   file docker-compose mounts. The governance client and dispatch read
   with the reader token.
2. The whole module set. The live version is computed over every module
   that can contribute rules to `data.grid.governance`: the package itself,
   any parent package (Rego rule-head references let `package grid` define
   `governance.allow`) and any child package. One module gives its content
   hash, so the stamped repository file keeps its version. More than one
   module makes the version unavailable (`multiple_policy_modules`) unless
   the manifest lists exactly those module ids (`governance.policy_modules`),
   in which case the version is a hash over the sorted (id, content hash)
   pairs. Dispatch rejects an allow without a live version; the signer's
   governance client escalates an allow whose decision version differs from
   the live set's (`policy_set_mismatch`).
3. Signed and registered versions. The policy authority signs a
   registration record per version and commits it to the ledger at
   `policy.<authority pubkey>.<version>`; a signed revocation record at
   `policy.revoked.<authority pubkey>.<version>` withdraws it. Keys name
   the authority. The authority also co-signs each ledger write, and the
   policy writer's scopes are `policy.{authority}.*` and
   `policy.revoked.{authority}.*` (ADR 0016, amendment), so the ledger app
   refuses a write at an authority's key that the authority did not sign:
   a write by anyone else cannot occupy or replace the authority's record
   on the write-once ledger, and in particular cannot pre-empt its
   revocation. A reader verifies the authority's signature on the record
   and checks that the key's provenance names the authority; a key held by
   anyone else (only possible on a chain created with an unbound
   allowlist) is reported (`registration_key_squatted`,
   `revocation_key_squatted`) and the version is not accepted: any record
   at the revocation key that is not a valid revocation by the authority
   withdraws acceptance (fail closed) when a majority of the configured
   endpoints shows it (round 4 addendum below; fewer raise an alert). Dispatch keeps an `AcceptedVersions`
   set: a background thread looks up the registration and revocation of
   every tracked version (the live version first) every
   `governance.accepted_refresh_s`, and once at start-up; `handle()` only
   reads the set. An allow whose live version is not accepted is rejected
   (`policy_version_not_accepted`, with the reason: unregistered, revoked,
   squatted, not yet verified, stale, authority unconfigured). A revoked
   version leaves the set at the first refresh after the ledger shows the
   revocation. While the ledger is unreachable the set keeps what it last
   learned for `governance.accepted_max_stale_s` (default 60 s), then
   rejects (`policy_acceptance_stale`). With several ledger endpoints
   configured, "not revoked" needs a majority of them to answer; a signed
   revocation shown by any one revokes.
4. The policy hub sidecar is wired in. `python -m agents.core.policy_hub
   serve|sync --site S` runs the peer server and the sync loop against the
   local OPA with the writer token. The installer writes over the module id
   that currently implements the package (refusing when several do),
   always checks the live version afterwards (for a declared module set,
   the set version with the new text in place), and restores the module
   that was live before when the PUT or the check fails; `sync_once`
   reports every failure in its result instead of raising. The installed
   bundle and its issued_at are persisted
   (`governance.policy_sync_state_file`, 0600). The issued_at is the
   rollback floor (a restart cannot be rolled back to an older registered
   bundle); "already current" is decided by the live OPA state, not the
   state file, so after an OPA restart, which loads the boot policy, the
   next sync installs the newer bundle again, from the state file if no
   peer is reachable. Bundles and peer requests are capped (bundle 1 MiB,
   policy text 512 KiB, negative or oversized Content-Length refused, at
   most 32 stored bundles and 64 tracked versions).
5. Development and test sites. A site with `governance.policy_bootstrap =
   true` holds a local authority key (`governance.policy_authority_key_file`,
   0600, in the private runtime directory), and the launchers
   (`agents.core.services`, the dispatch service, `policy_hub bootstrap`)
   sign and register the repository policy at start-up if it is not
   registered. A deployment site sets `policy_bootstrap = false` and pins
   `governance.policy_authority_pubkey`; until that key is set, dispatch
   rejects every allow.
6. Mid-confidence anomalies escalate. Between the detector cutoff (0.5)
   and a tier's allow bar the policy used to deny silently, so a detected
   anomaly that was not auto-isolated reached nobody. The policy now
   escalates isolate requests with 0.5 <= confidence <= 0.85 (normal) and
   0.5 <= confidence <= 0.95 (high). The repository policy was restamped.

## Consequences

- An attacker who can reach OPA without the writer token cannot change
  policy. One who holds the writer token, or runs as the policy installer's
  user, can install any text, but dispatch executes nothing under it unless
  the policy authority signed and registered that version. The root of
  trust is the authority's key, kept off the site in a deployment.
- On a single-uid development host every process can read every token
  file and the development authority key; the protection there is against
  other users and against mistakes. Separate users are exercised by
  agents/core/privsep, which signs the policy as root, pins the authority's
  public key and gives each service its own 0600 copy of the reader token.
- The reflex path gained one local OPA call on an allow (the signer's
  module-set check); dispatch already made the equivalent call. No ledger
  call sits on the reflex path: the accepted set is refreshed by a thread.
  E1 measured the cost; the round 5 addendum below moves both module-set
  reads off the reflex path.
- A version registered while the ledger is unreachable is not accepted
  until the ledger answers; a revocation takes effect at the next refresh
  after the ledger is reachable. A site that loses the ledger keeps
  executing under the versions it accepted before for at most
  `governance.accepted_max_stale_s`; after that every allow is rejected
  until the ledger answers again. This trades automatic isolation during a
  ledger outage for a bound on how long a revoked version can stay in
  force; a deployment sets the bound.
- The first allow after a policy change can find the new version not yet
  verified and be rejected (`policy_version_not_yet_verified`). The miss
  wakes the refresher (at most once every 50 ms), so the agent's next
  decision, about one ledger read later, is accepted; the reason is
  retryable and `AcceptedVersions.retry_after_s()` gives the delay. The
  refresher also reads the live version every refresh interval, so a
  change is usually verified before the first allow under it. The lookup
  never runs on the dispatch call.
- Harnesses that replace the policy (E3's swap race) must use the writer
  token, and an envelope executes only under a version that is registered.
  Tests that replace policy run against a throwaway OPA container
  (agents/core/conftest.py `opa_sandbox`), never against the shared one.
- The Kubernetes OPA sidecar (deploy/k8s) needs the same flags, the authz
  module and the token data mounted from a Secret.
- Revisit if a deployment distributes policy as OPA bundles: OPA's bundle
  signing then replaces part of point 4, and the module-set rule still
  applies to what the bundle loads.

## Round 3 addendum: the OPA side of the verdict-version race (finding 5)

Context. The governance client read the verdict in one request
(POST /v1/data/grid/governance) and recomputed the live module set from a
second (GET /v1/policies); dispatch made a third. A holder of the writer
token could install a module that grants `allow`, let one decision run
under it, and remove it before the module-set read, so both reads agreed
with the registered version while the decision had not.

Decision. A second policy source, `governance.policy_source =
"signed_bundle"` (default `"opa_api"`, the REST path above):
- OPA loads the policy only as a bundle it verifies at start-up with
  `--bundle --verification-key <pem> --verification-key-id daaisa_policy
  --signing-alg ES256`. The bundle holds the stamped policy and
  `governance/system/authz.rego`, roots `grid` and `system/authz`, and a
  `.manifest` revision equal to the policy version.
  `python -m agents.core.governance bundle-key` creates a development
  signing key (ECDSA P-256, 0600) and its public PEM;
  `python -m agents.core.governance bundle` builds and signs the bundle
  (`build_signed_bundle`, the `.signatures.json` format of `opa build
  --signing-alg ES256`). OPA's bundle signing supports RSA, ECDSA and HMAC,
  not Ed25519, so this key is separate from the authority's Ed25519
  registration key; a deployment keeps both off the site.
- Nothing writes policy while OPA runs: OPA refuses writes under bundle
  roots, and in this mode the authorization policy refuses every write for
  every token (the writer token reads only). The token hashes reach it
  through the environment (`authz-data/authz.env`, written by
  `opa-tokens`; hashes only), since OPA in bundle mode loads no other data
  file.
- No `--watch`. On a throwaway OPA 1.18.1 container, a bundle replaced on
  disk under `--watch` with one policy file altered (signature unchanged)
  was activated without a signature check, and the decision changed; the
  same file at start-up was refused with `digest mismatch`. A policy update
  is therefore a new signed bundle and an OPA restart.
- The policy exposes `bundle_revisions`, the revision of every loaded
  bundle read from `data.system.bundles` in the same evaluation as the
  verdict. In signed-bundle mode the governance client escalates an allow
  unless `bundle_revisions == [policy_version]`
  (`bundle_revision_mismatch`), and skips the second request. Dispatch
  still checks the envelope's version against the live set and the
  accepted (registered, not revoked) versions. The repository policy was
  restamped for the new rule.
- docker-compose.yml gains `opa-signed` (profile `signed-policy`, same
  port as `opa`).

Consequences.
- In signed-bundle mode verdict and version come from one snapshot of a
  policy that only the bundle signing key can change, and only across a
  restart. The REST path keeps its residual: a writer-token holder can win
  the race described above; dispatch still executes only registered
  versions.
- The policy hub's installer (PUT with the writer token) and the E3 swap
  harness work only on the REST path. In signed-bundle mode the hub would
  publish a signed bundle file and restart OPA, or serve bundles to OPA's
  bundle plugin, whose downloads OPA verifies; that is not built here.
- The Kubernetes sidecar needs the same flags, the bundle and verification
  key from a Secret or ConfigMap, the hash environment, and no `--watch`.
  As built (deploy/k8s/site_operator.py, 2026-10-25) the pod stays on the
  REST path (`opa_api`). OPA runs with token authentication and the authz
  module, and boots with the image's own policy.rego and authz.rego, copied
  by the init container, which are the files dispatch signs and registers.
  The policy hub sidecar (`policy-sync`, `policy_hub serve`) is the only
  container holding the writer token; it verifies the authority's signature
  and the ledger registration before it installs a newer bundle from a
  peer, and it never signs or registers (it runs with policy_bootstrap off
  and the authority's public key only). Signed-bundle mode is not used in
  the pod for two reasons. `governance.policy_source` and the peer uids
  come only from the site manifest, which the pod takes from the image and
  pins by hash, and the shared cosim-ieee13 manifest serves the REST-mode
  compose stack, so a pod-only setting needs a Kubernetes site manifest or
  an environment override in agents/core. And the policy hub has no
  bundle-publishing mode yet. Clients in REST mode against a bundle OPA
  would still work (the module-set read sees one grid.governance module),
  so switching later needs those two pieces and the OPA arguments above,
  not a change to the pod's volume layout.
- Tests: agents/core/test_policy_integrity.py starts a throwaway
  signed-bundle OPA (revision in the decision, writes refused for reader
  and writer, the client's check, a tampered bundle refused at start).

## Round 4 addendum (2026-10-26): one node cannot deny a version

Finding. `registration_status` returned on the first node whose
revocation key held anything that was not empty: a record held by another
writer (`revocation_key_squatted`) or one that did not verify
(`revocation_record_invalid`) withdrew acceptance on that one node's word.
A single byzantine ledger node, or a reachable endpoint that answers with
garbage, could therefore deny every policy version, and with it every
"allow" at dispatch.

Decision.
- A revocation that the authority signed for this version revokes when
  any endpoint shows it, including one that does not count toward the
  quorum (a duplicate node or another chain): a node cannot forge one.
- Any other record at the revocation key is a disputed answer. It raises
  an alert (stderr, `policy_hub.dispute_alerts`, and the
  `policy_ledger_dispute` event) and is judged by the quorum: when a
  majority of the configured endpoints shows such a record, the chain
  holds it, the authority's own revocation is blocked, and the version is
  not accepted (fail closed, as before). When fewer do, the version is
  judged on the other answers.
- "Not revoked" needs a majority of the configured endpoints (one answer
  per node, ADR 0016 round-4 amendment) to show an empty revocation key.
  Without it the result is `ledger_unreachable: ...`: nothing is learned,
  and an earlier acceptance lapses after `governance.accepted_max_stale_s`.

Consequences. With three endpoints one lying node changes nothing. With
two, one lying node prevents a new acceptance (no majority either way)
and an earlier one lapses at the staleness bound. With one endpoint the
reader relies on that node, as before. Tests:
agents/core/test_policy_hub.py `test_one_byzantine_node_cannot_deny_a_version`,
`test_node_on_another_chain_does_not_count`,
`test_accepted_set_survives_one_lying_node`, `test_quorum_read_of_revocation`.



## Round 5 addendum (2026-10-26): integrity reads off the reflex path

Context. E1 on three Oracle Ampere instances after round 3: the governed
decision p50 rose from about 6 ms (dsn-core-r9) to about 9 ms, and the
share of decisions over the 16 ms budget from 0 to 3 in 1573 to between
0.4 % and 6 %. The verdict stage went from 2.8 to 5.1 ms and the dispatch
stage gained 0.6 ms. Each allow made the decision request and a GET
/v1/policies in the signer's governance client (point 2), and dispatch
made another GET /v1/policies per envelope. That is integrity work on the
16 ms path, against Invariant 1's rule that the reflex path blocks on
nothing but the local policy check.

Decision.
- One OPA request per decision. The decision document already carries the
  version the policy declares (`policy_version`, a rule whose value is the
  stamp `stamp_policy` computes over the text), from the same evaluation
  as the verdict. In signed-bundle mode the client keeps comparing
  `bundle_revisions` from that document; nothing else changes there.
- A policy-state watcher (`governance.PolicyStateWatcher`) runs on its own
  thread in each process that checks a version: the signer's governance
  client (one shared watcher per replica set and token in a process) and
  dispatch (its own). Every `governance.policy_watch_interval_s` (default
  0.05 s) it reads GET /v1/policies from each replica, takes every module
  related to `grid.governance` (point 2), requires one module unless the
  manifest declares the list, recomputes the version over the live texts,
  requires it to equal the stamp the text declares, and publishes an
  immutable `PolicyState` (version, ok, reason, observed_at, the monotonic
  time the read was sent). A response body seen before reuses the earlier
  result without parsing, so most reads cost the thread one hash.
- Signer. An allow escalates unless the decision's declared version
  equals the watcher's verified version for the replica that answered,
  that state is at most `governance.policy_watch_max_age_s` old (default
  0.5 s; a stale or never-read state escalates,
  `policy_set_mismatch: policy_state_stale` or `policy_state_unverified`;
  since dsn-core-r12 the state is first read once on the caller's thread,
  see the amendment of 2026-10-26 below),
  and the version is accepted by an `AcceptedVersions` set
  (`policy_version_not_accepted: <reason>`), refreshed by its own thread
  as in point 3 (`policy_hub.shared_accepted_versions`). The signer used
  not to check acceptance; dispatch still does.
- Dispatch. An allow is rejected unless the envelope's version equals the
  live version the watcher verified (fresh within the max age) and is
  accepted. The reasons are unchanged (`policy_version_unavailable` with
  the watcher's reason as detail, `policy_version_mismatch`,
  `policy_version_not_accepted`). `handle()` makes no OPA request;
  agents/core/test_authority_static.py fails if it or `_live_version`
  references the OPA session or the module-set read.

Consequences.
- Residual, REST path. A holder of the writer token who installs a module
  that grants `allow` and removes it before the watcher's next read can
  have decisions made under it, since the decision then still declares the
  registered version and the watcher never sees the extra module. A change
  that stays is seen at the first read that starts after it: within one
  watch interval plus one read (about 52 ms at the defaults on a local
  OPA), and decisions escalate from then on. If reads stop or slow, the
  last state expires after the max age, so the window can never exceed
  `policy_watch_max_age_s` (0.5 s). The round 3 path had the same residual
  with a window of one request; the watcher widens it to the interval.
  Dispatch still executes only registered, unrevoked versions, so the
  attacker gains decisions under a registered version's declared stamp,
  not a new version. Signed-bundle mode has no such window: OPA refuses
  every write and the revision comes with the verdict.
- After a legitimate policy change (the hub's install, an OPA restart),
  allows escalate, and envelopes signed just before are rejected, until
  both watchers have read the new set: one interval plus one read.
- Local E1 on the development Mac (Docker Desktop OPA, dev loop only,
  relative comparison, not reported; 500 samples, 403 allowed): allowed
  decision p50 14.9 ms to 7.1 ms, p99 20.5 ms to 9.5 ms, over 16 ms 89 of
  403 to 0 of 403. Stage increments (p50): verdict 8.1 ms to 4.4 ms,
  dispatch 6.3 ms to 2.5 ms. On the same host one decision request costs
  about 2.1 ms and one GET /v1/policies about 3.1 ms; in process,
  `decide()` on an allow takes 1.69 ms against 1.67 ms for an escalate, so
  the version and acceptance checks add about 0.02 ms. The reported
  numbers come from E1 on Oracle Ampere at the next tag.
- The E3 swap race keeps its reasons and its positive control: dispatch's
  watcher and the signer's read at different times, so an envelope signed
  under one version still meets a dispatch that has read the other.
- Tests: agents/core/test_policy_integrity.py
  `test_one_opa_call_per_decision_and_none_per_envelope`,
  `test_stale_or_unread_watcher_escalates_and_rejects`,
  `test_swapped_module_set_seen_within_the_watch_interval`,
  `test_decision_version_must_equal_the_watched_version`,
  `test_watcher_settings_are_checked`; the earlier module-set tests wait
  for two watcher reads after each change; the signed-bundle client test
  asserts that no watcher is built in that mode.

## Round 5 addendum (2026-10-26): the ledger chain id is pinned

Finding (post-r10 security review). `ledger.verified_query` and
`ledger.verify_provenance` checked a write's signature against the chain
id that the queried node reported in its status. A node could therefore
serve a record that a trusted writer signed for another chain (a reset
development chain, a test chain that lists the same key) and report that
chain's id, and the record verified.

Decision. Readers check signatures against `ledger.expected_chain_id()`:
env `DAAISA_LEDGER_CHAIN_ID`, else the manifest's `ledger.chain_id`, else
the id recorded next to the writer keys (`<key dir>/chain_id`, 0600,
owner only), which scripts/dev_ledger_keys.py writes from `--chain-id`,
the chain's genesis file (`--genesis`, for a host that runs `cometbft
init` first, as scripts/oracle/e1_remote.sh does) or the running node, and
replaces only with `--repin`. Without a pin nothing verifies
(`chain_unpinned`). `verified_query` reads only from an endpoint that
reports the pinned id and skips the others (`chain_mismatch` when none
does); `verify_provenance`, whose reads fail over, needs every endpoint
that answers to report it. A node that reports the pinned id but serves a
record signed for another chain fails the signature check
(`unverified`). Writes still sign for the id the node reports; the ledger
app refuses a write for another chain.

Consequences. A chain reset needs `dev_ledger_keys.py --repin` before
verified reads (audit reconciliation, E15b provenance) succeed again.
Tests: agents/core/test_ledger_app.py
`test_verified_reads_use_the_pinned_chain_id`,
`test_chain_pin_file_must_be_private`,
`test_chain_id_cache_invalidated_on_signature_error` (a reset chain
verifies only once re-pinned).

## Amendment (2026-10-26): watcher placement and the stale-state read (dsn-core-r12)

Context. The PLAN.md change log row "Findings on dsn-core-r11" records
three effects of the round 5 watcher on the real-time apparatus (E1 on
three Oracle Ampere instances, results/e1_multi/dsn-core-r11, then
prechecks on one instance and on a development isolcpus instance with
py-spy).

- In isolated_backtoback_ledgeron nearly every decision escalated on all
  three instances. The reflex, signer and dispatch run SCHED_FIFO on the
  isolated core. On Linux a thread inherits its creator's affinity and
  scheduling policy, so each process's policy-state watcher thread ran
  pinned to that core, competed with the back-to-back reflex loop, aged
  past `governance.policy_watch_max_age_s`, and decisions failed closed.
- With the watcher moved off the core, its reads could still age past the
  0.5 s bound on a loaded 2-core host. A polling thread cannot hold that
  bound by itself on such a host.
- The signer served dispatch's outcome reports at SCHED_FIFO on the
  isolated core while an authorize waited on OPA, which shares that core
  at SCHED_OTHER. This priority inversion stalled the signer for 4 s at a
  time.

Decision.
- Background threads leave the isolated core. Every background thread in
  the core (the policy-state watcher, the event writer, dispatch's report
  loop, the signer's snapshot loop, the accepted-version refresh) starts
  through `agents/core/realtime.py` `background_thread()`, which calls
  `to_housekeeping()` before the thread's work: it drops SCHED_FIFO or
  SCHED_RR to SCHED_OTHER and, when the thread is confined to isolated
  cores, moves it to the housekeeping cores (online cores not in
  isolcpus).
- A stale or unread state is read once, not escalated at once.
  `PolicyStateWatcher.check()` reads a replica whose state was never read
  or is older than `policy_watch_max_age_s` once on the caller's thread,
  with its own HTTP session. The read is serialized by a lock, and a caller
  that waited for the lock and then finds a fresh state does not read
  again. A state is never replaced by an earlier read. The decision fails
  closed (`policy_state_stale`, `policy_state_unverified`, or the read's
  reason) only when that read fails too. The freshness bound is unchanged,
  and the watcher thread keeps polling every
  `governance.policy_watch_interval_s`. A stalled watcher now costs one
  synchronous GET /v1/policies on the decision path instead of an
  escalation. The residual window of the round 5 addendum is unchanged:
  it is still bounded by `policy_watch_max_age_s`.
- The signer places itself per request. Its connection handler serves
  decision requests at SCHED_FIFO on the isolated core and the ops in
  `signer.OFF_PATH_OPS` (`dispatch_report`, `isolation_state`) on the
  housekeeping cores at SCHED_OTHER, switching only when the op class
  changes.
- The audit workers stay with the reflex process, on its isolated core on
  the real-time apparatus. On the loaded housekeeping core they committed
  only part of the records and the flush timed out; with the reflex every
  record committed, at a higher reflex p99 (agents/core/audit.py `_start`
  and the PLAN.md row give the counts). A complete audit is preferred; the
  cost appears in the E1 rows. ADR 0012 has a note.
- Audit reconciliation retries a ledger read that raised (an RPC timeout
  under load) up to `RECONCILE_READ_ATTEMPTS` (3) times before it counts
  the record unverified (agents/core/audit.py).

Consequences.
- On the real-time apparatus only decision work runs at SCHED_FIFO on the
  isolated core, plus the audit workers, which keep the reflex process's
  placement.
- The decision path can now include one GET /v1/policies when the watcher
  is behind. That is a local OPA call, so Invariant 1 still holds (the
  reflex path blocks on nothing but the local policy check).
- On a host without isolcpus, or off Linux, `to_housekeeping()` leaves the
  thread where it is (macOS has no `sched_setaffinity`).
- E1 samples record `verdict_reason`, so an escalating condition shows
  why. The r11 E1 rows are recorded as history; E1 on dsn-core-r12 is
  pending.
- Tests: agents/core/test_realtime.py (thread placement, the signer's
  per-op placement), agents/core/test_policy_integrity.py
  `test_stale_or_unread_watcher_reads_once_then_fails_closed` (replaces
  `test_stale_or_unread_watcher_escalates_and_rejects` named in the round 5
  addendum).
