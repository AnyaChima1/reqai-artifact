# 0010. A single signed actuator: signer and dispatch services

## Status: accepted 2026-10-25 (PLAN.md WS2), implemented in agents/core

## Context

The harmonization audit (docs/harmonization-audit-2026-10.md, A2) found at
least seven ways to actuate that skipped part of the governance gate: the
co-simulation agent wrote an unsigned command file any same-user process
could write, the healing graph isolated with a hardcoded "allow", a
Load-671 restore and the console Reintegrate path bypassed verification,
`--no-govern` forced allow on the bench, and the existing Ed25519
signer/dispatch services had no production caller and trusted
caller-supplied policy inputs. Design principle DP2 (only authorized
actuation) was asserted, not enforced.

## Decision

Three processes, three capabilities:
- the agent (reflex and recovery graphs) detects and proposes; it holds no
  key and no actuator;
- the signer (agents/core/signer.py) holds the only signing key (generated
  in memory, never written), derives the policy inputs it can derive itself
  (criticality from the site manifest, the repeat flag from its own history
  of signed isolations, the plant time carried by every request), queries
  the governance client, and signs only an "allow" verdict, or "ungoverned"
  for a declared baseline strategy;
- the dispatch service (agents/core/dispatch.py) holds the only actuator
  binding and executes an envelope only after checking signature, manifest
  hash, verdict, the live policy version recomputed from the policy text
  (and, since round 3, signed and registered by the policy authority, ADR
  0017; since round 5 read by a watcher thread, not on the call), the
  approval on a reintegration, freshness and replay.

Reintegration additionally needs an operator approval token signed by a
separate approval authority (agents/core/approvals.py): the console in a
deployment, a scripted operator only on sites that declare
`authority.allow_scripted_operator`. Tokens are bound to node and incident,
time-limited, carry a not-before plant time, and are accepted once.

The policy carries a content-derived `policy_version` returned in the same
decision document as the verdict, so verdict and version come from one
snapshot of one replica; a replaced but unstamped policy fails closed.

Bindings: the co-simulation actuator relay (HELICS), the bench GOOSE
dispatcher (hil/dispatch_binding.py), and a recording binding for
tests and timing runs. agents/core/test_authority_static.py fails if any
other module publishes on an actuation topic or drives the GOOSE actuator.

## Consequences

- Every reported actuation passed through the same checks; red-team and
  separate-user tests (agents/core/test_authority.py, agents/core/privsep)
  are part of the test suite.
- Two local socket hops and one local policy query (the decision) sit on
  the reflex path; their cost is measured in E1 rather than assumed. The
  two policy-text fetches that round 3 added (the signer's module-set check
  on an allow and dispatch's per envelope, ADR 0017) moved on 2026-10-26 to
  a policy-state watcher thread in each process; the reflex path compares
  versions with the watcher's last verified state and the in-memory
  accepted set, and fails closed when that state is older than
  `governance.policy_watch_max_age_s` (ADR 0017, round 5 addendum).
  Note (2026-10-26, dsn-core-r12): a stale or unread state is now read
  once on the caller's thread first, and the decision fails closed only
  if that read fails; the watcher and the other background threads run
  off the isolated core, and the signer serves decision requests at
  SCHED_FIFO on that core and outcome reports and isolation-state lookups
  off it (ADR 0017, amendment of 2026-10-26).
- Residual trust, stated: the signer cannot recompute the anomaly score, so
  a compromised agent can still overstate confidence; it cannot change the
  tier, the repeat flag, the policy, the target, the approval, or reuse an
  envelope.
- Signer state across restarts: spent approval ids are written durably
  before an envelope is signed (dsn-core-r8), so a restart does not make a
  spent token usable again. The repeat-guard history and the plant-time
  watermark survive a restart within the same plant run (dsn-core-r9): the
  launcher passes a run id (`--run-id`; the Kubernetes operator uses the
  site name, the co-sim launchers the run folder), and a background thread
  snapshots both every `governance.state_snapshot_s` (default 0.1 s), so no
  fsync sits on the reflex path. SIGTERM writes a final snapshot. The
  residual is a SIGKILL, which loses at most one interval of guard updates;
  dispatch's freshness and replay checks still bound old requests. A
  different run id starts the guard empty, because plant time restarts with
  a new plant run; the agent cannot choose the run id.
- Plant time is the caller's claim, so the signer bounds what one bad value
  can do (security review of the r9 change). A plant time that is not a
  finite, non-negative number is refused. A plant time behind the node's
  watermark by less than `governance.repeat_guard_s` makes an isolation a
  repeat, which policy escalates to a human; it is never denied on a
  timestamp, since isolation is the fail-safe action, and a reintegration
  is refused. A plant time behind by more than the window resets that
  node's guard, recorded as `guard_reset` in the decision, because the
  stored state can no longer describe the plant (a new plant run or a
  poisoned value). Without this, one far-future value would block the
  node's automatic isolation for good, and durable state would carry the
  block across restarts. The reset gives a forging caller nothing it lacks:
  dating forward already skips the guard, which exists to stop a flapping
  detector, not a compromised agent.
- Round 3 (code review 2026-10-25, tag dsn-core-r10):
  - The signer changes its state (plant-time watermark, repeat-guard
    history, last isolation time) only after a request is signed. A refused
    request, such as a reintegration with a bad token, a deny, or an
    undeclared detector, moves nothing; it used to advance the watermark.
  - A new signed isolation invalidates every approval issued before it: the
    signer records the wall time of each node's last signed isolation
    (persisted with its state, across run ids) and refuses a token whose
    issued_at is earlier (`approval_predates_isolation`).
  - An isolation must name a detector id the manifest declares, and a
    forecaster detection must carry the manifest's model hash; omitting the
    identity is refused (`detector_id_missing`, `model_hash_missing`).
  - The approval public key is loaded only from a regular, non-symlink file
    owned by the signer's user or root and not writable by others, or
    pinned in the manifest (`authority.approval_pubkey`); the authority
    writes it atomically with mode 0644. A scripted operator's delay runs
    on the clock the manifest declares (`authority.approval_delay_clock`:
    wall seconds from issue, or plant seconds after the signer's own record
    of the isolation), never on the plant time the agent claims. The
    operator serves each connection on its own thread with a read timeout.
  - Dispatch rejects a reintegration without a signer-checked approval
    (`reintegration_without_approval`) unless started with
    `--accept-unapproved-reintegration`, the counterpart of the signer's
    declared `--no-approval-check` ablation. A binding that raises is
    recorded (`binding_error`, with the decision id) and answered; the
    envelope stays spent. The replay set is in memory, so dispatch refuses
    an envelope stamped before its own start (`signed_before_dispatch_start`;
    signer and dispatch share one host clock over the Unix socket), and it
    checks at start that `authority.max_envelope_age_s`,
    `authority.max_clock_skew_s` and its pruning interval leave no replay
    window.
  - Timeouts come from the manifest (`authority.client_timeout_s`,
    `governance.per_attempt_timeout_s`), and signer, dispatch and the
    reflex graph refuse to start when the client timeout does not exceed
    the signer's worst case (per-attempt timeout x (endpoints + 1)).
  - Every launcher in agents/core/services.py creates a signer identity
    key, starts the signer with `--identity-key` and pins the identity in
    dispatch (`--signer-identity-pubkey`, or DAAISA_SIGNER_IDENTITY_PUBKEY
    in the environment it returns for the HELICS relay), so dispatch never
    trusts a start key just because it found it in a file. The signer
    publishes its key atomically; dispatch waits for a key that parses.
  - These launchers run every service as the calling user. Process
    separation holds; user separation needs root and is exercised by
    agents/core/privsep, so a reported run is single-uid unless its record
    says it ran through that layout.
  - Policy integrity (authenticated OPA, the whole module set, signed and
    registered versions) is ADR 0017.
- Round 3, second code review (findings 1 to 4 and 8 to 11):
  - What a human approves (finding 1). A pending approval request is fixed
    once recorded (request_id, node, evidence summary, evidence_hash); a
    later request for the incident naming another node or other evidence is
    refused. approve and deny must name request_id, node_id and
    evidence_hash from the listing (CLI, console, reintegrate_cli); the
    token is issued once, under the authority's lock, and carries
    request_id, evidence_hash and decided_at.
  - Isolation invalidates approval on the human path (finding 2). The
    signer compares the token's decided_at (the moment of the decision, not
    of collection) with its own record of the node's last signed isolation
    (the envelope timestamp, signer clock), refusing unless decided_at >=
    isolation + `authority.approval_clock_skew_s` (declared; default 0 for
    one host), and refusing a decided_at more than the skew in its future.
    The operator drops an undelivered decision, and replaces a pending
    request, older than the node's last isolation, which it learns from the
    signer (`isolation_state` op) and from the request.
  - Approval delay on the plant clock (finding 3). Both the delay base and
    the request's plant time come from the agent there. The plant clock is
    refused at signer and approval-authority start-up unless the site
    permits a scripted operator; a wall-clock signer refuses a
    min_plant_delay_s token; on the plant clock a non-isolation request
    whose plant time runs ahead of the signer's record of the node's
    previous signed request by more than `governance.max_plant_rate` x the
    wall time since (+1 s) is refused (`plant_time_rate_exceeded`). Residual:
    within that rate a compromised agent still advances plant time as fast
    as the declared rate allows, so on the plant clock the delay holds only
    as well as the rate bound; only wall time binds a compromised agent,
    which is why deployment sites use it.
  - Signer race and executed state (finding 4). Each request holds its
    node's lock from the first read of guard state to the update. Guard
    state a signed envelope moves is provisional: dispatch reports each
    verified envelope's outcome to the signer, signed with dispatch's own
    Ed25519 report key (dispatch `--report-key-file`/`--report-pubkey-out`,
    signer `--dispatch-report-pubkey-file` or
    `authority.dispatch_report_pubkey`). "Not executed" (a binding error, a
    binding that did not apply, a rejection of a fresh, unseen envelope
    after its signature check, whose cycle id dispatch then spends) restores
    the node's previous values unless a later request moved them; an
    unauthenticated report is refused and moves nothing. With no report, or
    no configured report key, the state stays (treated as executed): a lost
    report errs towards a repeat and an invalidated approval, never the
    other way. This is a rollback of provisional state rather than state
    applied only on confirmation; it was chosen so a lost or forged report
    can never weaken the guard.
  - Dispatch requires a signer-checked approval for a reintegration under
    either verdict, including "ungoverned", unless started with
    `--accept-unapproved-reintegration` (finding 8).
  - Peer credentials (finding 9). The signer and dispatch sockets check the
    peer uid (SO_PEERCRED, getpeereid) against `authority.agent_uids`,
    `dispatch_uids`, `signer_uids`, `operator_uids` (uids, user names or
    "self"); outcome reports only from dispatch uids. With none declared
    there is no uid check and the service says so at start. Where uids
    are declared and a peer's uid cannot be read (no platform support, or
    the call fails), the connection is refused (round 4, 2026-10-26: it
    used to be let through with a warning).
  - Client replies (round 4, 2026-10-26). `authority.dispatch()` reports
    success only for `"ok": true`; a reply that is not a dict, or whose
    `ok` is missing or not a boolean, is `ok: false` with
    `outcome_unknown`, so the runner reads the effect back instead of
    assuming either outcome. `authority.authorize()` raises
    AuthorityUnavailable (the caller escalates) for a reply that is not a
    decision with a verdict, and drops the envelope unless the verdict is
    a signed one that the envelope itself carries. Tests:
    agents/core/test_authority.py
    `test_unreadable_peer_uid_is_refused_when_uids_are_declared`,
    `test_malformed_replies_never_read_as_success`.
  - The signer reloads the approval public key when its file changes, with
    the same checks (O_NOFOLLOW, fstat, mode, the pinned key) and the owner
    seen at first load; a file failing them leaves no key, so reintegration
    is refused rather than signed under a stale or swapped key
    (finding 10). Protected files (approval key, signer state and identity
    key, gossip key and trust file) are opened with O_NOFOLLOW and checked
    on the open descriptor.
  - The recovery commit point holds a per-node lock with a timeout instead
    of one global lock across the signer and dispatch round trip
    (finding 11; agents/healing/reintegration_commit.py).
- Amendment 2026-10-28 (after dsn-core-r15, untagged): the dispatcher race
  is closed. On r15 the signer's check that a restoration postdates the
  node's last isolation applied only when it signed, so a restoration
  signed just before a new isolation still executed after that isolation
  if it reached dispatch within `authority.max_envelope_age_s` (reproduced
  by a test; stated as a limitation in the DSN 2027 paper). Dispatch now
  records, per actuation target (the binding's `target_key`, since several
  node ids can drive one switch; a failing mapping refuses the
  reintegration), the signing time of the last isolation that reached its
  binding, before the binding call and under its short state lock, and
  refuses a reintegration signed at or before it
  (`superseded_by_isolation`, reported to the signer as not executed). The
  reintegration is checked on arrival and again by the binding itself,
  under the binding's own write lock immediately before the write (the
  `precheck` argument of `apply`, on the recording, HELICS relay, GOOSE and
  Kubernetes ack bindings). An isolation's write takes the same lock, so no
  isolation lands between the final check and the write, and the isolation
  path waits only for that lock, as it already did. A binding without
  `precheck` gets a per-target dispatcher lock taken by both actions
  instead. The record is in memory; after a restart, envelopes signed
  before the start are already refused. Two earlier versions were replaced
  after security reviews of their commits: b3da46b keyed on the node id and
  held a lock across the whole reintegration binding call (an isolation
  could wait for the command guard); 86df78b re-applied an overlapping
  isolation after the reintegration, which left a short restored window and
  could drift from the commanded state if the re-apply failed or a newer
  restoration followed. Tests: agents/core/test_authority.py
  (`test_dispatch_race_restoration_signed_before_isolation_is_refused`,
  `test_restoration_signed_after_isolation_executes`,
  `test_isolation_during_restoration_binding_call_wins_without_waiting`,
  `test_binding_without_precheck_serializes_per_target`,
  `test_isolation_supersedes_by_actuation_target`; the four race tests fail
  on r15's dispatcher), plus the relay and GOOSE binding prechecks in
  simulation/network_harness/test_actuator_relay_state.py and
  hil/test_bench_core.py. r15 results and the paper are unchanged;
  runs on this commit are not r15 results.
- Revisit if a deployment needs the signer and dispatch on separate hosts
  (the transport is a Unix socket today, which the start-time replay rule
  relies on for one shared clock).
