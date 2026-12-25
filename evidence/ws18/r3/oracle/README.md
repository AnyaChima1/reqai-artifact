# R3 Oracle results

The Frankfurt campaign ran from 00:14:02 to 00:57:14 UTC on 25 December 2026.
The experiment used the local reqai-core-r3 tag in the full repository
(cfaff5289e86d64b7d107f603fdff9bc033333fd). The corresponding review artifact
tag points to 4967415. The evidence commits follow those tags.

## Timing

We measured 1,000 normal isolation proposals per run at a nominal 50 ms interval.
The site had its own host. We used the same ledger binary hashes, policy engine
version and configured network delay as R2. The main cluster supplied two runs
per condition. Three further runs each used a fresh cluster for four idle validators.
Within each batch, runs shared hosts and used fresh chains.

| Condition | Runs | R3 p99 per run (ms) | R3 pooled p99 (ms) | R2 pooled p99 (ms) | R3 over 16 ms |
|---|---:|---|---:|---:|---:|
| 4 validators, idle | 5 | 10.615, 9.744, 8.760, 8.943, 8.836 | 9.526 | 11.261 | 1/5,000 |
| 4 validators, loaded | 2 | 10.436, 10.406 | 10.436 | 10.006 | 0/2,000 |
| 7 validators, idle | 2 | 10.069, 9.791 | 9.826 | 9.521 | 0/2,000 |
| 7 validators, loaded | 2 | 11.142, 11.530 | 11.364 | 10.629 | 0/2,000 |
| 4 validators, site proxy | 2 | 13.732, 14.189 | 14.053 | 14.045 | 5/2,000 |

All 13 R3 runs met the 16 ms p99 requirement. Six of 13,000 individual
executions exceeded 16 ms. The maximum was 21.917 ms. Each loaded run recorded
a ledger request in flight for all 1,000 foreground decisions. The four loaded
runs executed 104 background requests, excluded from the foreground counts.

R2 met the same percentile criterion in 12 of 13 runs. Its four-validator idle
run 1 reached 19.769 ms. Keep that result visible. Separate deployments and
shared hosts within batches limit causal comparisons between revisions.
The data support an observed percentile claim for these workloads. They
cannot establish a hard deadline or attribute changes in latency to the fixes.

## Missing approvals

Four runs each submitted 36 reintegration requests without approval. One
validator out of four used wrong_allow, wrong_deny, silent or slow mode.
The signer denied 144 of 144 requests for missing approval before the ledger
step. None executed. This checks approval enforcement. The broader validator
fault grid remains R2 evidence.

## Reproduction and cleanup

Run from the repository root with Python 3 and assertions enabled.

    python3 evidence/ws18/r3/oracle/check_r3_oracle.py evidence/ws18

The checker compares each R3 job with the corresponding R2 inputs, verifies
version and chain metadata, and recomputes percentiles from decision records.
It uses the project convention of indexing sorted values at round(0.99 × (n − 1)).
The comparison file lists the runs. Host samples accompany the three fresh runs.
The export omits credentials, temporary paths to key directories and RPC addresses.

Oracle reported 28 terminated instances and zero active instances in the
compartment after teardown. Eight hosts served the main batch, and three
successful repeats used five each. An SSH reset during the first repeat setup
required five replacement hosts. The failed setup produced no measurements.
The cleanup record includes hashes of the instance identifiers for all five launches
of clusters, including the failed setup.
