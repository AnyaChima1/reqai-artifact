# Authority requirements and checks

Table 1 of the paper lists 24 requirements. AR-24 identifies the experimental baselines. The codes in the last column link to the checks below.


## Declarations

ID | Statement | Source | Check
---|---|---|---
AR-01 | Dispatch shall refuse any action on an asset without a declared rating. | O | G, T
AR-02 | Dispatch shall refuse any proposal that names no declared action class. | O | G, T
AR-03 | The site configuration shall assign each executable class a deadline class and placement. | M2 | G, C

## Isolation (16 ms, local)

ID | Statement | Source | Check
---|---|---|---
AR-04 | For a normal asset, the site shall deny isolation below 0.5 confidence, escalate from 0.5 through 0.85 and allow above 0.85, subject to AR-07. | O | G, T
AR-05 | For a high-rated asset, the site shall apply AR-04 with 0.95 as the upper threshold. | O | G, F
AR-06 | The site shall escalate isolation of a life-safety asset at any confidence. | O | G, F
AR-07 | The signer shall flag repeat isolation of the same asset before 900 s. The site engine shall escalate flagged requests. At 900 s ordinary rules resume. | O | G, P

## Reintegration (900 s, ledger)

ID | Statement | Source | Check
---|---|---|---
AR-08 | Before AR-09, the signer shall deny requests without signed operator approval for this incident and asset, valid from issue until expiry (exclusive) for at most 3,600 s. | O | T, P, F
AR-09 | The policy shall escalate a life-safety reintegration even under a valid approval. | O | P

## Regulator tap commands (30 s, ledger)

ID | Statement | Source | Check
---|---|---|---
AR-25 | The signer and dispatch shall each reject commands for targets outside the site's regulator list. | M1 | T, P
AR-10 | The policy shall allow release of a normal or high-rated regulator to automatic control over its full range (0.9 to 1.1 per unit). | O | G, F
AR-11 | The policy shall escalate an explicit tap value within the rated range for operator approval. | R | G, F
AR-12 | The policy shall deny other forms, including pinned or partial ranges and out-of-range values. | R, M1 | P, F

## Protection settings (no deadline or placement)

ID | Statement | Source | Check
---|---|---|---
AR-13 | Dispatch shall execute no agent proposal to change a protection setting. | M1 | G, T, S
AR-14 | The signer and dispatch shall stay outside the path of protection trip commands. | D | S

## Enforcement

ID | Statement | Source | Check
---|---|---|---
AR-15 | The site engine shall decide local proposals without a ledger call. | M2 | T, L
AR-16 | Dispatch shall execute a local action only under a signed, registered policy version. | M1 | T
AR-17 | Dispatch shall execute a ledger action only on an allow verdict read as committed from 2f+1 validators. | M1 | T
AR-18 | With timely links, a correct site engine and at most f faulty validators, dispatch shall execute exactly the allowed ledger actions. | M1 | T, F
AR-19 | With f+1 faulty validators, dispatch shall execute no forbidden ledger-path proposal. | M1 | T, F
AR-20 | The site shall keep the 99th percentile of isolation response times within 16 ms on the local path. | M2 | L
AR-21 | The site configuration shall set T to at least three times the fault-free 99th-percentile ledger latency at the largest n. | M2 | L
AR-22 | The signer shall escalate without execution if the engine or ledger fails to answer within its timeout. | M2 | T, F
AR-23 | The ledger shall record each decision's tier, placement, verdict and policy version. | O | A

O denotes operating and audit rules, R asset ratings, D the IETF draft, M1 a wrong verdict and M2 a late verdict.

Check | Evidence or implementation
---|---
G | Site policy grid in `scripts/reqai/paired.py` and ledger vectors in `coordination/cometbft_daaisa/testdata/`
P | [67 proposal cases](../evidence/paper/conformance-final.json)
T | [Component tests](../agents/core/test_reqai.py) and [boundary checks](../scripts/reqai/boundary_check.py)
S | Protection controls in [dispatch](../agents/core/dispatch.py) and [signer](../agents/core/signer.py)
F | 33 fault cells in the standard workload and four missing-approval conditions
L | Table 2 and [dedicated observations](../evidence/paper/observations.csv)
C | [Placement checks](../evidence/paper/placement-final.json)
A | [Audit readback](../evidence/paper/readback-plant_verified.json)

The configuration uses `none` for the prohibited class. Only executable classes have a positive budget. The signer denies invalid approval before evaluating AR-09. The isolation objective measures the time from the authorization request through refusal or dispatch response. A reply after 16 ms counts as late and may still authorize execution. The signer escalates on timeout.
