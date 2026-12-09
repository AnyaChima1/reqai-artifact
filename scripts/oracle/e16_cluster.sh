#!/bin/bash
# E16 on Oracle (PLAN.md WS18): 7 Ampere A1 instances through cluster.sh,
# which refuses a dirty system-under-test tree, launches, runs E16 and
# terminates every instance, writing teardown.txt (rule R8). Run from the
# repo root on the machine with the OCI CLI and oracle_keys/:
#   scripts/oracle/e16_cluster.sh [--sizes 4,7] [--runs 3] [--decisions 100] [--cells a,b]
set -euo pipefail
COMMIT=$(git rev-parse --short HEAD)
OUT=results/ws18/e16/oracle-$COMMIT
exec scripts/oracle/cluster.sh 7 "$OUT" agents/.venv/bin/python -m agents.evaluation.e16_cluster "$@"
