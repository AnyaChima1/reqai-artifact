# Sourced by the Oracle launchers (e1_ampere.sh, e1_ab.sh, cluster.sh): the
# provenance gate for a remote run (PLAN.md rule R2, round 3).
#
#   sut_guard <outdir>    refuses (returns 1) when the working tree has
#                         uncommitted or untracked files under the system-under-
#                         test paths (agents/evaluation/registry.py SUT_PATHS).
#                         With ALLOW_DIRTY=1 it continues, writes <outdir>/DIRTY
#                         (the changed files and a hash of the diff) and every
#                         row recorded from the run is marked not reportable.
#                         Writes <outdir>/COMMIT (HEAD) in both cases, and
#                         <outdir>/HARNESS (the harness tree hash and whether
#                         agents/evaluation or scripts had uncommitted files;
#                         registry.py harness_state), which the launchers ship
#                         next to COMMIT so each row records the harness.
#   sut_recheck <outdir>  just before code is copied to the instance: HEAD and
#                         the SUT tree state must be what sut_guard saw.
# Run from the repo root.

_sut_state() {
  agents/.venv/bin/python -m agents.evaluation.registry check
}

sut_guard() {
  local out="$1" info rc
  mkdir -p "$out"
  info=$(_sut_state) && rc=0 || rc=$?
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 3 ]; then
    echo "provenance check failed (exit $rc)" >&2
    return 1
  fi
  rm -f "$out/DIRTY"
  if [ "$rc" -eq 3 ]; then
    if [ "${ALLOW_DIRTY:-0}" != 1 ]; then
      echo "refusing to run: uncommitted or untracked files under the system-under-test paths" >&2
      echo "$info" | agents/.venv/bin/python -c 'import json,sys; d=json.load(sys.stdin); [print("  " + p, file=sys.stderr) for p in d["modified"] + d["untracked"]]'
      echo "commit them (or run with ALLOW_DIRTY=1: the rows will not be reportable)" >&2
      return 1
    fi
    echo "$info" > "$out/DIRTY"
    echo "WARNING: dirty system-under-test tree; DIRTY written, rows from this run are not reportable" >&2
  fi
  git rev-parse HEAD > "$out/COMMIT"
  agents/.venv/bin/python -m agents.evaluation.registry harness > "$out/HARNESS" || rm -f "$out/HARNESS"
  SUT_GUARD_STATE="$info"
}

sut_recheck() {
  local out="$1" now
  now=$(_sut_state) || true
  if [ "$(git rev-parse HEAD)" != "$(cat "$out/COMMIT")" ] || [ "$now" != "$SUT_GUARD_STATE" ]; then
    echo "the tree changed after the provenance check; refusing to copy it" >&2
    return 1
  fi
}
