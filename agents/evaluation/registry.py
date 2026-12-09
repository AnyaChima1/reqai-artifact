"""Results registry rows written by the harnesses (PLAN.md WS7, rule R2).

Each harness (or its tracked recorder, agents/evaluation/recorders.py) calls
`record(experiment, rows, artifact=..., manifest_hash=...)` after a run.
Rows land in agents/evaluation/registry/<experiment>.jsonl (tracked, small)
with commit, dirty flag, build tag and manifest hash, and `render()`
regenerates the "Campaign rows" section of docs/results-registry.md from
every file.

Provenance rules (round 3):
  - The build tag of a row is the nearest tag in FREEZE_TAGS that is an
    ancestor of the commit the run executed. Other tags are never used.
  - A row is dirty, and not reportable, when any SUT_PATHS file differs
    between that tag and the executed commit, or when the working tree had
    uncommitted or untracked files under SUT_PATHS at record time, or when
    the run itself reported a dirty tree (a remote run's DIRTY file).
  - Status is computed at render time, not trusted from the jsonl: a clean
    row is "current" only when its tag is REPORTING_TAG; a row from an
    earlier freeze tag is "superseded", one from a later tag is
    "historical (not the reporting build)".
  - The system under test is per experiment (round 3): SUT_PATHS, the core
    every experiment runs through, plus EXPERIMENT_SUT_PATHS[experiment],
    the further code that experiment exercises (the supervisor for E10 and
    E10b, the decoys for E12, the federation for E13, the Kubernetes
    deployment for E14, the orchestrator for E15, and the ledger
    application for every experiment that dispatches or writes the ledger).
    sut_paths(experiment) is the set a row's diff and dirtiness use; with
    no experiment (the `check` and `sut-paths` commands the launchers
    call, and run_provenance() in a harness) it is the union over all
    experiments, so a launcher refuses a tree dirty for any experiment.
    record() then keeps only the dirty files under the row's own set.

  agents/.venv/bin/python -m agents.evaluation.registry render
  agents/.venv/bin/python -m agents.evaluation.registry check [E]  # SUT tree state as JSON; exit 3 when dirty
  agents/.venv/bin/python -m agents.evaluation.registry sut-paths [E]  # (E: one experiment; default all)
  agents/.venv/bin/python -m agents.evaluation.registry harness   # harness tree state as JSON

Harness provenance: every row also carries harness_sha256 (a hash of the
committed harness tree, HARNESS_PATHS without the registry rows themselves,
at the commit the run executed) and harness_dirty (uncommitted or untracked
harness files at record time; for a measured run, what the launcher's
HARNESS file reported, else null). A dirty harness does not make a row
unreportable (harnesses may change after a freeze), but it is rendered.

REPORTING_TAG: the one reporting build. It is bumped with each reporting
tag, in the same commit that declares the build in the PLAN.md change log
(DAAISA_REPORTING_TAG overrides it for one process, e.g. to render a
registry against a tag before that commit; it must name a FREEZE_TAGS entry).
"""
from __future__ import annotations

import functools
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REG_DIR = Path(__file__).parent / "registry"
DOC = ROOT / "docs/results-registry.md"
BEGIN, END = "<!-- campaign-rows:begin -->", "<!-- campaign-rows:end -->"


def _git(*args, check: bool = False) -> str:
    p = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)
    if check and p.returncode:
        raise RuntimeError(f"git {' '.join(args)}: {p.stderr.strip()}")
    return p.stdout.strip()


def _git_ok(*args) -> bool:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True).returncode == 0


# The system under test. A result is reportable for a tag only if none of
# these paths differ from the tag (committed or in the working tree);
# evaluation harnesses may be added after a freeze.
SUT_PATHS = ["agents/core", "agents/graph.py", "agents/healing", "agents/response", "agents/live_federate.py",
             "agents/stack.py", "agents/perception/model.py", "agents/perception/calibration", "sites", "governance",
             "simulation/network_harness", "hil"]
# Per experiment (round 3): code outside the core that an experiment also
# exercises; its rows are reportable only if these paths match the tag too.
# coordination/cometbft_daaisa is the ledger application (ABCI) dispatch
# checks policy registration against (ADR 0017) and the ledger writers
# commit to; deploy/scale/Dockerfile.cometbft builds it.
_LEDGER_APP = ["coordination/cometbft_daaisa", "deploy/scale/Dockerfile.cometbft"]
EXPERIMENT_SUT_PATHS = {
    "E1": _LEDGER_APP,
    "E3": _LEDGER_APP,
    "E4": _LEDGER_APP,
    "E6": _LEDGER_APP,
    "E10": ["agents/supervisor", *_LEDGER_APP],
    "E10b": ["agents/supervisor"],
    "E12": ["agents/deception"],
    "E12b": ["agents/deception"],
    "E13": ["agents/federation", *_LEDGER_APP],
    "E14": ["deploy/k8s", *_LEDGER_APP],
    "E15": ["agents/orchestrator"],
    "E16": [*_LEDGER_APP, "coordination/cometbft_byzantine/daaisa_decide_faults.go"],
    "E15b": ["agents/orchestrator", *_LEDGER_APP],
}


def sut_paths(experiment: str | None = None) -> list[str]:
    """The system-under-test paths of one experiment (the core plus its
    own), or with experiment None the union over every experiment."""
    extra = (EXPERIMENT_SUT_PATHS.get(experiment, []) if experiment is not None
             else [x for v in EXPERIMENT_SUT_PATHS.values() for x in v])
    out = list(SUT_PATHS)
    for x in extra:
        if x not in out:
            out.append(x)
    return out


def _under(path: str, paths) -> bool:
    return any(path == q or path.startswith(q.rstrip("/") + "/") for q in paths)


FREEZE_TAGS = ("dsn-core", "dsn-core-r1", "dsn-core-r2", "dsn-core-r3", "dsn-core-r4", "dsn-core-r5", "dsn-core-r6",
               "dsn-core-r7", "dsn-core-r8", "dsn-core-r9", "dsn-core-r10", "dsn-core-r11", "dsn-core-r12", "dsn-core-r13", "dsn-core-r14", "dsn-core-r15", "reqai-core", "reqai-core-r1", "reqai-core-r2", "thesis-v1")
# The one reporting build (PLAN.md change log). Rows from any other freeze tag
# render as superseded or historical. Bumped with each reporting tag, in the
# commit that declares it in the change log (dsn-core-r10 declared 2026-10-26);
# DAAISA_REPORTING_TAG overrides it for one process.
DEFAULT_REPORTING_TAG = "dsn-core-r15"
# Experiments reported against another freeze build than the DSN one (PLAN.md
# WS18: E16 belongs to the REQAI paper and its build reqai-core-r2, the ADR 0019
# build with the 15 s verdict wait; reqai-core-r1 had the 4 s wait, reqai-core
# is the ADR 0018 build). A row of such
# an experiment is current only on that tag; every other experiment keeps
# REPORTING_TAG.
EXPERIMENT_REPORTING_TAGS = {"E16": "reqai-core-r2"}


def _reporting_tag() -> str:
    t = os.environ.get("DAAISA_REPORTING_TAG") or DEFAULT_REPORTING_TAG
    if t not in FREEZE_TAGS:
        raise ValueError(f"reporting tag {t!r} is not a freeze tag ({', '.join(FREEZE_TAGS)})")
    return t


REPORTING_TAG = _reporting_tag()
# Evaluation harnesses and launch scripts: not the system under test, but each
# row records which harness tree measured it. The registry rows themselves are
# excluded (recording a row would change the hash).
HARNESS_PATHS = ["agents/evaluation", "scripts"]
HARNESS_EXCLUDE = ("agents/evaluation/registry/",)
NOT_REPORTABLE = "not reportable (system under test differs from the freeze tag)"
STATED_BUILD = "historical (stated build)"


def _order(tag: str) -> int:
    return FREEZE_TAGS.index(tag) if tag in FREEZE_TAGS else -1


@functools.lru_cache(maxsize=None)
def _resolve(commit: str) -> str | None:
    out = _git("rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}")
    return out or None


@functools.lru_cache(maxsize=None)
def nearest_freeze_tag(commit: str) -> str | None:
    """The latest FREEZE_TAGS entry that exists and is an ancestor of (or
    equal to) commit. Tags outside FREEZE_TAGS are never considered."""
    for t in FREEZE_TAGS[::-1]:
        if _git("tag", "-l", t) and _git_ok("merge-base", "--is-ancestor", t, commit):
            return t
    return None


@functools.lru_cache(maxsize=None)
def sut_diff(tag: str, commit: str, experiment: str | None = None) -> tuple[str, ...]:
    """System-under-test files (sut_paths(experiment)) that differ between
    tag and commit (committed only)."""
    out = _git("diff", "--name-only", f"{tag}", f"{commit}", "--", *sut_paths(experiment), check=True)
    return tuple(out.splitlines()) if out else ()


def sut_worktree_state(experiment: str | None = None) -> dict:
    """Uncommitted and untracked files under sut_paths(experiment) in this
    working tree, with a hash of the diff against HEAD and of the untracked
    files' bytes (so a dirty remote run can still be identified)."""
    paths = sut_paths(experiment)
    # not _git(): its strip() would eat the leading status column of the first line
    porcelain = subprocess.run(["git", "status", "--porcelain", "--untracked-files=all", "--", *paths],
                               cwd=ROOT, capture_output=True, text=True, check=True).stdout
    entries = [line for line in porcelain.splitlines() if line.strip()]
    untracked = sorted(line[3:] for line in entries if line.startswith("??"))
    modified = sorted(line[3:].split(" -> ")[-1] for line in entries if not line.startswith("??"))
    h = hashlib.sha256(_git("diff", "HEAD", "--", *paths).encode())
    for rel in untracked:
        p = ROOT / rel
        h.update(rel.encode())
        if p.is_file():
            h.update(p.read_bytes())
    return {"dirty": bool(entries), "modified": modified, "untracked": untracked,
            "diff_sha256": h.hexdigest() if entries else None}


def _harness_tree_sha(commit: str) -> str | None:
    """sha256 over the committed blobs under HARNESS_PATHS at commit
    (path and blob id per line), the registry rows excluded."""
    p = subprocess.run(["git", "ls-tree", "-r", commit, "--", *HARNESS_PATHS], cwd=ROOT, capture_output=True,
                       text=True)
    if p.returncode:
        return None
    lines = [ln for ln in p.stdout.splitlines() if ln.strip()
             and not ln.split("\t", 1)[-1].startswith(HARNESS_EXCLUDE)]
    return hashlib.sha256("\n".join(sorted(lines)).encode()).hexdigest()


def harness_state(commit: str | None = None) -> dict:
    """Harness provenance. commit=None: this working tree (HEAD's harness
    tree hash, and uncommitted or untracked harness files with a hash of
    their content). With a commit: that commit's harness tree hash only;
    harness_dirty is None (the tree that ran is not this one)."""
    if not (ROOT / ".git").exists():
        h = ROOT / "HARNESS"
        if h.exists():
            try:
                return json.loads(h.read_text())
            except ValueError:
                pass
        return {"harness_sha256": None, "harness_dirty": None, "harness_source": "no git and no HARNESS file"}
    if commit is not None:
        return {"harness_sha256": _harness_tree_sha(commit), "harness_dirty": None,
                "harness_source": f"tree of {commit[:12]}"}
    porcelain = subprocess.run(["git", "status", "--porcelain", "--untracked-files=all", "--", *HARNESS_PATHS],
                               cwd=ROOT, capture_output=True, text=True).stdout
    entries = [ln for ln in porcelain.splitlines() if ln.strip()
               and not ln[3:].split(" -> ")[-1].startswith(HARNESS_EXCLUDE)]
    untracked = sorted(ln[3:] for ln in entries if ln.startswith("??"))
    modified = sorted(ln[3:].split(" -> ")[-1] for ln in entries if not ln.startswith("??"))
    h = hashlib.sha256()
    for rel in modified + untracked:
        fp = ROOT / rel
        h.update(rel.encode())
        if fp.is_file():
            h.update(fp.read_bytes())
    return {"harness_sha256": _harness_tree_sha("HEAD"), "harness_dirty": bool(entries),
            "harness_modified": modified, "harness_untracked": untracked,
            "harness_diff_sha256": h.hexdigest() if entries else None, "harness_source": "working tree"}


def run_provenance() -> dict:
    """What a harness writes into its result file: the commit the run
    executes and whether the system-under-test tree is dirty. Without git (a
    tree copied to a remote host) it reads the COMMIT and DIRTY files the
    launcher wrote (scripts/oracle/sut_guard.sh)."""
    commit = _git("rev-parse", "HEAD") if (ROOT / ".git").exists() else ""
    if commit:
        wt = sut_worktree_state()
        return {"commit": commit, **wt, "harness": harness_state()}
    c, d = ROOT / "COMMIT", ROOT / "DIRTY"
    out = {"commit": c.read_text().strip() if c.exists() else None, "dirty": d.exists(), "source": "COMMIT file"}
    if d.exists():
        try:
            out["dirty_detail"] = json.loads(d.read_text())
        except ValueError:
            out["dirty_detail"] = d.read_text()[:2000]
    if out["commit"] is None:
        out["dirty"] = True
        out["problem"] = "no git and no COMMIT file"
    out["harness"] = harness_state()
    return out


def result_provenance() -> dict:
    """{"commit", "provenance"} to merge into a harness's result dict."""
    p = run_provenance()
    return {"commit": p["commit"], "provenance": p}


def build_info(experiment: str | None = None) -> dict:
    commit = _git("rev-parse", "HEAD")
    tag = nearest_freeze_tag(commit)
    wt = sut_worktree_state(experiment)
    if tag is None:
        return {"commit": commit, "build_tag": "untagged", "dirty": True, "sut_changed_since_tag": None,
                "sut_uncommitted": wt["modified"], "sut_untracked": wt["untracked"]}
    changed = list(sut_diff(tag, commit, experiment))
    harness_after = bool(_git("diff", "--name-only", tag, "HEAD"))
    return {"commit": commit, "build_tag": tag + ("+harness" if harness_after else ""),
            "dirty": bool(changed) or wt["dirty"], "sut_changed_since_tag": changed,
            "sut_uncommitted": wt["modified"], "sut_untracked": wt["untracked"],
            "sut_worktree_diff_sha256": wt["diff_sha256"]}


def measured_info(measured_commit: str, measured_dirty: bool | None = None,
                  measured_dirty_detail: object = None, experiment: str | None = None) -> dict:
    """Provenance for a run that executed measured_commit (recorded after HEAD
    moved on, or on a remote host). The tag is the nearest FREEZE_TAGS
    ancestor of that commit; the row is dirty if SUT_PATHS differ between
    the tag and the commit, or the run reported a dirty tree."""
    full = _resolve(measured_commit)
    if full is None:
        return {"commit": measured_commit, "build_tag": "untagged", "dirty": True, "sut_changed_since_tag": None,
                "recorded_from": "measured_commit", "provenance_problem": "measured commit not in this repository"}
    tag = nearest_freeze_tag(full)
    if tag is None:
        return {"commit": full, "build_tag": "untagged", "dirty": True, "sut_changed_since_tag": None,
                "recorded_from": "measured_commit"}
    changed = list(sut_diff(tag, full, experiment))
    exact = _resolve(tag) == full
    info = {"commit": full, "build_tag": tag if exact else f"{tag}+later",
            "dirty": bool(changed) or bool(measured_dirty), "sut_changed_since_tag": changed,
            "recorded_from": "measured_commit", "recorded_at_commit": _git("rev-parse", "HEAD")}
    if measured_dirty:
        info["measured_dirty"] = measured_dirty_detail if measured_dirty_detail is not None else True
    return info


def record(experiment: str, rows: list[dict], *, artifact: str, manifest_hash: str | None,
           measured_commit: str | None = None, build_tag: str | None = None,
           status: str | None = None, measured_dirty: bool | None = None,
           measured_dirty_detail: object = None, measured_harness: dict | None = None) -> list[dict]:
    """measured_commit: the commit the run actually executed (from its own
    result file), when rows are recorded after HEAD has moved on. The build
    tag is then the nearest freeze tag at or before that commit, and the
    SUT paths are diffed between that tag and that commit.

    measured_dirty: the run's own report that its tree was dirty (a remote
    run's DIRTY file); such a row is never reportable.

    build_tag and status: for results not produced by a freeze build at all
    (existing bench data under rule R10), stated explicitly instead of
    derived; such a row is never marked "current".

    status (without build_tag): an explicit note kept next to the computed
    status at render time (e.g. "measured on the upstream kvstore app").
    build_tag without status: the row's status is STATED_BUILD
    ("historical (stated build)"), never "current".

    experiment selects the system-under-test paths (sut_paths(experiment));
    a measured_dirty_detail that lists the run's dirty files ("modified",
    "untracked") is filtered to them, so a file dirty only for another
    experiment does not mark this one's rows.

    measured_harness: the run's own harness state (a result's
    provenance["harness"], or a launcher's HARNESS file). Without it, a
    measured row gets the harness tree hash of measured_commit and
    harness_dirty None; a row recorded from this tree gets this tree's."""
    measured_dirty = dirty_for_experiment(measured_dirty, measured_dirty_detail, experiment)
    if measured_commit:
        info = measured_info(measured_commit, measured_dirty, measured_dirty_detail, experiment)
    else:
        info = build_info(experiment)
        if measured_dirty:
            info = dict(info, dirty=True, measured_dirty=measured_dirty_detail or True)
    if build_tag is not None:
        info = dict(info, build_tag=build_tag, dirty=False, sut_changed_since_tag=None,
                    commit=measured_commit or "not recorded by the run", recorded_from="stated build",
                    recorded_at_commit=_git("rev-parse", "HEAD"))
        if status is None:
            # a stated build is never the reporting build: without an explicit
            # status the row must not read as current
            status = STATED_BUILD
    if measured_commit:
        full = _resolve(str(info.get("commit") or "")) if info.get("commit") else None
        hs = harness_state(full) if full else {"harness_sha256": None, "harness_dirty": None}
        if measured_harness:
            hs = {**hs, **{k: v for k, v in measured_harness.items() if k.startswith("harness_")}}
    else:
        hs = measured_harness or harness_state()
    harness = {"harness_sha256": hs.get("harness_sha256"), "harness_dirty": hs.get("harness_dirty")}
    if hs.get("harness_dirty"):
        harness["harness_changed"] = (hs.get("harness_modified") or []) + (hs.get("harness_untracked") or [])
        harness["harness_diff_sha256"] = hs.get("harness_diff_sha256")
    REG_DIR.mkdir(exist_ok=True)
    out = []
    with (REG_DIR / f"{experiment}.jsonl").open("a") as f:
        for r in rows:
            row = {"id": r["id"], "quantity": r["quantity"], "value": r["value"], "unit": r.get("unit", ""),
                   "n": r.get("n"), "artifact": artifact, "manifest_hash": manifest_hash, "experiment": experiment,
                   "sut_paths": sut_paths(experiment), **info, **harness,
                   "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            if status is not None:
                row["status"] = status
                row["status_note"] = status       # an explicit note, kept next to the computed status
            else:
                row["status_note"] = None
                row["status"] = "current" if row["build_tag"] != "untagged" and not row["dirty"] else NOT_REPORTABLE
                row["status"] = row_status(row)
            f.write(json.dumps(row) + "\n")
            out.append(row)
    return out


def dirty_for_experiment(measured_dirty, detail, experiment: str | None):
    """The run's dirty flag restricted to the experiment's SUT paths, when
    the run listed its dirty files (sut_worktree_state over the union of
    every experiment's paths); otherwise the flag as reported."""
    if not measured_dirty or not isinstance(detail, dict):
        return measured_dirty
    if detail.get("problem"):
        return measured_dirty
    if "modified" not in detail and isinstance(detail.get("dirty_detail"), dict):
        detail = detail["dirty_detail"]          # a remote run: the launcher's DIRTY file
    files = detail.get("modified"), detail.get("untracked")
    if not all(isinstance(f, list) for f in files):
        return measured_dirty
    mine = [f for f in files[0] + files[1] if _under(f, sut_paths(experiment))]
    return bool(mine)


def row_status(r: dict) -> str:
    """Status of a row, computed now from its provenance (never trusted from
    the stored field, except for explicitly stated builds and notes)."""
    stored = r.get("status") or ""
    if r.get("recorded_from") == "stated build":
        return stored
    if r.get("dirty") or r.get("build_tag", "untagged") == "untagged":
        return NOT_REPORTABLE
    commit = r.get("commit") or ""
    full = _resolve(commit) if commit else None
    if full is None:
        return "not reportable (commit not in this repository)"
    tag = nearest_freeze_tag(full)
    if tag is None:
        return NOT_REPORTABLE
    try:
        if sut_diff(tag, full, r.get("experiment")):
            return NOT_REPORTABLE + f" (SUT differs between {tag} and {full[:10]})"
    except RuntimeError:
        return "not reportable (cannot diff against the tag)"
    if "status_note" in r:
        note = r["status_note"] or ""
    else:   # rows recorded before round 3: an explicit status is anything not computed
        note = stored if stored and not stored.startswith(("current", "not reportable", "superseded",
                                                           "historical")) else ""
    reporting = EXPERIMENT_REPORTING_TAGS.get(r.get("experiment"), REPORTING_TAG)
    if tag == reporting:
        computed = "current"
    elif _order(tag) < _order(reporting):
        computed = f"superseded ({tag}; reporting build is {reporting})"
    else:
        computed = f"historical ({tag} is not the reporting build {reporting})"
    if note:
        return note if computed == "current" else f"{computed}; {note}"
    return computed


def _fmt(v) -> str:
    if isinstance(v, float):
        return f"{v:.4g}"
    return str(v)


def _harness_cell(r: dict) -> str:
    if "harness_sha256" not in r:
        return "not recorded"
    h = (r.get("harness_sha256") or "unknown")[:10]
    d = r.get("harness_dirty")
    return f"{h} {'dirty' if d else ('clean' if d is False else '?')}"


def latest_rows() -> list[dict]:
    rows = []
    for p in sorted(REG_DIR.glob("*.jsonl")):
        rows += [dict(json.loads(line), _file_experiment=p.stem) for line in p.read_text().splitlines()
                 if line.strip()]
    latest = {}
    for r in rows:
        r.setdefault("experiment", r.get("_file_experiment"))
        r.pop("_file_experiment", None)
        latest[r["id"]] = r  # last write per id wins; older rows stay in the jsonl history
    return list(latest.values())


def render(doc: Path | None = None) -> None:
    doc = doc or DOC
    lines = [BEGIN, "", "## Campaign rows (generated by agents/evaluation/registry.py; latest per id)", "",
             f"Status is computed when this section is rendered: `current` only for clean rows of the reporting "
             f"build `{REPORTING_TAG}`.", "",
             "The harness column is the measuring harness tree (agents/evaluation, scripts): its hash, and "
             "`dirty` when harness files were uncommitted at record time (`?` when not known).", "",
             "| id | quantity | value | unit | n | artifact path | commit | manifest hash | build tag | harness | status |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in latest_rows():
        lines.append(f"| {r['id']} | {r['quantity']} | {_fmt(r['value'])} | {r['unit']} | {_fmt(r['n'])} | "
                     f"`{r['artifact']}` | {str(r['commit'])[:10]} | {(r['manifest_hash'] or 'none')[:12]} | "
                     f"{r['build_tag']} | {_harness_cell(r)} | {row_status(r)} |")
    lines += ["", END]
    text = doc.read_text()
    block = "\n".join(lines)
    if BEGIN in text:
        text = text[:text.index(BEGIN)] + block + text[text.index(END) + len(END):]
    else:
        text = text.rstrip() + "\n\n" + block + "\n"
    doc.write_text(text)


if __name__ == "__main__":
    if sys.argv[1:2] == ["render"]:
        target = Path(sys.argv[2]) if len(sys.argv) > 2 else None
        render(target)
        print(f"rendered {target or DOC}")
    elif sys.argv[1:2] == ["check"]:
        exp = sys.argv[2] if len(sys.argv) > 2 else None    # default: the union over every experiment
        info = {"commit": _git("rev-parse", "HEAD"), "experiment": exp, "sut_paths": sut_paths(exp),
                **sut_worktree_state(exp)}
        print(json.dumps(info))
        sys.exit(3 if info["dirty"] else 0)
    elif sys.argv[1:] == ["harness"]:
        print(json.dumps(harness_state()))
    elif sys.argv[1:2] == ["sut-paths"]:
        print(" ".join(sut_paths(sys.argv[2] if len(sys.argv) > 2 else None)))
    else:
        print(__doc__)
