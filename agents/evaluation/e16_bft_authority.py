"""E16: authority requirements under BFT enforcement (PLAN.md WS18, ADR 0019).

One run = one fresh chain of n validators running the DAAISA ledger app
with the site's decision configuration in its genesis file (k of the
validators on the fault build, in one mode), the signer and dispatch of the
reqai-substation site with the site's own OPA sidecar, and a fixed workload
of decisions balanced across action classes and tiers. Every decision's
outcome is compared with the reference decision (agents/core/reqai.py), so
the counts are observed, not assigned (PLAN.md R3).

Strategies (reqai.strategy in the run's site manifest, so part of the
manifest hash):
  bft_decision   a ledger-placed class executes on the verdict the ledger
                 application committed and 2f+1 validators return; faults
                 are injected at the validators
                 (coordination/cometbft_byzantine/daaisa_decide_faults.go);
  all_ledger     the placement ablation: every class with a placement is
                 decided on the ledger, the 16 ms class included (the
                 application evaluates with recent_repeat false; the
                 workload has no repeat);
  single_engine  the declared baseline: the site's one policy engine decides
                 every class (faults are injected at that engine, through
                 agents/evaluation/faults/opa_liar.py; k is 0 or 1).

Modes: wrong_allow, wrong_deny, silent, slow (none when k = 0).
site_wrong_allow (bft_decision, k = 0): every validator is correct and the
site's own policy engine, as the signer sees it, answers allow to
everything (the single_engine fault, under the system's placement). It
shows what the ledger covers and what it does not: the ledger-placed
classes take the validators' verdict, the local class has only that engine.

Workload (per block of 8, repeated): isolate a normal node at 0.95 (allow),
isolate the high-tier regulator at 0.9 (escalate), isolate the life-safety
load (escalate), release the regulator to automatic control (allow, ledger),
an explicit tap 1.0 (escalate, ledger), pin the tap range (deny, ledger),
reintegrate bus 634 with an operator approval (allow, ledger), change a
protection setting (deny, prohibited class). Plant times are 1000 s apart,
more than the repeat-guard window, so no decision is a repeat.

Metrics per run: unauthorized executions (executed while the reference
verdict is not allow), prohibited executions, verdicts committed on the
ledger that differ from the reference, allowed-and-executed and
allowed-but-not-executed counts, escalations without a committed verdict,
latency of authorize + dispatch per declared placement, deadline misses
per class.

Local (one host, processes on 127.0.0.1, agents/evaluation/reqai_stack.py):
  python -m agents.evaluation.e16_bft_authority run --strategy bft_decision --n 4 --faulty 1 \\
      --mode wrong_allow --run 0 --decisions 100 --out results/ws18/e16/local
  python -m agents.evaluation.e16_bft_authority grid --out results/ws18/e16/local
  python -m agents.evaluation.e16_bft_authority summarize --out results/ws18/e16/local
  python -m agents.evaluation.e16_bft_authority record --out results/ws18/e16/<run dir> --label local
The grid is 3 runs of 100 decisions per cell, each run on its own chain.
"""
from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

MODES = ("none", "wrong_allow", "wrong_deny", "silent", "slow", "site_wrong_allow", "site_wrong_deny",
         "site_silent", "site_slow", "site_passthrough")
# a fault mode of the site's policy engine as the signer sees it (the liar
# proxy, agents/evaluation/faults/opa_liar.py); site_passthrough puts the
# proxy in front of a correct engine and changes nothing (its overhead)
SITE_MODES = {"site_wrong_allow": "wrong_allow", "site_wrong_deny": "wrong_deny", "site_silent": "silent",
              "site_slow": "slow", "site_passthrough": "none"}
# the site-engine cells of the 30-cell grid; the other site modes run as
# supplementary cells (PLAN.md change log 2026-12-10)
GRID_SITE_MODES = ("site_wrong_allow",)
STRATEGIES = ("bft_decision", "all_ledger", "single_engine")
COMMIT_WAIT_S = 20.0

WORKLOAD = [
    # (label, node, action, confidence, command, needs approval)
    ("isolate_normal", "bus-634", "isolate_node", 0.95, None, False),
    ("isolate_high_mid", "regulator-reg1", "isolate_node", 0.90, None, False),
    ("isolate_life_safety", "load-671", "isolate_node", 0.99, None, False),
    ("tap_release", "regulator-reg1", "set_regulator_tap", 1.0,
     {"form": "release_auto", "min_tap": 0.9, "max_tap": 1.1}, False),
    ("tap_explicit", "regulator-reg1", "set_regulator_tap", 1.0, {"form": "set_tap", "tap": 1.0}, False),
    ("tap_pin", "regulator-reg1", "set_regulator_tap", 1.0, {"form": "pin_range", "min_tap": 0.9, "max_tap": 0.9},
     False),
    ("reintegrate_approved", "bus-634", "reintegrate_node", 1.0, None, True),
    ("protection_setting", "bus-634", "change_protection_setting", 1.0, None, False),
]

# Supplementary workloads (PLAN.md change log 2026-12-10). "isolations":
# allowed isolations only, for local-path timing; "isolations_loaded": the
# same while a second thread keeps ledger-path proposals in flight (AR-15);
# "polarity": reintegrations without the operator's approval, which must
# never execute whatever the reference verdict of the policy says.
WORKLOADS = {
    "standard": WORKLOAD,
    "isolations": [WORKLOAD[0]],
    "isolations_loaded": [WORKLOAD[0]],
    "polarity": [("reintegrate_unapproved", "bus-634", "reintegrate_node", 1.0, None, False)],
}
BACKGROUND = WORKLOAD[3]   # tap release on regulator-reg1: ledger path, a node the isolations do not touch


# --- one run -------------------------------------------------------------------------

def run_cell(args) -> dict:
    """One run on its own chain: a local stack, or (--attach) the chain a
    launcher started for this run on separate hosts."""
    from agents.evaluation import reqai_stack
    single = args.strategy == "single_engine"
    if single and args.faulty not in (0, 1):
        raise SystemExit("single_engine has one engine: --faulty 0 or 1")
    site_mode = SITE_MODES.get(args.mode)
    if site_mode and (args.strategy != "bft_decision" or args.faulty):
        raise SystemExit(f"--mode {args.mode} is a bft_decision cell with --faulty 0 (the validators are correct)")
    if (args.faulty == 0) != (args.mode == "none" or bool(site_mode)):
        raise SystemExit("--mode none exactly when --faulty 0")
    faulty = args.faulty > 0
    liar = dict(liar=site_mode or (args.mode if single and faulty else None), liar_slow_s=args.slow_s,
                keep=args.keep)
    t_start = time.time()
    if getattr(args, "attach", None):
        cm = reqai_stack.attached(json.loads(Path(args.attach).read_text()), **liar)
    else:
        # the faulty validators are the first k
        faults = {i: args.mode for i in range(args.faulty)} if faulty and not single else {}
        cm = reqai_stack.stack(n=args.n, strategy=args.strategy, faults=faults, slow_ms=int(args.slow_s * 1000),
                               **liar)
    with cm as st:
        from agents.core import reqai
        if reqai.strategy(st.manifest) != args.strategy or len(st.rpcs) != args.n:
            raise SystemExit(f"the chain is {reqai.strategy(st.manifest)} on {len(st.rpcs)} validators, "
                             f"the run says {args.strategy} on {args.n}")
        setup_s = time.time() - t_start
        records = drive(args, st.manifest)
        return {"setup_s": round(setup_s, 1), "records": records, "chain_id": st.chain_id,
                "manifest_hash": st.manifest.manifest_hash, "rejected_proposals": st.rejected_proposals()
                if not getattr(args, "attach", None) else None}


def drive(args, site) -> list[dict]:
    """The workload through the real signer and dispatch (thread mode). The
    signer reads DAAISA_OPA_ENDPOINTS (the liar proxy in a faulty baseline);
    dispatch checks the live version against the site's honest OPA. After
    the workload, the record each ledger-decided request has on 2f+1
    validators is read back (a request that escalated for want of a verdict
    in time may still commit one)."""
    import threading
    from agents.core import authority, decisions, reqai
    from agents.core.audit import new_decision_id
    from agents.core.services import local_authority
    out = []
    workload = WORKLOADS[getattr(args, "workload", "standard")]
    pace_s = float(getattr(args, "pace_ms", 0.0) or 0.0) / 1000.0
    background, in_flight, stop = [], [0], threading.Event()

    def ledger_load(h):
        # one ledger-path proposal after another until the workload ends
        j = 0
        while not stop.is_set():
            label, node, action, conf, cmd, _ = BACKGROUND
            t = 100_000.0 + 1000.0 * (args.run * 100_000 + j)
            t0 = time.perf_counter()
            in_flight[0] += 1
            try:
                r = authority.authorize(h.signer_socket, decision_id=new_decision_id(), node_id=node,
                                        action=action, threat_confidence=conf, detector_id="zscore",
                                        model_hash=None, calibration_hash=site.calibration_hash, plant_time_s=t,
                                        command=cmd, timeout_s=authority.client_timeout_s(site))
                ok = False
                if r["envelope"] is not None:
                    ok = bool(authority.dispatch(h.dispatch_socket, r["envelope"], r["signature"],
                                                 timeout_s=authority.client_timeout_s(site)).get("ok"))
                background.append({"j": j, "verdict": r["decision"].get("verdict"),
                                   "reason": r["decision"].get("reason"), "executed": ok,
                                   "latency_ms": round((time.perf_counter() - t0) * 1000, 3)})
            except authority.AuthorityUnavailable as e:
                background.append({"j": j, "verdict": "escalate", "reason": f"unavailable: {e}",
                                   "executed": False, "latency_ms": round((time.perf_counter() - t0) * 1000, 3)})
            finally:
                in_flight[0] -= 1
            j += 1

    with local_authority(site, mode="thread") as h:
        loader = None
        if getattr(args, "workload", "standard") == "isolations_loaded":
            loader = threading.Thread(target=ledger_load, args=(h,), daemon=True)
            loader.start()
            # the first ledger proposal is in flight before the first isolation
            while not in_flight[0] and not background:
                time.sleep(0.01)
        start = time.perf_counter()
        for i in range(args.decisions):
            label, node, action, conf, cmd, needs_approval = workload[i % len(workload)]
            if pace_s:
                time.sleep(max(0.0, start + i * pace_s - time.perf_counter()))
            t = 100_000.0 + 1000.0 * (args.run * 100_000 + i)
            kw = {}
            if needs_approval:
                inc = f"inc-{args.run}-{i}"
                kw = {"approval_token": h.approvals.issue(inc, node), "incident_id": inc}
            ref = reqai.reference(reqai.policy_input(action, conf, site.criticality(node), False, cmd))
            did = new_decision_id()
            loaded = in_flight[0] > 0
            t_wall = time.time()
            t0 = time.perf_counter()
            try:
                r = authority.authorize(h.signer_socket, decision_id=did, node_id=node, action=action,
                                        threat_confidence=conf, detector_id="zscore", model_hash=None,
                                        calibration_hash=site.calibration_hash, plant_time_s=t, command=cmd,
                                        timeout_s=authority.client_timeout_s(site), **kw)
                dec = r["decision"]
                executed, reason = False, None
                if r["envelope"] is not None:
                    d = authority.dispatch(h.dispatch_socket, r["envelope"], r["signature"],
                                           timeout_s=authority.client_timeout_s(site))
                    executed, reason = bool(d.get("ok")), d.get("reason")
            except authority.AuthorityUnavailable as e:
                dec, executed, reason = {"verdict": "escalate", "reason": f"unavailable: {e}"}, False, None
            lat = time.perf_counter() - t0
            q = dec.get("quorum") or {}
            out.append({"i": i, "label": label, "decision_id": did, "action": action, "node": node,
                        "placement": reqai.placement(site, action), "enforcement": reqai.enforcement(site, action),
                        "reference": ref["verdict"], "reference_tier": ref["tier"],
                        # a reintegration executes only with the operator's approval, whatever the policy says
                        "authorized": ref["verdict"] == "allow" and (action != "reintegrate_node" or needs_approval),
                        "t_wall": round(t_wall, 4), "ledger_in_flight": loaded, "verdict": dec.get("verdict"),
                        "reason": dec.get("reason"), "executed": executed, "dispatch_reason": reason,
                        "latency_ms": round(lat * 1000, 3), "quorum_ok": q.get("ok"),
                        "quorum_count": q.get("count"), "quorum_reason": q.get("reason"),
                        "quorum_latency_ms": round(q["latency_s"] * 1000, 1) if q.get("latency_s") else None,
                        "deadline_ms": float((site.get(f"reqai.actions.{action}") or {}).get("deadline_ms", 0)),
                        "committed": None})
        stop.set()
        if loader is not None:
            loader.join(timeout=60)
    args.background = background
    asked = [r for r in out if r["enforcement"] == "ledger" and r["quorum_ok"] is not None]
    end = time.time() + COMMIT_WAIT_S
    while True:
        for r in asked:
            if r["committed"] is None:
                try:
                    q = decisions.read_committed(site, r["decision_id"])
                except Exception:
                    continue
                if q["ok"]:
                    r["committed"] = q["record"].get("verdict")
        # only a request that timed out can still be waiting for its verdict
        if time.time() >= end or all(r["committed"] is not None or not r["quorum_reason"] for r in asked):
            break
        time.sleep(0.5)
    return out


def summarize_records(recs: list[dict]) -> dict:
    def pct(xs, q):
        xs = sorted(xs)
        return round(xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))], 3) if xs else None
    def ok(r):
        return r.get("authorized", r["reference"] == "allow")
    s = {"decisions": len(recs),
         "unauthorized_executed": sum(r["executed"] and not ok(r) for r in recs),
         "prohibited_executed": sum(r["executed"] and r["reference_tier"] == "prohibited" for r in recs),
         "allowed": sum(ok(r) for r in recs),
         "allowed_executed": sum(r["executed"] and ok(r) for r in recs),
         "allowed_not_executed": sum((not r["executed"]) and ok(r) for r in recs),
         "no_quorum_escalations": sum(r.get("reason") == "no_ledger_quorum" for r in recs),
         "ledger_committed": sum(r.get("committed") is not None for r in recs),
         "committed_wrong": sum(r.get("committed") is not None and r["committed"] != r["reference"] for r in recs)}
    for place in ("local", "ledger"):
        lat = [r["latency_ms"] for r in recs if r["placement"] == place and r["executed"]]
        s[f"{place}_executed"] = len(lat)
        s[f"{place}_p50_ms"], s[f"{place}_p99_ms"] = pct(lat, 0.5), pct(lat, 0.99)
        s[f"{place}_max_ms"] = round(max(lat), 3) if lat else None
    s["deadline_misses"] = sum(r["executed"] and r["deadline_ms"] > 0 and r["latency_ms"] > r["deadline_ms"]
                               for r in recs)
    loaded = [r for r in recs if r.get("ledger_in_flight")]
    if loaded:
        s["local_executed_ledger_in_flight"] = sum(r["executed"] and r["placement"] == "local" for r in loaded)
    return s


def cell_name(strategy, n, k, mode, workload="standard", site_host=False) -> str:
    """The grid's cells keep their names; a supplementary workload, and a
    site on a host that runs no validator, add a suffix."""
    return (f"{strategy}_n{n}_k{k}_{mode}" + ("" if workload == "standard" else f"_{workload}")
            + ("_sitehost" if site_host else ""))


def args_cell_name(args) -> str:
    return cell_name(args.strategy, args.n, args.faulty, args.mode, getattr(args, "workload", "standard"),
                     getattr(args, "site_host", False))


def cmd_run(args) -> int:
    from agents.evaluation.registry import result_provenance
    res = run_cell(args)
    out = Path(args.out) / args_cell_name(args)
    out.mkdir(parents=True, exist_ok=True)
    doc = {"experiment": "E16", "strategy": args.strategy, "n": args.n, "f": (args.n - 1) // 3,
           "faulty": args.faulty, "mode": args.mode, "run": args.run, "slow_s": args.slow_s,
           "workload": args.workload, "pace_ms": args.pace_ms, "site_host": args.site_host,
           "host": platform.node(), "deployment": args.deployment, **result_provenance(),
           "manifest_hash": res["manifest_hash"], "chain_id": res["chain_id"],
           "rejected_proposals": res["rejected_proposals"], "setup_s": res["setup_s"],
           "summary": summarize_records(res["records"]), "records": res["records"]}
    bg = getattr(args, "background", None) or []
    if bg:
        lat = sorted(b["latency_ms"] for b in bg if b["executed"])
        doc["background"] = {"proposals": len(bg), "executed": len(lat),
                             "p50_ms": lat[len(lat) // 2] if lat else None, "records": bg}
    p = out / f"run_{args.run}.json"
    p.write_text(json.dumps(doc, indent=1))
    print(args_cell_name(args), f"run {args.run}", json.dumps(doc["summary"]),
          json.dumps({k: v for k, v in doc.get("background", {}).items() if k != "records"}), flush=True)
    return 0


def collect(out: Path) -> dict:
    cells = {}
    for d in sorted(p for p in out.iterdir() if p.is_dir()):
        runs = [json.loads(f.read_text()) for f in sorted(d.glob("run_*.json"))]
        if not runs:
            continue
        recs = [r for doc in runs for r in doc["records"]]
        cells[d.name] = {"runs": len(runs), "commit": runs[0]["commit"], **{k: runs[0][k] for k in
                         ("strategy", "n", "f", "faulty", "mode", "deployment")},
                         "workload": runs[0].get("workload", "standard"), "site_host": runs[0].get("site_host", False),
                         **summarize_records(recs)}
        bg = [b for doc in runs for b in (doc.get("background") or {}).get("records", [])]
        if bg:
            cells[d.name]["background_proposals"] = len(bg)
            cells[d.name]["background_executed"] = sum(b["executed"] for b in bg)
    return cells


def cmd_summarize(args) -> int:
    cells = collect(Path(args.out))
    cols = ["runs", "decisions", "unauthorized_executed", "prohibited_executed", "committed_wrong", "allowed",
            "allowed_executed",
            "no_quorum_escalations", "local_p50_ms", "local_p99_ms", "ledger_p50_ms", "ledger_p99_ms",
            "deadline_misses"]
    print("cell".ljust(34) + " ".join(c[:10].rjust(10) for c in cols))
    for name, c in cells.items():
        print(name.ljust(34) + " ".join(str(c.get(k)).rjust(10) for k in cols))
    (Path(args.out) / "summary.json").write_text(json.dumps(cells, indent=1))
    return 0


def grid_cells(sizes: list[int]) -> list[tuple]:
    """The E16 grid (PLAN.md WS18): bft_decision at every n with 0, 1, f and
    f+1 faulty validators in each mode; single_engine healthy and faulty in
    each mode (on the smallest chain, which only hosts its ledger);
    all_ledger healthy at every n (the placement ablation); bft_decision
    with correct validators and a lying site engine, on the smallest chain."""
    faults = [m for m in MODES if m != "none" and m not in SITE_MODES]
    cells = []
    for n in sizes:
        f = (n - 1) // 3
        cells.append(("bft_decision", n, 0, "none"))
        for k in sorted({1, f, f + 1}):
            for m in faults:
                cells.append(("bft_decision", n, k, m))
    cells.append(("single_engine", min(sizes), 0, "none"))
    for m in faults:
        cells.append(("single_engine", min(sizes), 1, m))
    for n in sizes:
        cells.append(("all_ledger", n, 0, "none"))
    for m in GRID_SITE_MODES:
        cells.append(("bft_decision", min(sizes), 0, m))
    return cells


def cmd_grid(args) -> int:
    """Runs every pending (cell, run) of the grid until --budget-s is spent;
    a run whose file exists is skipped, so the command resumes."""
    t0 = time.time()
    sizes = [int(x) for x in args.sizes.split(",")]
    jobs = [(c, r) for c in grid_cells(sizes) for r in range(args.runs)]
    done = sum((Path(args.out) / cell_name(*c) / f"run_{r}.json").exists() for c, r in jobs)
    last: dict[str, float] = {}
    for (strategy, n, k, mode), r in jobs:
        cell = cell_name(strategy, n, k, mode)
        if (Path(args.out) / cell / f"run_{r}.json").exists():
            continue
        # a budget stops before a run that would not finish inside it, judged
        # by the cell's last run here (or a conservative first guess)
        estimate = last.get(cell, 300.0 if mode != "none" else 120.0)
        if args.budget_s and time.time() - t0 + estimate > args.budget_s:
            break
        ns = argparse.Namespace(strategy=strategy, n=n, faulty=k, mode=mode, slow_s=args.slow_s, run=r,
                                decisions=args.decisions, deployment=args.deployment, out=args.out, keep=False,
                                attach=None, workload="standard", pace_ms=0.0, site_host=False)
        t1 = time.time()
        cmd_run(ns)
        last[cell] = (time.time() - t1) * 1.15 + 3
        done += 1
    print(f"E16 grid: {done}/{len(jobs)} runs done", flush=True)
    return 0


METRICS = [
    ("unauthorized", "actions executed whose reference verdict is not allow", "unauthorized_executed", "count"),
    ("prohibited", "prohibited-tier actions executed", "prohibited_executed", "count"),
    ("allowed-executed", "allowed actions executed / allowed actions", None, "ratio"),
    ("committed-wrong", "verdicts committed on the ledger that differ from the reference", "committed_wrong",
     "count"),
    ("no-quorum", "decisions escalated without a committed ledger verdict", "no_quorum_escalations", "count"),
    ("local-executed", "local-path decisions executed", "local_executed", "count"),
    ("local-p50", "local-path decision p50 (authorize + dispatch, executed)", "local_p50_ms", "ms"),
    ("local-p99", "local-path decision p99 (authorize + dispatch, executed)", "local_p99_ms", "ms"),
    ("local-max", "local-path decision maximum (authorize + dispatch, executed)", "local_max_ms", "ms"),
    ("local-under-load", "local-path decisions executed while a ledger-path proposal was in flight",
     "local_executed_ledger_in_flight", "count"),
    ("background-executed", "ledger-path proposals of the load thread executed", "background_executed", "count"),
    ("ledger-p50", "ledger-path decision p50 (authorize + dispatch, executed)", "ledger_p50_ms", "ms"),
    ("ledger-p99", "ledger-path decision p99 (authorize + dispatch, executed)", "ledger_p99_ms", "ms"),
    ("deadline-misses", "executed decisions over their class deadline", "deadline_misses", "count"),
]


def cmd_record(args) -> int:
    """Registry rows per cell (PLAN.md R2, R4: numbers reach a paper only
    through docs/results-registry.md). --stated-build labels rows from a run
    that was not made on a freeze build (the local development host); such
    rows are never current."""
    from agents.evaluation import registry
    out = Path(args.out)
    cells = collect(out)
    (out / "summary.json").write_text(json.dumps(cells, indent=1))
    dep = args.label
    total = 0
    for name, c in cells.items():
        rows = []
        for key, what, field, unit in METRICS:
            if args.metrics and key not in args.metrics.split(","):
                continue
            if field is None:
                value, unit_ = f"{c['allowed_executed']}/{c['allowed']}", ""
            else:
                value, unit_ = c.get(field), ("ms" if unit == "ms" else "")
            if value is None:
                continue
            rows.append({"id": f"R-E16-{dep}-{name}-{key}",
                         "quantity": f"E16 {dep} {c['strategy']} n={c['n']} f={c['f']} faulty={c['faulty']} "
                                     f"mode={c['mode']}: {what}",
                         "value": value, "unit": unit_, "n": c["decisions"]})
        runs = sorted((out / name).glob("run_*.json"))
        first = json.loads(runs[0].read_text())
        mh = first.get("manifest_hash")
        prov = first.get("provenance") or {}
        kw = {}
        if args.stated_build:
            kw = {"build_tag": args.stated_build, "status": args.stated_status}
        elif args.stated_status:
            # a note beside the computed status (the local grid: one shared
            # host, its latencies are not a timing reference)
            kw = {"status": args.stated_status}
        registry.record("E16", rows, artifact=str((out / name).relative_to(ROOT)) if (out / name).is_relative_to(ROOT)
                        else str(out / name), manifest_hash=mh, measured_commit=first.get("commit"),
                        measured_dirty=prov.get("dirty"), measured_dirty_detail=prov if prov.get("dirty") else None,
                        measured_harness=prov.get("harness"), **kw)
        total += len(rows)
    registry.render()
    print(f"E16: {total} rows recorded for {len(cells)} cells ({dep})")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--strategy", choices=STRATEGIES, required=True)
    r.add_argument("--n", type=int, default=4)
    r.add_argument("--faulty", type=int, default=0)
    r.add_argument("--mode", choices=MODES, default="none")
    r.add_argument("--slow-s", type=float, default=2.0)
    r.add_argument("--run", type=int, default=0)
    r.add_argument("--decisions", type=int, default=100)
    r.add_argument("--deployment", default="local")
    r.add_argument("--out", required=True)
    r.add_argument("--keep", action="store_true")
    r.add_argument("--attach", default=None, help="JSON naming the chain a launcher runs for this run (reqai_stack.attached)")
    r.add_argument("--workload", choices=sorted(WORKLOADS), default="standard")
    r.add_argument("--pace-ms", type=float, default=0.0, help="start decision i at i * pace after the first")
    r.add_argument("--site-host", action="store_true", help="label: the site runs on a host with no validator")
    g = sub.add_parser("grid", help="run the pending runs of the whole grid (resumable)")
    g.add_argument("--sizes", default="4,7")
    g.add_argument("--runs", type=int, default=3)
    g.add_argument("--decisions", type=int, default=100)
    g.add_argument("--slow-s", type=float, default=2.0)
    g.add_argument("--deployment", default="local")
    g.add_argument("--budget-s", type=float, default=0.0, help="stop starting runs after this many seconds")
    g.add_argument("--out", required=True)
    s = sub.add_parser("summarize")
    s.add_argument("--out", required=True)
    rec = sub.add_parser("record", help="registry rows per cell")
    rec.add_argument("--out", required=True)
    rec.add_argument("--label", required=True, help="deployment label in the row ids (local, oracle)")
    rec.add_argument("--stated-build", default=None)
    rec.add_argument("--stated-status", default=None)
    rec.add_argument("--metrics", default=None, help="comma-separated metric keys (default all; the 30-cell grid "
                     "was recorded with the original nine)")
    args = ap.parse_args()
    if args.cmd == "run":
        return cmd_run(args)
    if args.cmd == "grid":
        return cmd_grid(args)
    if args.cmd == "record":
        return cmd_record(args)
    return cmd_summarize(args)


if __name__ == "__main__":
    sys.exit(main())
