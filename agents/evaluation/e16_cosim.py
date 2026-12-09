"""WS18, D2: one end-to-end co-simulation run on the REQAI manifest that
takes both placements (PLAN.md WS18; ADR 0019).

The plant is the full-stack co-simulation (agents/full_stack_integration_test.py:
PyDSS + HELICS + network harness, FDI on bus 634, GOOSE spoof on load 671),
the site is sites/reqai-substation.toml under strategy bft_decision, and the
ledger is a fresh chain of four validators running the DAAISA ledger
application (agents/evaluation/reqai_stack.py). One pass:

  local path   the reflex graph isolates bus-634 on detection; the signer
               decides on the site's own policy engine and no validator is
               asked;
  ledger path  (a) while the plant runs, the action graph proposes
               set_regulator_tap, release to automatic control, for
               regulator-reg1; (b) the recovery graph proposes
               reintegrate_node for bus-634 with the operator's approval.
               Each executes only on the verdict the validators committed,
               which the dispatch service in the relay reads for itself.

Phases, as the full-stack test: a declared calibration run (quiet plant,
ungoverned), then the governed attack run on the calibration it produced.
The manifest of the attack run differs from sites/reqai-substation.toml in
the calibration file, the detector measurement and the chain's validator
endpoints; its hash is recorded and is the one the chain's genesis carries.

Checks, each pass/fail in result.json:
  infrastructure        every process exited cleanly
  local_isolation       bus-634 isolation applied by the relay, decided
                        locally, with no committed record for its decision id
  ledger_regulator      the regulator command executed, its record with
                        verdict "allow" is on 2f+1 validators, and the relay
                        published the range to the plant
  ledger_reintegration  the restoration executed and its record with the
                        verdict is on 2f+1 validators
  audit_complete        every audit record the agent submitted is on the ledger

Run: agents/.venv/bin/python -m agents.evaluation.e16_cosim [--out DIR]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from agents import full_stack_integration_test as fsi  # noqa: E402
from agents.evaluation import reqai_stack  # noqa: E402
from agents.evaluation.registry import run_provenance  # noqa: E402

REGULATOR = "regulator-reg1"
RELEASE = {"form": "release_auto", "min_tap": 0.9, "max_tap": 1.1}
ISOLATION_TOPIC = "agent.isolate.Load634a.kw"


def site_edit(cal_file: Path):
    """The manifest change of the attack run: the run's own calibration and
    the detector measurement the full-stack test uses."""
    def edit(text: str) -> str:
        for old, new in (('calibration_file = "agents/perception/calibration/cosim-ieee13.json"',
                          f'calibration_file = "{cal_file}"'),
                         ('measurement = "hybrid"', 'measurement = "zscore"')):
            if text.count(old) != 1:
                raise RuntimeError(f"sites/{reqai_stack.SITE}.toml: expected one {old!r}")
            text = text.replace(old, new)
        return text
    return edit


def jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()] if path.exists() else []


def propose_regulator_release(manifest):
    """The callback of the attack run: once the relay has applied the
    reflex isolation of bus-634, the action graph proposes the regulator
    command through the same signer and dispatch service."""
    def during(folder: Path, auth) -> dict:
        from agents import graph
        from agents.core.manifest import set_active_manifest
        ack = folder / "commands.applied.json"
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            try:
                if ISOLATION_TOPIC in (json.loads(ack.read_text()).get("commands") or {}):
                    break
            except (OSError, ValueError):
                pass
            time.sleep(0.2)
        else:
            return {"error": "bus-634 was not isolated within 300 s"}
        os.environ.update(auth.env)
        set_active_manifest(manifest)
        app = graph.build_action_graph()
        t0 = time.perf_counter()
        out = app.invoke({"telemetry": {"node_id": REGULATOR, "session_elapsed_s": 0.0},
                          "proposed_action": "set_regulator_tap", "proposed_command": RELEASE,
                          "anomaly_score": 0.9,
                          "detection": {"detector_id": manifest.get("detector.measurement"),
                                        "calibration_hash": manifest.calibration_hash}})
        return {"decision_id": out.get("decision_id"), "enforcement": out.get("enforcement"),
                "policy_verdict": out.get("policy_verdict"), "authorization": out.get("authorization"),
                "dispatch_result": out.get("dispatch_result"), "latency_s": time.perf_counter() - t0}
    return during


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=ROOT / "results/ws18/e16_cosim/latest")
    ap.add_argument("--pace", type=float, default=0.2)
    ap.add_argument("--validators", type=int, default=4)
    args = ap.parse_args()
    args.out = args.out.resolve()   # the plant processes run in other directories
    gaps = reqai_stack.missing()
    if gaps:
        print("e16_cosim needs " + ", ".join(gaps), file=sys.stderr)
        return 2
    if args.out.exists():
        shutil.rmtree(args.out)
    args.out.mkdir(parents=True)
    result = {"experiment": "E16-cosim", "provenance": run_provenance(), "checks": {}}

    def finish() -> int:
        result["passed"] = bool(result["checks"]) and all(result["checks"].values())
        (args.out / "result.json").write_text(json.dumps(result, indent=2, default=str))
        print(json.dumps({"checks": result["checks"], "passed": result["passed"],
                          "decisions": result.get("decisions")}, indent=1, default=str))
        return 0 if result["passed"] else 1

    # Phase 1: declared calibration procedure, as the full-stack test (quiet
    # plant, operator-commanded isolation half way, ungoverned, no ledger).
    capture = args.out / "capture.jsonl"
    cal = fsi.run_episode(args.out / "calibration_run", site=ROOT / "sites" / f"{reqai_stack.SITE}.toml",
                          fdi_profile=fsi.QUIET_FDI, goose_profile=fsi.QUIET_GOOSE, ledger_rpc="", pace=args.pace,
                          deception=False, ungoverned=True,
                          agent_args=["--duration-s", fsi.PLANT_DURATION_S - fsi.STEP_S, "--capture-features",
                                      capture, "--calibration-isolate-at-s", fsi.CAL_ISOLATE_AT_S])
    result["calibration_run"] = cal
    result["checks"]["calibration"] = bool(cal.get("ok")) and capture.exists()
    if not result["checks"]["calibration"]:
        return finish()
    cal_file = fsi.write_calibration(args.out, capture)

    # Phase 2: the governed attack run on a fresh chain whose genesis carries
    # this manifest's decision configuration.
    from agents.core import decisions, reqai
    with reqai_stack.stack(n=args.validators, strategy="bft_decision", edit=site_edit(cal_file)) as st:
        m = st.manifest
        shutil.copy(st.work / "site" / f"{reqai_stack.SITE}.toml", args.out / "site.toml")
        result.update(manifest_hash=m.manifest_hash, chain_id=st.chain_id, validators=st.n, quorum=reqai.quorum(m),
                      strategy=reqai.strategy(m),
                      enforcement={a: reqai.enforcement(m, a) for a in reqai.actions(m)})
        folder = args.out / "attack_run"
        run = fsi.run_episode(folder, site=st.work / "site" / f"{reqai_stack.SITE}.toml",
                              fdi_profile=fsi.FDI_PROFILE, goose_profile=fsi.GOOSE_PROFILE,
                              ledger_rpc=",".join(st.rpcs), pace=args.pace, deception=False, ungoverned=False,
                              during=propose_regulator_release(m),
                              agent_args=["--duration-s", fsi.AGENT_LOOP_S, "--heal-bus634",
                                          "--bus634-calibration-key", "fullstack-bus634",
                                          "--verify-calibration-key", "fullstack-bus634-isolated",
                                          "--verify-max-sim-time-s", fsi.PLANT_DURATION_S])
        result["attack_run"] = run
        result["checks"]["infrastructure"] = bool(run.get("ok"))
        # every command the relay's binding applied, each read back from the validators
        rows = []
        for c in jsonl(folder / "commands.applied.jsonl"):
            q = decisions.read_committed(m, str(c.get("decision_id")))
            rec = q["record"] or {}
            rows.append({"decision_id": c.get("decision_id"), "node_id": c.get("node_id"), "action": c.get("action"),
                         "enforcement": reqai.enforcement(m, c.get("action")), "applied": c.get("applied"),
                         "sim_time_s": c.get("sim_time_s"), "committed": q["ok"], "validators": q["count"],
                         "need": q["need"], "committed_verdict": rec.get("verdict"),
                         "committed_tier": rec.get("tier")})
        result["decisions"] = rows
        result["rejected_proposals"] = st.rejected_proposals()
        for i in range(st.n):
            shutil.copy(st.procs.log_dir / f"cometbft{i}.log", args.out / f"cometbft{i}.log")

    def of(node, action):
        return [r for r in rows if r["node_id"] == node and r["action"] == action and r["applied"]]

    iso, reg, rest = of("bus-634", "isolate_node"), of(REGULATOR, "set_regulator_tap"), of("bus-634", "reintegrate_node")
    result["checks"]["local_isolation"] = bool(iso) and all(
        r["enforcement"] == "local" and not r["committed"] and r["validators"] == 0 for r in iso)
    published = jsonl(folder / "regulator_commands.jsonl")
    result["regulator_published"] = published
    side = run.get("during") or {}
    result["checks"]["ledger_regulator"] = (
        len(reg) == 1 and reg[0]["enforcement"] == "ledger" and reg[0]["committed"]
        and reg[0]["committed_verdict"] == "allow" and reg[0]["decision_id"] == side.get("decision_id")
        and (side.get("dispatch_result") or {}).get("ok") is True
        and any(p["command"] == RELEASE and p["published"] for p in published))
    result["checks"]["ledger_reintegration"] = bool(rest) and all(
        r["enforcement"] == "ledger" and r["committed"] and r["committed_verdict"] in ("allow", "escalate")
        for r in rest)
    audit_path = folder / "audit_report.json"
    audit = json.loads(audit_path.read_text()) if audit_path.exists() else None
    result["audit"] = audit
    result["checks"]["audit_complete"] = bool(audit) and audit["unexplained"] == [] and audit["total"] > 0 \
        and audit["on_ledger"] == audit["total"]
    return finish()


if __name__ == "__main__":
    sys.exit(main())
