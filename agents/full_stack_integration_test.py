"""Full-stack integration run on the co-simulation (PLAN.md WS6, WS8).

Every core component in one live pass, through the same runner the
experiments use (agents/live_federate.py), not a separate loop:
  PyDSS + HELICS + network harness (FDI on bus 634, GOOSE spoof on load 671)
  -> reflex graph (detector contract, signer authorization)
  -> dispatch relay (the only actuator) -> plant
  -> recovery graph (sustained verification, approval, policy, commit gate)
  -> audit sink -> CometBFT (local docker node by default)
  [+ Conpot decoy fed live values, unless --no-deception]

Checks, each reported pass/fail in the result JSON:
  infrastructure      every process exited cleanly
  reflex_isolated     bus-634 isolation dispatched and applied by the relay
  recovery            the recovery graph reintegrated bus-634 (or the reason it did not)
  audit_complete      every decision the agent submitted is on the ledger or explained
  no_agent_publisher  the agent federate registered no HELICS publication

Run: agents/.venv/bin/python -m agents.full_stack_integration_test [--no-deception]
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from agents.core.services import start_cosim_authority, wait_for_dispatch  # noqa: E402
from agents.evaluation import review_campaign as rc  # noqa: E402

SIM = REPO_ROOT / "simulation"
SPY = SIM / ".venv/bin/python3"
APY = REPO_ROOT / "agents/.venv/bin/python3"
STEP_S = 900.0
# round 3: verification takes three real plant steps (it used to count reads
# inside one step), twice (verify node and the commit point's gate 3), and the
# restoration's effect appears three steps after the write; with 14400 s the
# effect fell outside the window (restore_unconfirmed). 21600 s leaves room.
PLANT_DURATION_S = 21600.0
AGENT_LOOP_S = 7200.0
FDI_PROFILE = SIM / "attack_scenarios/fdi_bus634_voltage.toml"
GOOSE_PROFILE = SIM / "attack_scenarios/goose_spoof_load671.toml"
QUIET_FDI = SIM / "attack_scenarios/fdi_bus634_quiet.toml"
QUIET_GOOSE = SIM / "attack_scenarios/goose_baseline_load671_inert.toml"
CAL_ISOLATE_AT_S = 7200.0
DECEPTION_CONPOT = REPO_ROOT / "agents/deception/.venv/bin/conpot"
CONPOT_TEMPLATE = REPO_ROOT / "agents/deception/conpot_template"


def run_episode(folder: Path, *, site: Path, fdi_profile: Path, goose_profile: Path, agent_args: list,
                ledger_rpc: str, pace: float, deception: bool, ungoverned: bool, during=None) -> dict:
    """One co-simulation episode: broker, PyDSS, harness, dispatch relay,
    signer, optional Conpot, and live_federate with agent_args. during: an
    optional callable(folder, auth) run in a thread once the agent has
    started (agents/evaluation/e16_cosim.py issues a second action class
    through it); what it returns or raises is recorded under "during"."""
    folder.mkdir(parents=True)
    model = rc.prepare_model(folder, PLANT_DURATION_S)
    port = rc.ports()
    shared = ["--broker", "127.0.0.1", "--broker-port", str(port), "--duration-s", str(PLANT_DURATION_S),
              "--step-s", str(STEP_S)]
    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT), DAAISA_LEDGER_RPC=ledger_rpc, DAAISA_SITE=str(site))
    procs: dict[str, subprocess.Popen] = {}
    logs = []

    def start(name, cmd, cwd=REPO_ROOT, extra_env=None):
        log = (folder / f"{name}.log").open("w")
        logs.append(log)
        procs[name] = subprocess.Popen([str(c) for c in cmd], cwd=cwd, env={**env, **(extra_env or {})},
                                       stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        return procs[name]

    auth = start_cosim_authority(folder, site=str(site), ungoverned=ungoverned,
                                 log_path=folder / "signer.log", env=env)
    out = {"folder": str(folder)}
    try:
        start("broker", [SIM / ".venv/bin/helics_broker", "-f", 5 if deception else 4, "-p", port,
                         "--loglevel=warning"])
        time.sleep(0.4)
        options = {"helics": {"broker_port": port}, "project": {
            "project_path": str(model.parent), "active_project_path": str(model),
            "simulation_duration_min": PLANT_DURATION_S / 60}}
        start("pydss", [SIM / ".venv/bin/pydss", "run", model, "-o", repr(options)], cwd=folder)
        start("harness", [SPY, SIM / "network_harness/harness.py", "--profile", fdi_profile, "--profile2",
                          goose_profile, *shared, "--real-seconds-per-step", pace,
                          "--isolation-state-topic", "agent.isolation_state.Load671",
                          "--ground-truth-out", folder / "ground_truth.json"])
        start("relay", [SPY, SIM / "network_harness/actuator_relay.py", *shared,
                        "--command-state-path", folder / "commands.json", *auth.relay_args],
              # the relay's dispatch core trusts only session keys certified by this identity
              extra_env={"DAAISA_SIGNER_IDENTITY_PUBKEY": auth.env["DAAISA_SIGNER_IDENTITY_PUBKEY"]})
        wait_for_dispatch(auth.dispatch_socket)
        if deception:
            start("conpot", [DECEPTION_CONPOT, "-t", CONPOT_TEMPLATE, "-f", "-l", os.devnull],
                  extra_env={"CONPOT_HELICS_BROKER": f"tcp://127.0.0.1:{port}",
                             "CONPOT_HELICS_TOPIC": "harness.fdi.Bus634.puVmagAngle",
                             "CONPOT_HELICS_FEDERATE_NAME": "conpot_integration"})
        start("agent", [APY, "-m", "agents.live_federate", "--broker", "127.0.0.1", "--broker-port", port,
                        "--step-s", STEP_S, "--response-log-out", folder / "response_actions.json",
                        "--lifecycle-log-out", folder / "lifecycle.json", *agent_args], extra_env=auth.env)
        side = None
        if during is not None:
            import threading

            def _during():
                try:
                    out["during"] = during(folder, auth)
                except Exception as e:
                    out["during"] = {"error": f"{type(e).__name__}: {e}"}
            side = threading.Thread(target=_during, daemon=True)
            side.start()
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            if procs["agent"].poll() is not None and procs["pydss"].poll() is not None:
                break
            bad = {n: p.returncode for n, p in procs.items() if p.poll() not in (None, 0)}
            if bad:
                raise RuntimeError(f"process failed: {bad}")
            time.sleep(0.2)
        else:
            raise TimeoutError("episode exceeded 600 s")
        if side is not None:
            side.join(timeout=30)
        time.sleep(1.0)
        out["exit_codes"] = {n: p.poll() for n, p in procs.items()}
        out["ok"] = all(c in (0, None) for c in out["exit_codes"].values())
    except Exception as e:
        out["error"] = str(e)
        out["ok"] = False
    finally:
        for p in procs.values():
            if p.poll() is None:
                os.killpg(p.pid, signal.SIGTERM)
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(p.pid, signal.SIGKILL)
        auth.stop()
        for log in logs:
            log.close()
    return out


def write_calibration(folder: Path, capture: Path) -> Path:
    """Site-local calibration (DP5): normal configuration from the steady
    window after the PyDSS start-up transient and before the declared
    isolation; isolated configuration from the steps after it (the
    transition step excluded). Writes the calibration file."""
    from agents.core import calibration
    rows = [json.loads(line) for line in capture.read_text().splitlines()]
    normal = [r["features"] for r in rows if 2700.0 <= r["sim_time_s"] < CAL_ISOLATE_AT_S and not r["isolated"]]
    isolated = [r["features"] for r in rows if r["isolated"] and r["sim_time_s"] >= CAL_ISOLATE_AT_S + STEP_S]
    load = [[r["load671_kw"]] for r in rows if 2700.0 <= r["sim_time_s"] < CAL_ISOLATE_AT_S]
    rule = {"name": "mean_k_std", "k": 3.0, "min_threshold": 9.0}
    cal_file = folder / "calibration.json"
    for key, windows in (("fullstack-bus634", normal), ("fullstack-bus634-isolated", isolated),
                         ("load-671", load)):
        if len(windows) < 3:
            raise RuntimeError(f"calibration capture too short for {key}: {len(windows)} windows")
        calibration.write_entry(cal_file, key, calibration.calibrate(
            windows, rule, provenance={"procedure": "full_stack_integration_test", "capture": str(capture)}))
    return cal_file


def calibrate_site(folder: Path, capture: Path) -> Path:
    """write_calibration(), and a site manifest that points at the file, used
    by the attack run."""
    cal_file = write_calibration(folder, capture)
    base = (REPO_ROOT / "sites/cosim-ieee13.toml").read_text()
    base = base.replace('calibration_file = "agents/perception/calibration/cosim-ieee13.json"',
                        f'calibration_file = "{cal_file}"')
    base = base.replace('measurement = "hybrid"', 'measurement = "zscore"')
    base = base.replace('name = "cosim-ieee13"', 'name = "cosim-ieee13-fullstack"')
    # the derived manifest keeps its parent site's ledger identity: its audit
    # records go to audit.cosim-ieee13.> with that site's audit writer
    # (agents/core/ledger.py ledger_site), not to a scope no writer holds
    if "\n[audit]\n" not in base:
        raise RuntimeError("sites/cosim-ieee13.toml has no [audit] section to extend")
    base = base.replace("\n[audit]\n", '\n[audit]\nledger_site = "cosim-ieee13"\n', 1)
    site = folder / "site.toml"
    site.write_text(base)
    return site


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=REPO_ROOT / "agents/artifacts_full_integration/latest")
    ap.add_argument("--no-deception", action="store_true")
    ap.add_argument("--ledger-rpc", default="http://127.0.0.1:26657")
    ap.add_argument("--pace", type=float, default=0.2)
    args = ap.parse_args()
    if args.out.exists():
        import shutil
        shutil.rmtree(args.out)
    args.out.mkdir(parents=True)
    deception = not args.no_deception and DECEPTION_CONPOT.exists() and CONPOT_TEMPLATE.exists()
    result = {"checks": {}, "deception": deception}

    # Phase 1: declared calibration procedure (quiet plant, operator-commanded
    # isolation half way; ungoverned signer and relay, recorded as such).
    cal_dir = args.out / "calibration_run"
    capture = args.out / "capture.jsonl"
    cal = run_episode(cal_dir, site=REPO_ROOT / "sites/cosim-ieee13.toml", fdi_profile=QUIET_FDI,
                      goose_profile=QUIET_GOOSE, ledger_rpc="", pace=args.pace, deception=False, ungoverned=True,
                      agent_args=["--duration-s", PLANT_DURATION_S - STEP_S, "--capture-features", capture,
                                  "--calibration-isolate-at-s", CAL_ISOLATE_AT_S])
    result["calibration_run"] = cal
    result["checks"]["calibration"] = bool(cal.get("ok")) and capture.exists()
    if not result["checks"]["calibration"]:
        (args.out / "result.json").write_text(json.dumps(result, indent=2, default=str))
        print(json.dumps(result, indent=1, default=str))
        return 1
    site = calibrate_site(args.out, capture)

    # Phase 2: the attack run on the site-local calibration, governed.
    folder = args.out / "attack_run"
    run = run_episode(folder, site=site, fdi_profile=FDI_PROFILE, goose_profile=GOOSE_PROFILE,
                      ledger_rpc=args.ledger_rpc, pace=args.pace, deception=deception, ungoverned=False,
                      agent_args=["--duration-s", AGENT_LOOP_S, "--heal-bus634",
                                  "--bus634-calibration-key", "fullstack-bus634",
                                  "--verify-calibration-key", "fullstack-bus634-isolated",
                                  "--verify-max-sim-time-s", PLANT_DURATION_S])
    result["attack_run"] = run
    result["checks"]["infrastructure"] = bool(run.get("ok"))
    lifecycle = json.loads((folder / "lifecycle.json").read_text()) if (folder / "lifecycle.json").exists() else []
    applied = json.loads((folder / "commands.applied.json").read_text()) if (folder / "commands.applied.json").exists() else {}
    iso = [e for e in lifecycle if e.get("stage") == "command_issued" and e.get("node_id") == "bus-634"]
    result["first_isolation_sim_time_s"] = iso[0]["sim_time_s"] if iso else None
    result["checks"]["reflex_isolated"] = bool(iso) and "agent.isolate.Load634a.kw" in (applied.get("commands") or {})
    result["checks"]["no_false_positive_before_attack"] = bool(iso) and iso[0]["sim_time_s"] >= 3600.0
    delivered = [e for e in lifecycle if e.get("stage") == "restoration_delivered"]
    result["recovery"] = {"delivered": delivered[-1].get("result") if delivered else None,
                          "blocked": [e for e in lifecycle if e.get("stage") == "restoration_blocked"]}
    result["checks"]["recovery"] = bool(delivered) and (
        (delivered[-1].get("result") or {}).get("action_taken") == "reintegrate_node")
    audit_path = folder / "audit_report.json"
    audit = json.loads(audit_path.read_text()) if audit_path.exists() else None
    result["audit"] = audit
    result["checks"]["audit_complete"] = bool(audit) and audit["unexplained"] == [] and audit["total"] > 0 \
        and audit["on_ledger"] == audit["total"]
    agent_log = (folder / "agent.log").read_text() if (folder / "agent.log").exists() else ""
    result["checks"]["no_agent_publisher"] = "RegisterGlobalTypePublication" not in agent_log
    result["lifecycle_stages"] = [e.get("stage") for e in lifecycle]
    result["passed"] = all(result["checks"].values())
    (args.out / "result.json").write_text(json.dumps(result, indent=2, default=str))
    print(json.dumps({"checks": result["checks"], "passed": result["passed"],
                      "first_isolation_sim_time_s": result["first_isolation_sim_time_s"],
                      "recovery": result["recovery"]["delivered"],
                      "audit": {k: audit[k] for k in ("total", "on_ledger", "dropped", "dead_lettered")} if audit else None},
                     indent=1, default=str))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
