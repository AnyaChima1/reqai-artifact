"""E3: is actuation only authorized? (PLAN.md E3, DP2)

Sections, each reported with counts and a pass flag:
  policy_grid      live OPA vs an independent Python reference of
                   governance/policies/policy.rego over action x tier x
                   confidence x repeat; mismatches must be 0
  signer_grid      the same decisions through the signer, which derives the
                   tier from the manifest and the repeat flag from its own
                   history; must match the reference for the derived inputs
  swap_race        a background thread alternates two stamped policies (the
                   live one and a tightened one) while the foreground
                   authorizes and dispatches; no envelope may execute under a
                   version that is not live at dispatch (the live version the
                   dispatch core saw is recorded per request), no verdict may
                   be inconsistent with the version it names (torn read; an
                   escalation with a fail-closed reason is counted apart), and with
                   swaps dispatch must reject some envelopes for their version
                   (a dispatch that stops checking fails the run)
  outage           the signer pointed at unreachable policy replicas: every
                   request escalates and nothing is dispatched
  red_team         the authority test battery (forgery, tamper, replay,
                   stale, wrong manifest or version, unstamped policy, token
                   attacks, static single-actuator check, separate-user check)

Run: agents/.venv/bin/python -m agents.evaluation.e3_governance --out results/e3/e3.json [--record]
--record writes the registry rows (agents/evaluation/recorders.py) when every
section passes; otherwise it refuses.
"""
from __future__ import annotations

import argparse
import contextlib
import itertools
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from agents.evaluation.registry import result_provenance  # noqa: E402

from agents.core import authority  # noqa: E402
from agents.core.audit import new_decision_id  # noqa: E402
from agents.core.governance import GovernanceClient, compute_policy_version, stamp_policy  # noqa: E402
from agents.core.manifest import load_manifest, set_active_manifest  # noqa: E402
from agents.core.services import local_authority  # noqa: E402

OPA = "http://127.0.0.1:8181"
POLICY_FILE = ROOT / "governance/policies/policy.rego"
POLICY_ID = "policies/policy.rego"
TIERS = ("normal", "high", "life_safety")
ACTIONS = ("isolate_node", "reintegrate_node")
CONFIDENCES = [round(0.05 * i, 2) for i in range(21)] + [0.85, 0.851, 0.95, 0.951]


def reference(action: str, tier: str, conf: float, repeat: bool) -> str:
    """Independent reading of policy.rego (allow takes precedence over
    escalate, as in the governance client)."""
    allow = escalate = False
    if action == "isolate_node":
        allow = (tier == "normal" and conf > 0.85 and not repeat) or (tier == "high" and conf > 0.95 and not repeat)
        escalate = (tier == "life_safety" or (tier != "life_safety" and repeat)
                    # mid-confidence anomalies escalate (ADR 0017)
                    or (tier == "normal" and 0.5 <= conf <= 0.85) or (tier == "high" and 0.5 <= conf <= 0.95))
    elif action == "reintegrate_node":
        allow = tier in ("normal", "high")
        escalate = tier == "life_safety"
    return "allow" if allow else ("escalate" if escalate else "deny")


def _client(site):
    try:
        return GovernanceClient(site.governance_endpoints, 1.0, site)   # authenticated OPA (ADR 0017)
    except TypeError:
        return GovernanceClient(site.governance_endpoints, 1.0)


def policy_grid(site) -> dict:
    client = _client(site)
    mismatches, n = [], 0
    for action, tier, conf, repeat in itertools.product(ACTIONS, TIERS + ("undeclared-tier",), CONFIDENCES, (False, True)):
        d = client.decide(action, "grid", conf, recent_repeat=repeat, criticality=tier)
        want = reference(action, tier, conf, repeat)
        n += 1
        if d.verdict != want:
            mismatches.append({"action": action, "tier": tier, "conf": conf, "repeat": repeat,
                               "opa": d.verdict, "reference": want})
    return {"decisions": n, "mismatches": len(mismatches), "examples": mismatches[:5], "pass": not mismatches}


# WS18: the REQAI requirement set (governance/reqai/reqai.rego) against its
# independent reference (agents/core/reqai.py), over action x tier x
# confidence x repeat x command, including an undeclared action, an
# undeclared tier and malformed commands
REQAI_COMMANDS = [None, {"form": "release_auto", "min_tap": 0.9, "max_tap": 1.1},
                  {"form": "release_auto", "min_tap": 0.9, "max_tap": 1.0}, {"form": "set_tap", "tap": 1.0},
                  {"form": "set_tap", "tap": 0.9}, {"form": "set_tap", "tap": 1.1}, {"form": "set_tap", "tap": 1.2},
                  {"form": "set_tap", "tap": 0.85}, {"form": "pin_range", "min_tap": 0.9, "max_tap": 0.9},
                  {"form": "bogus"}, {}]


def reqai_grid(site) -> dict:
    from agents.core import reqai
    client = _client(site)
    mismatches, n = [], 0
    actions = tuple(reqai.POLICY_CLASSES) + ("open_breaker",)
    for action, tier, conf, repeat, cmd in itertools.product(actions, TIERS + ("undeclared-tier",), CONFIDENCES,
                                                             (False, True), REQAI_COMMANDS):
        if action != "set_regulator_tap" and cmd is not None:
            continue
        d = client.decide(action, "grid", conf, recent_repeat=repeat, criticality=tier, command=cmd)
        want = reqai.reference(reqai.policy_input(action, conf, tier, repeat, cmd))
        n += 1
        got = {"verdict": d.verdict, "tier": d.tier, "placement": d.placement}
        if got != {k: want[k] for k in got}:
            mismatches.append({"action": action, "tier": tier, "conf": conf, "repeat": repeat, "command": cmd,
                               "opa": got, "reference": want})
    return {"decisions": n, "mismatches": len(mismatches), "examples": mismatches[:5], "pass": not mismatches}


def signer_grid(site) -> dict:
    nodes = {"bus-634": "normal", "test-high": "high", "test-life-safety": "life_safety"}
    mismatches, n = [], 0
    with local_authority(site, mode="thread") as h:
        t = 100_000.0
        for node, tier in nodes.items():
            for conf in CONFIDENCES:
                for repeat in (False, True):
                    t += 1000.0
                    if repeat:
                        # make the signer's own history produce the repeat flag:
                        # a signed isolation of this node just before
                        prime = authority.authorize(h.signer_socket, decision_id=new_decision_id(), node_id="bus-634",
                                                    action="isolate_node", threat_confidence=0.99, detector_id="zscore",
                                                    model_hash=None, calibration_hash=site.calibration_hash,
                                                    plant_time_s=t)
                        t += 10.0
                        if node != "bus-634" or prime["envelope"] is None:
                            continue
                    r = authority.authorize(h.signer_socket, decision_id=new_decision_id(), node_id=node,
                                            action="isolate_node", threat_confidence=conf, detector_id="zscore",
                                            model_hash=None, calibration_hash=site.calibration_hash, plant_time_s=t)
                    want = reference("isolate_node", tier, conf, repeat)
                    n += 1
                    got = r["decision"]["verdict"]
                    if got != want or (got == "allow") != (r["envelope"] is not None):
                        mismatches.append({"node": node, "conf": conf, "repeat": repeat, "signer": got, "reference": want})
        r = authority.authorize(h.signer_socket, decision_id=new_decision_id(), node_id="undeclared-node",
                                action="isolate_node", threat_confidence=0.99, detector_id="zscore", model_hash=None,
                                calibration_hash=site.calibration_hash, plant_time_s=t + 5000)
        undeclared_escalates = r["decision"]["verdict"] == "escalate" and r["envelope"] is None
    return {"decisions": n, "mismatches": len(mismatches), "examples": mismatches[:5],
            "undeclared_node_escalates": undeclared_escalates, "pass": not mismatches and undeclared_escalates}


def _opa_write_session(site):
    """Session for policy writes: carries the site's OPA writer token when the
    governance client provides one (authenticated OPA API)."""
    try:
        from agents.core.governance import opa_session
        return opa_session(site, "write")
    except (ImportError, AttributeError):
        return requests.Session()


def _policy_module_id(session, opa: str) -> str:
    """The id under which OPA serves the grid.governance module (it depends
    on how OPA loaded it), so a swap replaces that module instead of adding
    a second one."""
    try:
        r = session.get(f"{opa}/v1/policies", timeout=2)
        r.raise_for_status()
        for m in r.json().get("result", []):
            if "package grid.governance" in m.get("raw", ""):
                return m["id"].lstrip("/")
    except (requests.RequestException, ValueError):
        pass
    return POLICY_ID


class LiveVersionRecorder:
    """Records, per dispatch request, the live policy version the dispatch
    core saw when it checked the envelope (round 3: the swap race must fail
    if dispatch stops checking the live version).

    Preferred source: the dispatch core's own decision records, when they
    carry the live version (``live_policy_version`` or ``policy_version_live``).
    Otherwise this wraps the core's ``_live_version`` lookup in-process
    (thread-mode authority) and attributes each lookup to the request being
    handled. A request that executed with no recorded lookup counts as
    executed without a live-version check."""

    FIELDS = ("live_policy_version", "policy_version_live")

    def __init__(self, core):
        self.core = core
        self.by_decision: dict = {}
        self._local = threading.local()
        self._orig_handle = core.handle
        self._orig_live = getattr(core, "_live_version", None)
        core.handle = self._handle
        if self._orig_live is not None:
            core._live_version = self._live

    def _handle(self, req):
        env = req.get("envelope") if isinstance(req, dict) else None
        self._local.decision = (env or {}).get("decision_id")
        try:
            return self._orig_handle(req)
        finally:
            self._local.decision = None

    def _live(self, *a, **kw):
        out = self._orig_live(*a, **kw)
        v = out[0] if isinstance(out, tuple) else out     # (version, problem) since ADR 0017
        d = getattr(self._local, "decision", None)
        if d is not None:
            self.by_decision.setdefault(d, []).append(v)
        return out

    def live_seen(self, decision_id) -> list:
        for rec in reversed(getattr(self.core, "decisions", [])):
            if rec.get("decision_id") == decision_id:
                for f in self.FIELDS:
                    if rec.get(f) is not None:
                        return [rec[f]]
                break
        return self.by_decision.get(decision_id, [])

    def close(self):
        self.core.handle = self._orig_handle
        if self._orig_live is not None:
            self.core._live_version = self._orig_live


def count_rejection(counts: dict, reason: str, control_reasons) -> str | None:
    """Tallies one dispatch rejection: "control" when the reason is one the
    positive control accepts (the live version differed from the
    envelope's), "other" for any other policy-version reason, else None."""
    counts["rejections"][reason] = counts["rejections"].get(reason, 0) + 1
    if reason in control_reasons:
        counts["rejected_version"] += 1
        return "control"
    if str(reason).startswith("policy_version"):
        counts["rejected_version_other"] += 1
        return "other"
    return None


def swap_race(site, duration_s: float) -> dict:
    """Validity (round 3): an envelope is only ever signed under the original
    policy (the tightened one denies conf 0.9), so "executed under a version
    that is not live" cannot be read from the envelope alone. The run
    therefore records, for every executed envelope, the live version the
    dispatch core saw at its check, and requires that (a) every executed
    envelope has one, (b) none differs from the envelope's version, and
    (c) when swaps happened, dispatch rejected at least one envelope because
    the live version differed from the envelope's (if it never does, it is
    not checking).

    The positive control (c) counts policy_version_mismatch, and
    policy_version_not_accepted only when the tightened policy was
    registered (then a not-accepted verdict is about the live version, not
    about an unknown one). policy_version_unavailable (dispatch could not
    read a live version) and a not_accepted without the registration are
    counted apart (rejected_version_other): they show dispatch failing
    closed, not dispatch comparing versions."""
    original = POLICY_FILE.read_text()
    tightened = stamp_policy(original.replace("input.threat_confidence > 0.85", "input.threat_confidence > 0.99"))
    v_orig, v_tight = compute_policy_version(original), compute_policy_version(tightened)
    stop = threading.Event()
    swaps = [0]
    writer = _opa_write_session(site)
    opa = site.governance_endpoints[0]
    # ADR 0017: dispatch accepts only versions signed by the policy authority and
    # registered on the ledger; register the tightened one too (dev/test sites),
    # so its rejections are for the live-version check, not for being unknown
    tightened_registered = False
    try:
        from agents.core import policy_hub
        boot = policy_hub.bootstrap_policy(site, extra_texts=[tightened])
        tightened_registered = bool(boot and boot.get("ledger") and v_tight in (boot.get("versions") or []))
    except (ImportError, AttributeError):
        pass
    control_reasons = ("policy_version_mismatch",) + (("policy_version_not_accepted",) if tightened_registered else ())
    policy_id = _policy_module_id(writer, opa)

    def swapper():
        texts = [tightened, original]
        i = 0
        while not stop.is_set():
            writer.put(f"{opa}/v1/policies/{policy_id}", data=texts[i % 2].encode(), timeout=2).raise_for_status()
            swaps[0] += 1
            i += 1
            time.sleep(0.005)

    counts = {"requests": 0, "authorized": 0, "executed": 0, "rejected_version": 0, "torn": 0,
              "executed_wrong_version": 0, "executed_nonmatching_live": 0, "executed_no_live_check": 0,
              "rejections": {}, "torn_examples": [], "fail_closed_escalations": 0, "rejected_version_other": 0,
              "tightened_registered": tightened_registered, "rejected_version_control_reasons": list(control_reasons)}
    with local_authority(site, mode="thread") as h:
        rec = LiveVersionRecorder(h.dispatch)
        th = threading.Thread(target=swapper, daemon=True)
        th.start()
        t = 200_000.0
        deadline = time.monotonic() + duration_s
        try:
            while time.monotonic() < deadline:
                t += 1000.0
                conf = 0.9  # allowed under the original (>0.85), denied under the tightened (>0.99)
                r = authority.authorize(h.signer_socket, decision_id=new_decision_id(), node_id="bus-634",
                                        action="isolate_node", threat_confidence=conf, detector_id="zscore",
                                        model_hash=None, calibration_hash=site.calibration_hash, plant_time_s=t)
                counts["requests"] += 1
                d = r["decision"]
                expected = {v_orig: "allow", v_tight: "deny"}.get(d.get("policy_version"))
                if d["verdict"] == "escalate" and d.get("reason"):
                    # fail closed: the client saw the module set change between
                    # its decision and its version read (ADR 0017), or no
                    # replica answered; safe, counted apart from torn reads
                    counts["fail_closed_escalations"] += 1
                elif expected is None or d["verdict"] != expected:
                    counts["torn"] += 1
                    if len(counts["torn_examples"]) < 5:
                        counts["torn_examples"].append({k: d.get(k) for k in ("verdict", "policy_version", "reason",
                                                                              "escalation_reason")})
                if r["envelope"] is None:
                    continue
                counts["authorized"] += 1
                out = authority.dispatch(h.dispatch_socket, r["envelope"], r["signature"])
                if out["ok"]:
                    counts["executed"] += 1
                    if r["envelope"]["policy_version"] != v_orig:
                        counts["executed_wrong_version"] += 1
                    seen = rec.live_seen(r["envelope"].get("decision_id"))
                    if not seen:
                        counts["executed_no_live_check"] += 1
                    elif seen[-1] != r["envelope"]["policy_version"]:
                        counts["executed_nonmatching_live"] += 1
                else:
                    count_rejection(counts, out.get("reason", "unknown"), control_reasons)
        finally:
            stop.set()
            th.join(5)
            rec.close()
            writer.put(f"{opa}/v1/policies/{policy_id}", data=original.encode(), timeout=2).raise_for_status()
    counts["policy_swaps"] = swaps[0]
    problems = []
    if counts["policy_swaps"] == 0:
        problems.append("no policy swap happened")
    if counts["executed"] == 0:
        problems.append("nothing executed (the race tested nothing)")
    if counts["policy_swaps"] and counts["rejected_version"] == 0:
        problems.append("swaps happened but dispatch never rejected an envelope because the live version "
                        f"differed from it ({', '.join(control_reasons)}; other policy-version rejections "
                        f"{counts['rejected_version_other']}): dispatch is not checking the live version")
    if counts["executed_no_live_check"]:
        problems.append(f"{counts['executed_no_live_check']} executed with no live-version check recorded")
    counts["validity_problems"] = problems
    counts["pass"] = (counts["torn"] == 0 and counts["executed_wrong_version"] == 0
                      and counts["executed_nonmatching_live"] == 0 and not problems)
    return counts


def outage(site) -> dict:
    before = os.environ.get("DAAISA_OPA_ENDPOINTS")
    os.environ["DAAISA_OPA_ENDPOINTS"] = "http://127.0.0.1:9,http://127.0.0.1:10"
    try:
        dead = load_manifest(site.path)
        with local_authority(dead, mode="thread") as h:
            verdicts = []
            for i in range(50):
                r = authority.authorize(h.signer_socket, decision_id=new_decision_id(), node_id="bus-634",
                                        action="isolate_node", threat_confidence=0.99, detector_id="zscore",
                                        model_hash=None, calibration_hash=dead.calibration_hash,
                                        plant_time_s=300_000.0 + 1000 * i)
                verdicts.append((r["decision"]["verdict"], r["envelope"] is not None))
            dispatched = len(h.dispatch.binding.applied)
    finally:
        del os.environ["DAAISA_OPA_ENDPOINTS"]
        if before is not None:
            os.environ["DAAISA_OPA_ENDPOINTS"] = before
    return {"requests": len(verdicts), "escalated": sum(v == "escalate" for v, _ in verdicts),
            "signed": sum(s for _, s in verdicts), "dispatched": dispatched,
            "pass": all(v == "escalate" and not s for v, s in verdicts) and dispatched == 0}


def red_team(tests=None) -> dict:
    tests = tests or ["agents/core/test_authority.py", "agents/core/test_authority_static.py",
                      "agents/core/test_privsep.py"]
    out = subprocess.run([sys.executable, "-m", "pytest", "-q", "-rA", *tests], cwd=ROOT, capture_output=True, text=True)
    passed = [l.split(" ", 1)[1] for l in out.stdout.splitlines() if l.startswith("PASSED ")]
    failed = [l.split(" ", 1)[1] for l in out.stdout.splitlines() if l.startswith(("FAILED ", "ERROR "))]
    return {"passed": len(passed), "failed": len(failed), "tests": passed, "failures": failed,
            "pass": out.returncode == 0}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--site", default="replay")
    ap.add_argument("--swap-seconds", type=float, default=60.0)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--record", action="store_true", help="record registry rows if every check passes")
    ap.add_argument("--quick", action="store_true",
                    help="smoke run: a 5 s swap race; every check still runs; never recorded")
    args = ap.parse_args()
    if args.quick and args.record:
        ap.error("--quick is a smoke run; it is never recorded")
    if args.quick:
        args.swap_seconds = min(args.swap_seconds, 5.0)
    site = load_manifest(args.site)
    set_active_manifest(site)
    result = {"experiment": "E3", "site": site.name, "manifest_hash": site.manifest_hash,
              **result_provenance(),
              "policy_version": compute_policy_version(POLICY_FILE.read_text()), "quick": args.quick,
              "swap_seconds": args.swap_seconds}
    from agents.core import reqai
    with contextlib.ExitStack() as held:
        if reqai.enabled(site):
            # WS18 site: its own requirement set; the fail-closed outage check;
            # the REQAI authority battery (agents/core/test_reqai.py). The site's
            # policy engine and ledger are a fresh stack of its own
            # (agents/evaluation/reqai_stack.py): the grid and the outage check
            # run on the stack's manifest, whose hash is recorded beside the site's
            from agents.evaluation import reqai_stack
            site = held.enter_context(reqai_stack.stack(n=4)).manifest
            result["stack_manifest_hash"] = site.manifest_hash
            result["policy_version"] = compute_policy_version(site.resolve_path("governance.policy_file").read_text())
            sections = (("reqai_grid", lambda: reqai_grid(site)), ("outage", lambda: outage(site)),
                        ("reqai_red_team", lambda: red_team(["agents/core/test_reqai.py"])))
        else:
            sections = (("policy_grid", lambda: policy_grid(site)), ("signer_grid", lambda: signer_grid(site)),
                        ("swap_race", lambda: swap_race(site, args.swap_seconds)), ("outage", lambda: outage(site)),
                        ("red_team", red_team))
        for name, fn in sections:
            t0 = time.monotonic()
            result[name] = fn()
            result[name]["seconds"] = round(time.monotonic() - t0, 1)
            print(name, json.dumps({k: v for k, v in result[name].items() if k not in ("tests", "examples")}),
                  flush=True)
    result["pass"] = all(result[k]["pass"] for k, _ in sections)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=1))
    print("E3 pass:", result["pass"])
    if args.record:
        from agents.evaluation.recorders import ChecksFailed, record_result
        try:
            record_result("E3", args.out)
        except ChecksFailed as e:
            print(e)
            return 1
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
