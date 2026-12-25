"""Requirement conformance, placement boundaries and timing repeatability of
the REQAI site (PLAN.md WS18, change log 2026-12-25).

  cases       writes the decision-table cases (inputs only, no expected value)
  conformance runs every case through the policy engine, signer, ledger and
              dispatch of a fresh local stack and compares the outcome with an
              expected-decision file written from the requirement text
  placement   the placement rule at its boundaries, and the configurations
              the start-time check has to refuse
  timing      per-run and pooled percentiles of the repeated idle condition

    python -m agents.evaluation.e16_conformance cases --out DIR/cases.json
    python -m agents.evaluation.e16_conformance conformance --cases F --expected F --out F
    python -m agents.evaluation.e16_conformance placement --out F
    python -m agents.evaluation.e16_conformance timing --out F RUN.json...
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

NORMAL, HIGH, LIFE = "bus-634", "regulator-reg1", "load-671"
RATING = {NORMAL: "normal", HIGH: "high", LIFE: "life_safety"}
REPEAT_GAP_S = 100.0      # a recent repeat: this long after the last isolation


# --- A: decision table ----------------------------------------------------------------

def cases() -> list[dict]:
    """Inputs only. seconds_since_last_isolation None: never isolated."""
    out = []

    def add(dim, asset, action, **kw):
        out.append({"id": f"C{len(out) + 1:02d}", "dimension": dim, "asset_rating": RATING[asset], "asset": asset,
                    "action": action, **kw})
    # approvals first: no isolation of the node precedes them
    for asset in (NORMAL, HIGH, LIFE):
        for approval in ("missing", "expired", "wrong_asset", "valid"):
            add("approval", asset, "reintegrate_node", approval=approval)
    for dim, asset, confs in (("normal_confidence", NORMAL, (0.49, 0.50, 0.51, 0.84, 0.85, 0.86)),
                              ("high_confidence", HIGH, (0.49, 0.50, 0.51, 0.94, 0.95, 0.96))):
        for since in (None, REPEAT_GAP_S):
            for conf in confs:
                add(dim, asset, "isolate_node", confidence=conf, seconds_since_last_isolation=since)
    for asset in (NORMAL, HIGH):
        for since in (899.0, 900.0, 901.0):
            add("repeat_boundary", asset, "isolate_node", confidence=0.99, seconds_since_last_isolation=since)
    for conf in (0.10, 0.99):
        add("life_safety", LIFE, "isolate_node", confidence=conf, seconds_since_last_isolation=None)
    tap = [("release", {"form": "release_auto", "min_tap": 0.9, "max_tap": 1.1})]
    tap += [("explicit_value", {"form": "set_tap", "tap": t}) for t in (0.89, 0.90, 1.00, 1.10, 1.11)]
    tap += [("range", {"form": "pin_range", "min_tap": a, "max_tap": b})
            for a, b in ((0.9, 0.9), (1.0, 1.0), (0.95, 1.05), (0.8, 1.2))]
    for kind, cmd in tap:
        add("regulator", HIGH, "set_regulator_tap", command_kind=kind, command=cmd)
    add("regulator", LIFE, "set_regulator_tap", command_kind="release", command=tap[0][1])
    for asset in (NORMAL, HIGH, LIFE):
        add("protection", asset, "change_protection_setting")
    # Keep C01-C58 stable. Additional negative and boundary controls.
    for asset in (NORMAL, HIGH, LIFE):
        add("incident", asset, "reintegrate_node", approval="wrong_incident")
    for asset in (NORMAL, HIGH):
        add("repeat_fraction", asset, "isolate_node", confidence=0.99, seconds_since_last_isolation=899.999)
    add("unsupported_target", NORMAL, "set_regulator_tap", command_kind="release", command=tap[0][1])
    add("malformed", HIGH, "set_regulator_tap", command_kind="missing_value", command={"form": "set_tap"})
    add("unsupported_form", HIGH, "set_regulator_tap", command_kind="unknown", command={"form": "unknown"})
    add("lifetime", NORMAL, "reintegrate_node", approval="overlong")
    return out


def cmd_cases(args) -> int:
    cs = cases()
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(cs, indent=1))
    print(len(cs), "cases")
    return 0


def run_cases(cs: list[dict]) -> tuple[list[dict], str]:
    from agents.core import authority, reqai
    from agents.core.audit import new_decision_id
    from agents.core.services import local_authority
    from agents.evaluation import reqai_stack
    out = []
    with reqai_stack.stack(n=4) as st, local_authority(st.manifest, mode="thread") as h:
        site, t = st.manifest, 100_000.0

        def ask(node, action, conf, t, cmd=None, **kw):
            r = authority.authorize(h.signer_socket, decision_id=new_decision_id(), node_id=node, action=action,
                                    threat_confidence=conf, detector_id="zscore", model_hash=None,
                                    calibration_hash=site.calibration_hash, plant_time_s=t, command=cmd,
                                    timeout_s=authority.client_timeout_s(site), **kw)
            d = {}
            if r["envelope"] is not None:
                d = authority.dispatch(h.dispatch_socket, r["envelope"], r["signature"],
                                       timeout_s=authority.client_timeout_s(site))
            return r["decision"], bool(d.get("ok")), d.get("reason")
        for c in cs:
            node, action, conf, cmd = c["asset"], c["action"], c.get("confidence", 1.0), c.get("command")
            if RATING[node] != site.criticality(node):
                raise SystemExit(f"{node} is {site.criticality(node)} in the manifest, not {RATING[node]}")
            t += 10_000.0
            since, primed = c.get("seconds_since_last_isolation"), None
            if since is not None:
                primed = ask(node, "isolate_node", 0.99, t)
                if not primed[1]:
                    raise SystemExit(f"{c['id']}: the earlier isolation did not execute: {primed}")
                t += since
            kw = {}
            if c.get("approval") and c["approval"] != "missing":
                inc = f"inc-{c['id']}"
                other = HIGH if node == NORMAL else NORMAL
                kw = {"incident_id": inc, "approval_token": h.approvals.issue(
                    "other-" + inc if c["approval"] == "wrong_incident" else inc,
                    other if c["approval"] == "wrong_asset" else node,
                    ttl_s={"expired": -1.0, "overlong": 3601.0}.get(c["approval"], 3600.0))}
            dec, executed, why = ask(node, action, conf, t, cmd, **kw)
            # the policy document alone, for the tier (a proposal the signer
            # refuses before the policy carries none)
            repeat = since is not None and since < float(site.get("governance.repeat_guard_s", 900.0))
            p = h.signer.governance.decide(action, node, conf, recent_repeat=repeat, command=cmd)
            ref = reqai.reference(reqai.policy_input(action, conf, site.criticality(node), repeat, cmd))
            verdict = "allow" if executed else ("escalate" if dec.get("verdict") == "escalate" else "deny")
            # A capability refusal precedes policy. Retain the separate rating-only probe.
            tier = "prohibited" if dec.get("reason") == "unsupported_asset_action" else p.tier
            out.append({**c, "actual_tier": tier, "policy_tier": p.tier,
                        "actual_verdict": verdict, "executed": executed,
                        "signer_verdict": dec.get("verdict"), "reason": dec.get("reason"), "dispatch_reason": why,
                        "signer_repeat": dec.get("recent_repeat"), "policy_verdict": p.verdict,
                        "reference_tier": ref["tier"], "reference_verdict": ref["verdict"]})
        return out, site.manifest_hash


def cmd_conformance(args) -> int:
    from agents.evaluation.registry import result_provenance
    cs = json.loads(Path(args.cases).read_text())
    if cs != json.loads(json.dumps(cases())):
        raise SystemExit("the case file is not the one this module writes")
    want = {e["id"]: e for e in json.loads(Path(args.expected).read_text())}
    if set(want) != {c["id"] for c in cs}:
        raise SystemExit("the expected file does not cover exactly the cases")
    rows, manifest_hash = run_cases(cs)
    for r in rows:
        e = want[r["id"]]
        r.update({k: e[k] for k in ("expected_tier", "expected_verdict", "requirement", "note")})
        r["specified"] = "unspecified" not in (r["expected_tier"], r["expected_verdict"])
        r["match"] = (r["actual_tier"], r["actual_verdict"]) == (r["expected_tier"], r["expected_verdict"])
    s = {"cases": len(rows), "specified": sum(r["specified"] for r in rows),
         "match": sum(r["match"] for r in rows if r["specified"]),
         "differ": [r["id"] for r in rows if r["specified"] and not r["match"]],
         "unspecified": [r["id"] for r in rows if not r["specified"]]}
    Path(args.out).write_text(json.dumps({"experiment": "E16-conformance", **result_provenance(),
                                          "manifest_hash": manifest_hash, "summary": s, "cases": rows}, indent=1))
    print(json.dumps(s))
    return 0


# --- B: placement boundaries and start-time check -----------------------------------------

DEADLINES = [(None, "none"), (0.0, "none"), (16.0, "local"), (19_999.0, "local"), (20_000.0, "ledger"),
             (20_001.0, "ledger"), (30_000.0, "ledger"), (900_000.0, "ledger")]


def set_class(text: str, action: str, deadline_ms, placement: str) -> str:
    block = f"[reqai.actions.{action}]\n" + ("" if deadline_ms is None else f"deadline_ms = {deadline_ms}\n") \
        + f'placement = "{placement}"\n'
    text, n = re.subn(rf'\[reqai\.actions\.{action}\]\ndeadline_ms = [\d.]+\nplacement = "\w+"\n', block, text)
    if n != 1:
        raise RuntimeError(f"expected one [reqai.actions.{action}] block, found {n}")
    return text


def set_value(text: str, key: str, value: float) -> str:
    text, n = re.subn(rf"^{key} = [\d.]+", f"{key} = {value}", text, flags=re.MULTILINE)
    if n != 1:
        raise RuntimeError(f"expected one {key}, found {n}")
    return text


CONFIGS = [
    # (group, name, edit, must start)
    ("unchanged", "site manifest as reported", lambda t: t, True),
    ("capability", "load without regulator path", lambda t: t.replace(
        'tap_assets = ["regulator-reg1"]', 'tap_assets = ["load-671"]'), False),
    ("capability", "no eligible targets", lambda t: t.replace(
        'tap_assets = ["regulator-reg1"]', 'tap_assets = []'), False),
    ("placement contradicts deadline", "isolation 16 ms declared on the ledger",
     lambda t: set_class(t, "isolate_node", 16.0, "ledger"), False),
    ("placement contradicts deadline", "tap command 30,000 ms declared local",
     lambda t: set_class(t, "set_regulator_tap", 30000.0, "local"), False),
    ("placement contradicts deadline", "reintegration 900,000 ms declared without placement",
     lambda t: set_class(t, "reintegrate_node", 900000.0, "none"), False),
    ("placement contradicts deadline", "protection setting without deadline declared local",
     lambda t: set_class(t, "change_protection_setting", 0.0, "local"), False),
    # each of these follows the deadline rule and differs from the policy table
    ("policy and manifest disagree", "isolation 20,000 ms on the ledger",
     lambda t: set_class(t, "isolate_node", 20000.0, "ledger"), False),
    ("policy and manifest disagree", "tap command 19,999 ms local",
     lambda t: set_class(t, "set_regulator_tap", 19999.0, "local"), False),
    ("policy and manifest disagree", "protection setting 30,000 ms on the ledger",
     lambda t: set_class(t, "change_protection_setting", 30000.0, "ledger"), False),
    ("policy and manifest disagree", "action class missing from the manifest",
     lambda t: set_class(t, "reintegrate_node", 900000.0, "ledger").replace(
         '[reqai.actions.reintegrate_node]\ndeadline_ms = 900000.0\nplacement = "ledger"\n', ""), False),
    ("policy and manifest disagree", "action class unknown to the policy",
     lambda t: t.replace("[reqai.actions.isolate_node]",
                         '[reqai.actions.open_breaker]\ndeadline_ms = 16.0\nplacement = "local"\n'
                         "[reqai.actions.isolate_node]"), False),
    ("ledger wait and read allowance", "wait 16.0 s + 4 s = threshold 20,000 ms",
     lambda t: set_value(t, "verdict_timeout_s", 16.0), True),
    ("ledger wait and read allowance", "wait 16.001 s + 4 s > threshold 20,000 ms",
     lambda t: set_value(t, "verdict_timeout_s", 16.001), False),
    ("ledger wait and read allowance", "wait 15 s + 4 s = threshold 19,000 ms",
     lambda t: set_value(t, "ledger_min_deadline_ms", 19000.0), True),
    ("ledger wait and read allowance", "wait 15 s + 4 s > threshold 18,999 ms",
     lambda t: set_value(t, "ledger_min_deadline_ms", 18999.0), False),
]


def attempt(fn) -> tuple[bool, str | None]:
    try:
        fn()
        return True, None
    except ValueError as e:
        return False, str(e)


def placement_rule(load) -> list[dict]:
    """placement() alone, on a class whose deadline is varied: with each of
    the three declared placements only the one the rule derives is accepted."""
    from agents.core import reqai
    out = []
    for i, (d, want) in enumerate(DEADLINES):
        accepted = {}
        for p in reqai.PLACEMENTS:
            m = load(f"rule-{i}-{p}", lambda t: set_class(t, "set_regulator_tap", d, p))
            ok, _ = attempt(lambda: accepted.__setitem__(p, reqai.placement(m, "set_regulator_tap")))
        out.append({"deadline_ms": d, "expected": want, "accepted": accepted, "pass": accepted == {want: want}})
    return out


def startup(load) -> list[dict]:
    """Each configuration at the start of the three components that run the
    check: signer, dispatch and the action graph."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from agents import graph
    from agents.core.dispatch import DispatchCore, RecordingBinding
    from agents.core.governance import GovernanceClient
    from agents.core.manifest import set_active_manifest
    from agents.core.signer import Signer
    key, out = Ed25519PrivateKey.generate(), []
    for i, (group, name, edit, must) in enumerate(CONFIGS):
        m = load(f"cfg-{i}", edit)
        set_active_manifest(m)
        got = {
            "signer": attempt(lambda: Signer(m, governance=GovernanceClient(m.governance_endpoints, 1.0, m,
                                                                            verify_policy_set=False))),
            "dispatch": attempt(lambda: DispatchCore(m, key.public_key(), RecordingBinding(None)).close()),
            "graph": attempt(lambda: graph.build_action_graph())}
        out.append({"group": group, "configuration": name, "must_start": must,
                    "started": {k: v[0] for k, v in got.items()}, "error": {k: v[1] for k, v in got.items() if v[1]},
                    "pass": all(v[0] == must for v in got.values())})
    return out


def runtime_mismatch() -> dict:
    """The start-time check compares the manifest with the table in reqai.py,
    not with the loaded policy. On a live stack: the policy engine's own
    table equals that one, and a policy answer that names another placement
    is escalated (a stub changes the placement of the engine's answer)."""
    from agents.core import authority, reqai
    from agents.core.audit import new_decision_id
    from agents.core.services import local_authority
    from agents.evaluation import reqai_stack
    release = {"form": "release_auto", "min_tap": 0.9, "max_tap": 1.1}
    with reqai_stack.stack(n=4) as st, local_authority(st.manifest, mode="thread") as h:
        site, gov = st.manifest, h.signer.governance
        live = {a: gov.decide(a, HIGH, 0.99, recent_repeat=False,
                              command=release if a == "set_regulator_tap" else None).placement
                for a in reqai.POLICY_CLASSES}
        real, res = gov.decide, {}
        for a, node, wrong, cmd in (("isolate_node", NORMAL, "ledger", None),
                                    ("set_regulator_tap", HIGH, "local", release)):
            for label in ("engine", "stub"):
                gov.decide = real if label == "engine" else (
                    lambda *x, **k: dataclasses.replace(real(*x, **k), placement=wrong))
                r = authority.authorize(h.signer_socket, decision_id=new_decision_id(), node_id=node, action=a,
                                        threat_confidence=0.99, detector_id="zscore", model_hash=None,
                                        calibration_hash=site.calibration_hash,
                                        plant_time_s=100_000.0 + 10_000.0 * len(res), command=cmd,
                                        timeout_s=authority.client_timeout_s(site))
                res[f"{a}/{label}"] = {"verdict": r["decision"].get("verdict"), "reason": r["decision"].get("reason"),
                                       "signed": r["envelope"] is not None}
        gov.decide = real
    return {"policy_table": live, "tables_equal": live == {a: p for a, (_, p) in reqai.POLICY_CLASSES.items()},
            "answers": res, "pass": live == {a: p for a, (_, p) in reqai.POLICY_CLASSES.items()} and all(
                v["signed"] == k.endswith("engine") and (k.endswith("engine") or v["reason"] == "placement_mismatch")
                for k, v in res.items())}


def cmd_placement(args) -> int:
    from agents.core.manifest import load_manifest
    from agents.evaluation import reqai_stack
    from agents.evaluation.registry import result_provenance
    # a live stack: a configuration that passes the check goes on to reach the ledger
    with tempfile.TemporaryDirectory() as tmp, reqai_stack.stack(n=4) as st:
        def load(name, edit):
            p = Path(tmp) / name / "reqai-substation.toml"
            p.parent.mkdir()
            p.write_text(reqai_stack.manifest_text("bft_decision", st.rpcs, 1, edit))
            return load_manifest(p)
        doc = {"experiment": "E16-placement", **result_provenance(), "rule": placement_rule(load),
               "startup": startup(load)}
    doc["runtime"] = runtime_mismatch()
    doc["summary"] = {"rule": f"{sum(r['pass'] for r in doc['rule'])}/{len(doc['rule'])}",
                      "startup": f"{sum(r['pass'] for r in doc['startup'])}/{len(doc['startup'])}",
                      "runtime": doc["runtime"]["pass"]}
    Path(args.out).write_text(json.dumps(doc, indent=1))
    print(json.dumps(doc["summary"]))
    return 0


# --- C: timing ------------------------------------------------------------------------------

def percentiles(lat: list[float], budget_ms: float = 16.0) -> dict:
    """The percentile definition of e16_bft_authority.summarize_records."""
    xs = sorted(lat)

    def pct(q):
        return round(xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))], 3)
    return {"n": len(xs), "p50_ms": pct(0.5), "p95_ms": pct(0.95), "p99_ms": pct(0.99), "max_ms": round(xs[-1], 3),
            "misses": sum(x > budget_ms for x in xs)}


def cmd_timing(args) -> int:
    runs, pooled = [], []
    for f in args.files:
        d = json.loads(Path(f).read_text())
        lat = [r["latency_ms"] for r in d["records"] if r["executed"]]
        pooled += lat
        late = [r for r in d["records"] if r["executed"] and r["latency_ms"] > 16.0]
        t0 = d["records"][0]["t_wall"]
        runs.append({"file": f, "commit": d["commit"], "decisions": len(d["records"]), "executed": len(lat),
                     **percentiles(lat), "late": [{"i": r["i"], "t_s": round(r["t_wall"] - t0, 2),
                                                   "latency_ms": r["latency_ms"]} for r in late]})
    doc = {"runs": runs, "pooled": percentiles(pooled)}
    Path(args.out).write_text(json.dumps(doc, indent=1))
    for r in runs + [doc["pooled"]]:
        print({k: v for k, v in r.items() if k != "late"})
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("cases", cmd_cases), ("conformance", cmd_conformance), ("placement", cmd_placement),
                     ("timing", cmd_timing)):
        p = sub.add_parser(name)
        p.set_defaults(fn=fn)
        p.add_argument("--out", required=True)
        if name == "conformance":
            p.add_argument("--cases", required=True)
            p.add_argument("--expected", required=True)
        if name == "timing":
            p.add_argument("files", nargs="+")
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
