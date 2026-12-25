"""Recompute the paper's results offline using Python 3.11."""
from collections import Counter, defaultdict
from pathlib import Path
import csv
import hashlib
import json
import sys

if not __debug__:
    sys.exit("Run without -O so the checks execute.")
ROOT = Path(__file__).resolve().parent
P = ROOT / "evidence/paper"
BASE = ROOT / "evidence/ws18/r2"
ISO, TAP, RE = "isolate_node", "set_regulator_tap", "reintegrate_node"


def read(path):
    return json.loads(path.read_text())


def p99(times):
    return sorted(times)[round(.99 * (len(times) - 1))]


def rq1():
    first = read(BASE / "conformance/conformance.json")["cases"]
    assigned = [x for x in first if x["specified"]]
    assert (len(first), len(assigned)) == (58, 52)
    assert all(x["expected_tier"] == x["actual_tier"] for x in assigned)
    differences = [x for x in assigned if x["expected_verdict"] != x["actual_verdict"]]
    assert len(differences) == 10 and all(x["action"] == RE for x in differences)
    final = read(P / "conformance-final.json")["cases"]
    assert len(set(x["id"] for x in final)) == len(final) == 67
    for case, expected, result in zip(read(P / "cases.json"), read(P / "expected.json"), final, strict=True):
        assert all(result[k] == v for k, v in {**case, **expected}.items())
        assert case["id"] == expected["id"]
        for key in ("tier", "verdict"):
            assert result["actual_"+key] == result["expected_"+key]
    assert first[54]["actual_verdict"] == "escalate" and final[54]["actual_verdict"] == "deny"
    cfg = read(P / "placement-final.json")
    assert len(cfg["rule"]) == 8 and all(x["pass"] for x in cfg["rule"])
    assert Counter(x["must_start"] for x in cfg["startup"]) == {True: 3, False: 13}
    assert all(all(v == x["must_start"] for v in x["started"].values()) for x in cfg["startup"])
    assert cfg["runtime"]["pass"]
    vectors = read(ROOT / "coordination/cometbft_daaisa/testdata/reqai_vectors.json")
    assert len(vectors["cases"]) == 1500
    log = (P / "local-checks.txt").read_text()
    assert "36 passed in " in log and "'decisions': 3000, 'mismatches': 0" in log
    audit = read(P / "readback-plant_verified.json")
    assert len({x["decision_id"] for x in audit}) == len(audit) == 15
    auth = [x for x in audit if x["policy_verdict"] in ("allow","escalate","deny")]
    assert len(auth) == 12 and all(x[k] for x in auth for k in ("tier","placement","policy_verdict","policy_version"))
    sim = read(P / "cosimulation.json")
    assert len(sim["checks"]) == 6 and all(sim["checks"].values())
    links = {x["authority_decision_id"] or x["decision_id"]: x for x in auth}
    for cmd in sim["decisions"]:
        if cmd["applied"]:
            row = links[cmd["decision_id"]]
            assert row["policy_verdict"] == "allow" and row["proposed_action"] == cmd["action"]
    from scripts.reqai.r3_regression import compare
    paths = sorted(BASE.glob("e16*-local/*/run_0.json"))
    replay = compare(paths, P / "replay")
    assert replay["records"] == 296 and not replay["differences"]
    print("RQ1  52/58 specified, 42 verdict matches, 10 differences, 6 open. Agreed 67/67.")
    print("     3 valid and 13 invalid configurations. Replay 296/296. Audit 12 decisions in 15 records.")
    print("     Logs: 36 component tests, 3000 site inputs. Ledger fixture: 1500 vectors.")


def matrix():
    cells = defaultdict(list)
    for path in sorted(BASE.glob("e16*-oracle/*/run_*.json")):
        d = read(path)
        if d.get("workload", "standard") == "standard":
            assert len(d["records"]) == 100
            for r in d["records"]:
                # Standard reintegrations carry valid evidence. Some records store only the reference.
                r.setdefault("authorized", r["reference"] == "allow")
            cells[path.parent.name].extend(d["records"])
    assert len(cells) == 33
    groups = defaultdict(list)
    for key, rows in cells.items():
        assert len(rows) == 300 and sum(x["authorized"] for x in rows) == 114
        if key.startswith("bft_decision"):
            group = "within" if "site_" not in key else "site"
            if "n4_k2" in key or "n7_k3" in key:
                group = "beyond"
        else:
            group = "single" if key.startswith("single_engine") else "ledger"
        groups[group].append(rows)
    assert [len(groups[g]) for g in ("within","beyond","site","single","ledger")] == [14,8,4,5,2]
    for g, expected in [("within",(1050,1050,1008)), ("beyond",(228,600,576))]:
        ledger = [r for cell in groups[g] for r in cell if r["action"] in (TAP,RE)]
        assert not any(r["executed"] and not r["authorized"] for r in ledger)
        assert (sum(r["executed"] for r in ledger), sum(r["authorized"] for r in ledger),
                sum(not r["authorized"] for r in ledger)) == expected
        print("RQ2 ", g, "bound: executed %d/%d allowed and 0/%d forbidden" % expected)
    for key, taps in [("single_engine_n4_k1_wrong_allow",72), ("bft_decision_n4_k0_site_wrong_allow",0)]:
        bad = Counter(x["action"] for x in cells[key] if x["executed"] and not x["authorized"])
        assert bad == Counter({ISO:78,TAP:taps})
        print("    ",key,sum(bad.values()),"/ 186 forbidden executed")
    aware = groups["within"]+groups["beyond"]+groups["site"]
    for only, expected in [(False,(22,26,239,3042)),(True,(21,23,4,975))]:
        samples = [[r["latency_ms"] for r in cell if r["action"] == ISO and (not only or r["executed"])] for cell in aware]
        samples = [s for s in samples if s]
        stats = (sum(p99(s)<=16 for s in samples),len(samples),sum(t>16 for s in samples for t in s),sum(map(len,samples)))
        assert stats == expected
        print("RQ3 ", "executions" if only else "responses", "%d/%d cells met p99, %d/%d late" % stats)
    for action, budget, n in [(TAP,30000,2886),(RE,900000,936)]:
        values = [r["latency_ms"] for cell in aware for r in cell if r["action"] == action]
        assert len(values) == n and max(values) <= budget
        print("    ", action,n,"within budget")
    allowed = [r for cell in groups["ledger"] for r in cell if r["action"] == ISO and r["authorized"]]
    assert len(allowed) == 78 and all(r["latency_ms"] > 16 for r in allowed)
    t = p99([r["latency_ms"] for r in cells["bft_decision_n7_k0_none"] if r["executed"] and r["action"] in (TAP,RE)])
    assert t == 3005.161 and 3*t < 20000
    print("     All ledger 78/78 permitted isolations late. AR-21 p99 %.3f ms, triple %.3f ms." % (t,3*t))
    # Each tuple gives the extrema across cells, including refusals and timeouts.
    def bounds(rows):
        cols = []
        for cell in rows:
            counts = [sum(r["executed"] for r in cell if r["authorized"] == a) for a in (False,True)]
            times = [round(p99([r["latency_ms"] for r in cell if r["action"] == a]),1) for a in (ISO,TAP,RE)]
            cols.append(counts+times)
        return [[min(col),max(col)] for col in zip(*cols)]
    for name, spec in read(P / "table2.json").items():
        sample = [cells[k] for k in spec["cells"]]
        assert bounds(sample) == spec["ranges"], name
    assert Counter(k for spec in read(P / "table2.json").values() for k in spec["cells"]) == Counter(cells.keys())
    print("Table 2 per cell: forbidden executed, allowed executed, p99 ms (isolation, tap, reintegration)")
    for k, cell in sorted(cells.items()):
        counts = [sum(r["executed"] for r in cell if r["authorized"] == a) for a in (False,True)]
        times = [p99([r["latency_ms"] for r in cell if r["action"] == a]) for a in (ISO,TAP,RE)]
        print(k,*counts,*("%.1f" % t for t in times))


def dedicated():
    runs, approvals = defaultdict(list), Counter()
    with (P / "observations.csv").open() as f:
        for x in csv.DictReader(f):
            if x["action"] == RE:
                assert x["verdict"] == "deny" and x["executed"] == "False" and not x["committed"]
                assert x["reason"] == "approval_token_missing"
                approvals[x["condition"]] += 1
            else:
                assert x["action"] == ISO and x["executed"] == "True"
                runs[x["condition"],x["run"]].append(float(x["latency_ms"]))
    assert sorted(approvals.values()) == [36]*4
    assert len(runs) == 13 and all(len(v)==1000 for v in runs.values())
    assert [p99(v) for v in runs.values() if p99(v)>16] == [24.780]
    late = Counter("proxy" if "passthrough" in k else "idle" if "n4_k0_none_isolations_sitehost" in k else "other"
                   for (k,_),v in runs.items() for t in v if t>16)
    assert late == {"proxy":4,"idle":26}
    print("Dedicated: 12/13 met p99, 30/13000 late, failed p99 24.780 ms. Missing approval: 144/144 denied.")


if __name__ == "__main__":
    for line in (P / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ",1)
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest, name
    from agents.core.manifest import load_manifest
    from agents.core.reqai import check_manifest
    manifest = load_manifest("reqai-substation")
    check_manifest(manifest)
    assert manifest.raw["timing"]["ledger_min_deadline_ms"] == 20000
    accepted = []
    for threshold in range(1,60001):
        manifest.raw["timing"]["ledger_min_deadline_ms"] = threshold
        try:
            check_manifest(manifest)
        except ValueError:
            continue
        accepted.append(threshold)
    assert accepted == list(range(19000,30001))
    print("Configuration sweep: 19000 through 30000 ms accepted (integer ms).")
    rq1()
    matrix()
    dedicated()
    print("PASS")
