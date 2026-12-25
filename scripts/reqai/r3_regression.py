"""Replay a short prefix of each R2 local condition and compare functional outcomes."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "evidence/ws18/r2"
FIELDS = ("i", "label", "action", "node", "reference", "reference_tier", "verdict", "executed")


def replay(path, out):
    base = json.loads(path.read_text())
    subprocess.run([sys.executable, "-m", "agents.evaluation.e16_bft_authority", "run",
                    "--out", str(out), "--strategy", base["strategy"], "--n", str(base["n"]),
                    "--faulty", str(base["faulty"]), "--mode", base["mode"],
                    "--workload", base.get("workload", "standard"), "--decisions", "8"],
                   cwd=ROOT, check=True)


def compare(paths, out):
    differences = []
    for path in paths:
        expected = json.loads(path.read_text())["records"][:8]
        actual = json.loads((out / path.parent.name / path.name).read_text())["records"]
        if len(expected) != 8 or len(actual) != 8:
            raise ValueError(f"wrong record count for {path.parent.name}")
        for old, new in zip(expected, actual):
            for key in FIELDS:
                if old[key] != new[key]:
                    differences.append(dict(cell=path.parent.name, i=old["i"], field=key,
                                            r2=old[key], r3=new[key]))
    return dict(cells=len(paths), records=8 * len(paths), fields=FIELDS, differences=differences)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--compare-only", action="store_true")
    args = parser.parse_args()
    paths = sorted(BASE.glob("e16*-local/*/run_0.json"))
    if len(paths) != 37 or len({p.parent.name for p in paths}) != 37:
        raise ValueError("expected 33 standard and four polarity conditions")
    out = args.out.resolve()
    if not args.compare_only:
        out.mkdir(parents=True, exist_ok=False)
        with ThreadPoolExecutor(args.workers) as pool:
            list(pool.map(lambda p: replay(p, out), paths))
    result = compare(paths, out)
    print(json.dumps(result, indent=2))
    return int(bool(result["differences"]))


if __name__ == "__main__":
    sys.exit(main())
