"""Writes the decision vectors the ledger app's Go tests evaluate (PLAN.md
WS18, ADR 0019): the REQAI policy text and, for every input of the E3 grid
with recent_repeat false, the verdict and tier of the independent Python
reference (agents/core/reqai.py). The Go test
(coordination/cometbft_daaisa/daaisa_decide_test.go) evaluates the same
policy with the OPA Go library inside the app and must agree on every case,
which makes it the third implementation E3 compares.

    agents/.venv/bin/python scripts/reqai/ledger_vectors.py [--check]

--check exits 1 when the committed file is not what this script writes
(agents/core/test_reqai.py runs it, so a policy change cannot leave stale
vectors behind)."""
import itertools
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from agents.core import reqai  # noqa: E402
from agents.core.governance import declared_policy_version  # noqa: E402
from agents.evaluation.e3_governance import CONFIDENCES, REQAI_COMMANDS, TIERS  # noqa: E402

OUT = ROOT / "coordination" / "cometbft_daaisa" / "testdata" / "reqai_vectors.json"
POLICY = ROOT / "governance" / "reqai" / "reqai.rego"


def build() -> str:
    text = POLICY.read_text()
    cases = []
    actions = tuple(reqai.POLICY_CLASSES) + ("open_breaker",)
    for action, tier, conf, cmd in itertools.product(actions, tuple(TIERS) + ("undeclared-tier",), CONFIDENCES,
                                                     REQAI_COMMANDS):
        if action != "set_regulator_tap" and cmd is not None:
            continue
        want = reqai.reference(reqai.policy_input(action, conf, tier, False, cmd))
        cases.append({"action": action, "criticality": tier, "threat_confidence": float(conf),
                      "command": reqai.normalize_command(action, cmd), "verdict": want["verdict"],
                      "tier": want["tier"]})
    return json.dumps({"policy": text, "policy_version": declared_policy_version(text), "cases": cases},
                      indent=1, sort_keys=True) + "\n"


if __name__ == "__main__":
    text = build()
    if "--check" in sys.argv:
        sys.exit(0 if OUT.exists() and OUT.read_text() == text else 1)
    OUT.write_text(text)
    print(f"{OUT.relative_to(ROOT)}: {len(json.loads(text)['cases'])} cases")
