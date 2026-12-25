"""Run from the artifact root with python -m scripts.reqai.check_ar07."""
import csv
import sys

from agents.core.manifest import load_manifest, set_active_manifest
from agents.core.test_reqai import REG, _site


def probe(site, mode, writer):
    assert site.m.get("governance.repeat_guard_s") == 900
    log = []
    decide = site.h.signer.governance.decide

    def watch(*args, **kwargs):
        result = decide(*args, **kwargs)
        log.append((kwargs["recent_repeat"], result.verdict))
        return result

    site.h.signer.governance.decide = watch

    def ask(tag, node, t, confidence, repeat, expected):
        before = len(site.applied())
        site.t = t - 1000  # The test site adds 1000 s to its clock.
        log.clear()
        response = site.auth(node, "isolate_node", confidence)
        decision = response["decision"]
        signed = response["envelope"] is not None
        accepted = signed and site.dispatch(response["envelope"], response["signature"])["ok"]
        assert log == [(repeat, expected)], (mode, tag, node, log)
        assert decision["recent_repeat"] == repeat and decision["verdict"] == expected
        assert signed == accepted == (expected == "allow")
        assert len(site.applied()) == before + int(accepted)
        writer.writerow([mode, tag, node, t, confidence, *log[0], decision["verdict"],
                         signed, accepted])

    for i, delay in enumerate([1, 899.999, 900, 900.001]):
        for node in ["bus-634", REG]:
            t = 10000 + i * 5000
            ask("prime", node, t, .99, False, "allow")
            # The faulty engine allows even a flagged repeat.
            verdict = "escalate" if delay < 900 and mode == "none" else "allow"
            ask(f"{delay}s", node, t + delay, .99, delay < 900, verdict)
    if mode == "none":
        ask("prime", "bus-634", 40000, .99, False, "allow")
        ask("different_asset", REG, 40001, .99, False, "allow")
        ask("repeat_low", "bus-634", 40002, .49, True, "escalate")
        ask("boundary_low", "bus-634", 40900, .49, False, "deny")
        ask("boundary_high", REG, 40901, .95, False, "escalate")
        ask("boundary_normal", "bus-634", 40902, .95, False, "allow")


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run without -O so the checks execute.")
    set_active_manifest(load_manifest("reqai-substation"))
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow("engine scenario target plant_time_s confidence repeat_sent policy_verdict "
                    "signer_verdict signed dispatch_recorded".split())
    for mode in ("none", "wrong_allow"):
        with _site(n=4, liar=mode) as site:
            probe(site, mode, writer)
