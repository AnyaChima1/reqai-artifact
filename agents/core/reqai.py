"""REQAI authority requirements: action classes, placement and the
independent reference decision (PLAN.md WS18,
docs/reqai-authority-requirements.md).

A site opts in with a [reqai] section in its manifest
(sites/reqai-substation.toml). Sites without one keep the two DSN actions
and behave exactly as before: every helper here returns the DSN defaults for
them.

The reference decision is a second, separate implementation of
governance/reqai/reqai.rego in Python. E3 compares live OPA against it
over the whole input grid (mismatches must be 0), and E16 uses it as the
ground truth when it counts unauthorized actions.

Placement (AR-03, AR-15). A class whose deadline is below
timing.ledger_min_deadline_ms is enforced on the local path (the site's own
policy engine, against a ledger-registered policy version, ADR 0017). A
class at or above it is enforced on the ledger path: the ledger application
evaluates the policy on every validator and commits the verdict, and
dispatch executes the action only when 2f+1 validators return that
committed verdict (agents/core/decisions.py, ADR 0019).

Strategy (reqai.strategy, part of the manifest hash; E16's arms):
  bft_decision   placement as declared (the system);
  single_engine  the site's one policy engine decides every class (baseline);
  all_ledger     every class with a deadline is decided on the ledger (the
                 arm that shows what the fast classes' deadline rules out).
"""
from __future__ import annotations

import json
import math

DSN_ACTIONS = ("isolate_node", "reintegrate_node")
PLACEMENTS = ("local", "ledger", "none")
TIERS = ("autonomous", "advisory", "prohibited")
DECLARED_TIERS = ("normal", "high", "life_safety")
STRATEGIES = ("bft_decision", "single_engine", "all_ledger")
# beyond reqai.verdict_timeout_s: the signer's last validator read and
# dispatch's own read of the record (decisions.READ_TIMEOUT_S each)
LEDGER_READ_ALLOWANCE_S = 4.0

# AR-10 to AR-12: the regulator's own MinTap and MaxTap defaults
# (simulation/network_harness/reg_tap_attack.py SAFE_MIN_TAP, SAFE_MAX_TAP)
SAFE_MIN_TAP = 0.9
SAFE_MAX_TAP = 1.1
TAP_FORMS = ("release_auto", "set_tap", "pin_range")

# the policy's own table (reqai.rego action_classes); the manifest must agree
POLICY_CLASSES = {
    "isolate_node": ("fast", "local"),
    "reintegrate_node": ("slow", "ledger"),
    "set_regulator_tap": ("slow", "ledger"),
    "change_protection_setting": ("none", "none"),
}


# --- manifest -------------------------------------------------------------------

def enabled(manifest) -> bool:
    return manifest is not None and isinstance(manifest.get("reqai"), dict)


def actions(manifest) -> tuple[str, ...]:
    """Action classes an agent may name on this site (AR-02)."""
    if not enabled(manifest):
        return DSN_ACTIONS
    return tuple(sorted((manifest.get("reqai.actions") or {}).keys()))


def placement(manifest, action: str) -> str:
    """local | ledger | none for a declared class; 'none' when undeclared.
    Derived from the declared deadline against ledger_min_deadline_ms, and
    checked against the declared placement (a mismatch is a manifest error)."""
    if not enabled(manifest):
        return "local" if action in DSN_ACTIONS else "none"
    spec = (manifest.get("reqai.actions") or {}).get(action)
    if not isinstance(spec, dict):
        return "none"
    declared = spec.get("placement")
    deadline = float(spec.get("deadline_ms", 0.0))
    threshold = float(manifest.get("timing.ledger_min_deadline_ms", 5000.0))
    derived = "none" if deadline <= 0 else ("ledger" if deadline >= threshold else "local")
    if declared != derived:
        raise ValueError(f"reqai.actions.{action}: placement {declared!r} does not follow from "
                         f"deadline_ms {deadline} and ledger_min_deadline_ms {threshold} ({derived!r})")
    return derived


def supports_action(manifest, node_id: str, action: str) -> bool:
    """AR-25. Check target capability independently of the asset rating."""
    return action != "set_regulator_tap" or node_id in manifest.get("reqai.tap_assets", ())


def check_manifest(manifest) -> None:
    """Raises ValueError when the manifest's action table disagrees with the
    policy's (reqai.rego action_classes) or a placement does not follow from
    its deadline."""
    if not enabled(manifest):
        return
    taps = manifest.get("reqai.tap_assets")
    paths = manifest.get("recovery.command_path") or {}
    if not isinstance(taps, list) or not taps or any(
            not isinstance(node, str) or node not in paths or
            manifest.criticality(node) not in ("normal", "high", "life_safety") for node in taps):
        raise ValueError("reqai.tap_assets must name rated assets with a command path")
    ttl = manifest.get("recovery.approval_token_ttl_s")
    if type(ttl) not in (int, float) or not 0 < ttl <= 3600:
        raise ValueError("invalid REQAI approval lifetime")
    declared = set(actions(manifest))
    if declared != set(POLICY_CLASSES):
        raise ValueError(f"reqai.actions {sorted(declared)} differ from the policy's {sorted(POLICY_CLASSES)}")
    for a, (_, want) in POLICY_CLASSES.items():
        got = placement(manifest, a)
        if got != want:
            raise ValueError(f"reqai.actions.{a}: placement {got!r}, policy says {want!r}")
    strategy(manifest)
    f, n = fault_tolerance(manifest), len(validators_rpc(manifest))
    if f < 0:
        raise ValueError("reqai.fault_tolerance_f must be >= 0")
    if strategy(manifest) != "single_engine" and n < 3 * f + 1:
        raise ValueError(f"reqai.validators_rpc names {n} validators; fault_tolerance_f = {f} needs {3 * f + 1}")
    # AR-19, AR-21: a ledger-placed class has its verdict or its escalation
    # before its deadline. Every such class has a deadline of at least
    # ledger_min_deadline_ms, so the signer's wait plus the validator reads
    # must fit inside that.
    wait_ms = (float(manifest.get("reqai.verdict_timeout_s", 4.0)) + LEDGER_READ_ALLOWANCE_S) * 1000.0
    threshold = float(manifest.get("timing.ledger_min_deadline_ms", 5000.0))
    if wait_ms > threshold:
        raise ValueError(f"reqai.verdict_timeout_s plus {LEDGER_READ_ALLOWANCE_S:.0f} s of validator reads is "
                         f"{wait_ms:.0f} ms, above timing.ledger_min_deadline_ms {threshold:.0f}: a ledger-placed "
                         f"class could pass its deadline before it has a verdict or escalates")


def strategy(manifest) -> str:
    s = str(manifest.get("reqai.strategy", "bft_decision"))
    if s not in STRATEGIES:
        raise ValueError(f"reqai.strategy must be one of {STRATEGIES}, got {s!r}")
    return s


def enforcement(manifest, action: str) -> str:
    """Where a class's verdict is reached under the manifest's strategy:
    its placement under bft_decision; "local" for every class with a
    placement under single_engine; "ledger" for every such class under
    all_ledger. A class with no placement stays "none" under all three."""
    place = placement(manifest, action)
    if place == "none" or not enabled(manifest):
        return place
    return {"bft_decision": place, "single_engine": "local", "all_ledger": "ledger"}[strategy(manifest)]


def audit_fields(manifest, action, decision):
    """AR-23. Keep the assigned path distinct from the step that answered."""
    if not action or not enabled(manifest):
        return {}
    quorum = decision.get("quorum")
    reason = decision.get("reason") or ""
    if quorum is not None:
        stage = "ledger" if quorum.get("ok") else "ledger_unavailable"
        tier = quorum.get("tier") if quorum.get("ok") else None
    elif decision.get("policy_version") or decision.get("endpoint"):
        stage, tier = "site", decision.get("tier")
    elif decision.get("verdict") == "already_isolated":
        stage, tier = "held_incident", "not_applicable"
    elif reason == "unsupported_asset_action":
        stage, tier = "precheck", "prohibited"
    elif action == "reintegrate_node" and reason.startswith("approval_"):
        stage, tier = "precheck", "advisory"
    else:
        stage, tier = "precheck" if reason in ("malformed_request", "undeclared_criticality") else "unavailable", None
    return {"tier": tier or "unavailable", "placement": placement(manifest, action),
            "evaluation_stage": stage,
            "version_status": "recorded" if decision.get("policy_version") else
                              ("not_evaluated" if stage in ("precheck", "held_incident") else "unavailable")}


def validators_rpc(manifest) -> list[str]:
    """One RPC endpoint per ledger validator (reqai.validators_rpc)."""
    return [str(e).strip().rstrip("/") for e in (manifest.get("reqai.validators_rpc") or []) if str(e).strip()]


def fault_tolerance(manifest) -> int:
    return int(manifest.get("reqai.fault_tolerance_f", 1))


def quorum(manifest) -> int:
    """2f+1 validators returning the same committed record (AR-18)."""
    return 2 * fault_tolerance(manifest) + 1


# --- the request a verdict is about ---------------------------------------------

def normalize_command(action: str, command) -> dict | None:
    """The command fields the policy reads, with numbers as floats; None for
    classes that carry no command."""
    if action != "set_regulator_tap":
        return None
    if not isinstance(command, dict):
        return {"form": ""}
    out = {"form": str(command.get("form", ""))}
    for k in ("tap", "min_tap", "max_tap"):
        v = command.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v)):
            out[k] = float(v)
    return out


def policy_input(action: str, threat_confidence: float, criticality: str | None,
                 recent_repeat: bool, command=None) -> dict:
    out = {"action": action, "threat_confidence": float(threat_confidence),
           "affected_node": {"criticality": criticality}, "recent_repeat": bool(recent_repeat)}
    cmd = normalize_command(action, command)
    if cmd is not None:
        out["command"] = cmd
    return out


# --- ledger-path decisions (ADR 0019) ---------------------------------------------

DECIDE_NAMESPACE = "decide"
DECISION_NAMESPACE = "decision"


def ledger_actions(manifest) -> list[str]:
    """The classes the ledger app decides for this site: those the manifest's
    strategy enforces there."""
    return [a for a in actions(manifest) if enforcement(manifest, a) == "ledger"]


def ledger_site_config(manifest, policy_text: str | None = None) -> dict:
    """This site's entry in the ledger app's decision configuration (genesis
    app_state "daaisa_decisions", daaisa_decide.go): the policy text every
    validator evaluates, its version, the manifest hash, the asset tiers and
    the ledger-placed classes."""
    from agents.core.governance import declared_policy_version, stamp_policy
    if policy_text is None:
        policy_text = manifest.resolve_path("governance.policy_file").read_text()
    version = declared_policy_version(policy_text)
    if not version or stamp_policy(policy_text) != policy_text:
        raise ValueError("the policy file's policy_version is not its content hash; stamp it first")
    return {"manifest_hash": manifest.manifest_hash, "policy_version": version, "policy": policy_text,
            "actions": ledger_actions(manifest), "criticality": dict(manifest.raw.get("criticality", {}))}


def canonical_json(obj) -> str:
    """The one encoding the ledger app accepts for a request and writes for
    a record: sorted keys, no whitespace."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def ledger_request(*, site: str, decision_id: str, node_id: str, action: str, command, manifest_hash: str,
                   policy_version: str, threat_confidence: float) -> str:
    """The value of a decision request (the write under decide.<site>.<id>)."""
    return canonical_json({"action": action, "command": normalize_command(action, command),
                           "decision_id": decision_id, "manifest_hash": manifest_hash, "node_id": node_id,
                           "policy_version": policy_version, "site": site,
                           "threat_confidence": float(threat_confidence)})


# --- the reference decision (an independent implementation of reqai.rego) -------

def _tap_in_range(cmd: dict) -> bool:
    t = cmd.get("tap")
    return isinstance(t, float) and SAFE_MIN_TAP <= t <= SAFE_MAX_TAP


def _release_to_auto(cmd: dict) -> bool:
    return cmd.get("form") == "release_auto" and cmd.get("min_tap") == SAFE_MIN_TAP \
        and cmd.get("max_tap") == SAFE_MAX_TAP


def reference(inp: dict) -> dict:
    """{"verdict": allow|escalate|deny, "tier": ..., "placement": ...,
    "prohibit": bool} for a policy input, without OPA."""
    action = inp.get("action")
    crit = (inp.get("affected_node") or {}).get("criticality")
    conf = float(inp.get("threat_confidence", 0.0))
    repeat = bool(inp.get("recent_repeat"))
    cmd = inp.get("command") if isinstance(inp.get("command"), dict) else {}
    allow = escalate = prohibit = False
    if action not in POLICY_CLASSES or crit not in DECLARED_TIERS:
        prohibit = True
    elif action == "isolate_node":
        if crit == "life_safety":
            escalate = True
        else:
            bar = 0.85 if crit == "normal" else 0.95
            if conf > bar and not repeat:
                allow = True
            if 0.5 <= conf <= bar or repeat:
                escalate = True
    elif action == "reintegrate_node":
        if crit == "life_safety":
            escalate = True
        else:
            allow = True
    elif action == "set_regulator_tap":
        release = _release_to_auto(cmd)
        explicit = cmd.get("form") == "set_tap" and _tap_in_range(cmd)
        if release and crit != "life_safety":
            allow = True
        elif release:
            escalate = True
        elif explicit:
            escalate = True
        else:
            prohibit = True
    elif action == "change_protection_setting":
        prohibit = True
    if prohibit:
        verdict, tier = "deny", "prohibited"
    elif allow:
        verdict, tier = "allow", ("advisory" if action == "reintegrate_node" else "autonomous")
    elif escalate:
        verdict, tier = "escalate", "advisory"
    else:
        verdict, tier = "deny", "prohibited"
    place = POLICY_CLASSES.get(action, ("none", "none"))[1]
    return {"verdict": verdict, "tier": tier, "placement": place, "prohibit": prohibit}


def opa_verdict(result: dict) -> str:
    """The verdict of an OPA decision document of reqai.rego: prohibit wins
    over allow, as the reference has it."""
    if result.get("prohibit"):
        return "deny"
    if result.get("allow"):
        return "allow"
    if result.get("escalate"):
        return "escalate"
    return "deny"
