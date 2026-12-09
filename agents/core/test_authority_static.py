"""Static authority checks (PLAN.md WS2 "done when", WS1 import rule).

1. Single actuator. Only the declared actuator bindings may register a
   HELICS publication on the agent's actuation topics or drive the GOOSE
   isolate actuator: the co-simulation relay and the bench GOOSE dispatch
   binding (plus the GOOSE frame encoder they use and the declared bench
   measurement instruments, which are never reported as agent results).
2. Agent runtime modules hold no actuation primitive at all.
3. Invariant 1. Nothing on the reflex call path imports the coordination
   layer, a ledger client, or the audit sink's network writers directly:
   the reflex graph may only reach the ledger through agents.core.audit's
   non-blocking submit().
"""
from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

ACTUATION_TOPIC_MARKERS = ("agent.isolate.", "agent.isolation_state.", "REAL_SWITCH_TOPIC",
                           "LOAD671_ISOLATION_STATE_TOPIC", "REGULATOR_ISOLATION_STATE_TOPIC",
                           "APPROXIMATION_TARGETS")
PUBLICATION_CALLS = ("helicsFederateRegisterGlobalTypePublication", "helicsFederateRegisterPublication",
                     "helicsFederateRegisterGlobalPublication", "helicsFederateRegisterTypePublication")
ALLOWED_BINDINGS = {
    "simulation/network_harness/actuator_relay.py",
    "hil/dispatch_binding.py",
    "hil/actuation.py",            # defines GooseActuator, used only by dispatch_binding
}
ALLOWED_PREFIXES = ("hil/instruments/", "legacy/")

AGENT_RUNTIME = [
    "agents/graph.py", "agents/live_federate.py", "agents/stack.py",
    "agents/healing/heal_graph.py", "agents/healing/plant_session.py",
    "agents/healing/reintegration_commit.py", "agents/healing/incident_store.py",
    "agents/response/actions.py", "agents/response/mechanize.py",
    "hil/bench_plant.py",
    *[str(p.relative_to(ROOT)) for p in (ROOT / "agents/core").glob("*.py") if not p.name.startswith("test_")
      and p.name not in ("dispatch.py",)],
]
REFLEX_PATH = ["agents/graph.py", "agents/core/detector.py", "agents/core/authority.py",
               "agents/core/governance.py", "agents/core/manifest.py", "agents/response/actions.py"]


def _python_files():
    for base in ("agents", "simulation", "hil", "console"):
        for p in (ROOT / base).rglob("*.py"):
            rel = str(p.relative_to(ROOT))
            if "/.venv/" in rel or "/node_modules/" in rel or "__pycache__" in rel:
                continue
            yield rel, p


def _calls(tree) -> set[str]:
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            f = node.func
            out.add(f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", ""))
    return out


def _published_topics(tree) -> list[str]:
    """Source text of the topic argument of every publication registration
    (a subscription to an actuation topic, e.g. an attacker federate
    reading the isolation flag, is not actuation)."""
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            f = node.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            if name in PUBLICATION_CALLS and len(node.args) >= 2:
                out.append(ast.unparse(node.args[1]))
    return out


def _names_and_strings(tree) -> str:
    parts = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            parts.append(node.value)
        elif isinstance(node, ast.Name):
            parts.append(node.id)
        elif isinstance(node, ast.alias):
            parts.append(node.name)
    return "\n".join(parts)


def _is_test(rel: str) -> bool:
    name = Path(rel).name
    return name.startswith("test_") or name.startswith("e2e_test_") or name.startswith("selftest_") \
        or "/eval/" in rel or "/redteam/" in rel or name.startswith("smoke_test")


def test_only_declared_bindings_publish_actuation_topics():
    violations = []
    for rel, p in _python_files():
        if rel in ALLOWED_BINDINGS or rel.startswith(ALLOWED_PREFIXES) or _is_test(rel):
            continue
        tree = ast.parse(p.read_text(), rel)
        text = _names_and_strings(tree)
        for topic in _published_topics(tree):
            if any(m in topic for m in ACTUATION_TOPIC_MARKERS):
                violations.append(f"{rel}: registers a publication on actuation topic {topic}")
        if "GooseActuator" in text:
            violations.append(f"{rel}: uses GooseActuator outside the dispatch binding")
    assert violations == [], "\n".join(violations)


def test_agent_runtime_holds_no_actuation_primitive():
    violations = []
    for rel in AGENT_RUNTIME:
        p = ROOT / rel
        if not p.exists():
            continue
        tree = ast.parse(p.read_text(), rel)
        bad = _calls(tree) & (set(PUBLICATION_CALLS) | {"helicsPublicationPublishDouble",
                                                        "helicsPublicationPublishBoolean",
                                                        "helicsPublicationPublishVector"})
        if bad:
            violations.append(f"{rel}: {sorted(bad)}")
        if "GooseActuator" in _names_and_strings(tree):
            violations.append(f"{rel}: GooseActuator")
    assert violations == [], "\n".join(violations)


def test_reflex_path_never_imports_coordination_or_ledger():
    forbidden = ("coordination", "ledger_client", "agents.core.ledger", "libp2p")
    violations = []
    for rel in REFLEX_PATH:
        tree = ast.parse((ROOT / rel).read_text(), rel)
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                mods = [node.module or ""] + [f"{node.module}.{a.name}" for a in node.names]
            for m in mods:
                if any(f in m for f in forbidden):
                    violations.append(f"{rel}: imports {m}")
        if "sys.path.insert" in (ROOT / rel).read_text() and "coordination" in (ROOT / rel).read_text():
            violations.append(f"{rel}: sys.path route to coordination/")
    assert violations == [], "\n".join(violations)


def test_reflex_graph_reaches_ledger_only_through_async_submit():
    src = (ROOT / "agents/graph.py").read_text()
    assert "audit_sink(" in src and ".submit(" in src
    assert "broadcast_tx_commit" not in src and "commit_event" not in src


# --- round 3: transitive closure of the reflex graph (finding 6) ----------------

LEDGER_GATEWAYS = {
    # the asynchronous audit worker (ADR 0012)
    "agents.core.audit",
    # start-up only: model verification when the detector is built
    "agents.core.model_registry",
    # dispatch's accepted-version refresher thread and the policy sidecar (ADR 0017)
    "agents.core.policy_hub",
    # WS18 ledger-path decisions (ADR 0019): called only for action classes
    # enforced on the ledger (deadline at or above
    # timing.ledger_min_deadline_ms), never for a fast class (AR-15,
    # test_reqai.py::test_local_class_executes_without_ledger); absent from
    # every site without a [reqai] section
    "agents.core.decisions",
}
REFLEX_NODES = ("perceive", "classify_threat", "check_policy", "act", "log_to_ledger")


def _module_file(mod: str) -> Path | None:
    parts = mod.split(".")
    if parts[0] not in ("agents", "hil", "simulation", "coordination", "console"):
        return None
    p = ROOT.joinpath(*parts).with_suffix(".py")
    if p.exists():
        return p
    p = ROOT.joinpath(*parts) / "__init__.py"
    return p if p.exists() else None


def _imports(path: Path, mod: str) -> set[str]:
    tree = ast.parse(path.read_text(), str(path))
    pkg = mod.rsplit(".", 1)[0] if path.name != "__init__.py" else mod
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                anchor = pkg.split(".")[: len(pkg.split(".")) - node.level + 1]
                base = ".".join(anchor + ([base] if base else []))
            out.add(base)
            out.update(f"{base}.{a.name}" for a in node.names)
    return out


def _reflex_closure() -> dict[str, set[str]]:
    """module -> its imports, for every project module reachable from the
    reflex graph through any import (module level or inside a function, an
    over-approximation of what the reflex path can call)."""
    seen: dict[str, set[str]] = {}
    stack = ["agents.graph"]
    while stack:
        mod = stack.pop()
        if mod in seen:
            continue
        f = _module_file(mod)
        if f is None:
            continue
        imps = _imports(f, mod)
        seen[mod] = imps
        for m in imps:
            if _module_file(m) is not None and m not in seen:
                stack.append(m)
    return seen


def test_reflex_closure_reaches_no_coordination_and_ledger_only_through_gateways():
    closure = _reflex_closure()
    assert "agents.core.detector" in closure and "agents.core.audit" in closure
    violations = []
    for mod, imps in closure.items():
        for m in imps:
            if m.split(".")[0] == "coordination" or "libp2p" in m:
                violations.append(f"{mod} imports {m}")
            if (m == "agents.core.ledger" or m.startswith("agents.core.ledger.")) and mod not in LEDGER_GATEWAYS:
                violations.append(f"{mod} imports the ledger client directly")
            if "ledger_client" in m:
                violations.append(f"{mod} imports {m}")
    assert violations == [], "\n".join(violations)


def _function(tree, name):
    return next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name)


def test_reflex_nodes_never_touch_the_gateways_ledger_side():
    """The gateways may sit in the closure, but the node functions call only
    audit_sink(...).submit (and commit_blocking under the declared baseline),
    and the detector's score path never reaches the model registry."""
    tree = ast.parse((ROOT / "agents/graph.py").read_text())
    for name in REFLEX_NODES:
        text = _names_and_strings(_function(tree, name)) + ast.unparse(_function(tree, name))
        for banned in ("policy_hub", "model_registry", "ledger.commit", "ledger.query", "verify_loadable",
                       "bootstrap_policy", "AcceptedVersions"):
            assert banned not in text, f"graph.{name} references {banned}"
    det = ast.parse((ROOT / "agents/core/detector.py").read_text())
    for name in ("score", "_zscore", "_zscore_detection", "_get_forecaster"):
        src = ast.unparse(_function(det, name))
        assert "model_registry" not in src and "verify_loadable" not in src, f"detector.{name} reaches the registry"
    # the dispatch call path reads only the in-memory accepted set
    disp = ast.parse((ROOT / "agents/core/dispatch.py").read_text())
    handle = ast.unparse(_function(disp, "handle"))
    assert "refresh_once" not in handle and "registration_status" not in handle and "ledger" not in handle
    # ...and makes no OPA call: the live module set comes from the watcher
    # thread's last state (ADR 0017, round-3 performance fix)
    for name in ("handle", "_live_version"):
        src = ast.unparse(_function(disp, name))
        for banned in ("live_policy_state", "live_modules", "requests", "_session", "poll_once"):
            assert banned not in src, f"dispatch.{name} references {banned}"
    # the signer's governance client makes one OPA request per decision; the
    # module-set check reads the watcher's state
    gov = ast.parse((ROOT / "agents/core/governance.py").read_text())
    decide = ast.unparse(_function(gov, "decide"))
    assert "live_policy_state" not in decide and "live_modules" not in decide and "poll_once" not in decide
    assert decide.count("self._session.") == 1


def test_commit_blocking_only_under_the_declared_baseline():
    """Finding 6: a synchronous commit must never reach the governed path.
    In the reflex closure, commit_blocking is called once, in check_policy,
    inside `if strategy() == "consensus_in_loop"`."""
    closure = _reflex_closure()
    calls = []
    for mod in closure:
        f = _module_file(mod)
        tree = ast.parse(f.read_text(), str(f))
        parents = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                parents[child] = node
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "commit_blocking":
                guard, p = None, parents.get(node)
                while p is not None:
                    if isinstance(p, ast.If) and "consensus_in_loop" in ast.unparse(p.test):
                        guard = p
                        break
                    p = parents.get(p)
                calls.append((mod, node.lineno, guard is not None))
    assert calls and all(guarded for _, _, guarded in calls), calls
    assert {m for m, _, _ in calls} == {"agents.graph"}, calls
