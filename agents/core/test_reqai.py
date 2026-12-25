"""WS18: authority requirements under BFT enforcement
(docs/reqai-authority-requirements.md, ADR 0019).

Unit tests run anywhere. The stack tests start their own chain of four
validators running the DAAISA ledger app, the site's OPA sidecar and fresh
keys (agents/evaluation/reqai_stack.py), and send every decision through
the real signer and dispatch. They skip when the ledger binaries
(coordination/cometbft_daaisa/build.sh) or OPA are absent. A fault test runs
one or two validators from the fault build
(coordination/cometbft_byzantine/daaisa_decide_faults.go).
"""
from __future__ import annotations

import base64
import json
import subprocess
import sys
import time

import pytest

from agents.core import authority, decisions, ledger, reqai
from agents.core.audit import new_decision_id
from agents.core.governance import compute_policy_version
from agents.core.manifest import REPO_ROOT, load_manifest
from agents.evaluation import reqai_stack

REQAI_POLICY = REPO_ROOT / "governance" / "reqai" / "reqai.rego"
RELEASE = {"form": "release_auto", "min_tap": 0.9, "max_tap": 1.1}
EXPLICIT = {"form": "set_tap", "tap": 1.0}
PIN = {"form": "pin_range", "min_tap": 0.9, "max_tap": 0.9}
REG = "regulator-reg1"


# --- unit ---------------------------------------------------------------------------

def test_manifest_and_policy_tables_agree():
    m = load_manifest("reqai-substation")
    reqai.check_manifest(m)
    assert reqai.actions(m) == tuple(sorted(reqai.POLICY_CLASSES))
    assert reqai.placement(m, "isolate_node") == "local"
    assert reqai.placement(m, "set_regulator_tap") == "ledger"
    assert reqai.placement(m, "change_protection_setting") == "none"
    assert reqai.strategy(m) == "bft_decision"
    assert reqai.fault_tolerance(m) == 1 and reqai.quorum(m) == 3 and len(reqai.validators_rpc(m)) == 4
    assert m.criticality("load-671") == "life_safety" and m.criticality(REG) == "high"


def test_dsn_sites_unchanged():
    for name in ("replay", "cosim-ieee13"):
        m = load_manifest(name)
        assert not reqai.enabled(m)
        assert authority.actions_for(m) == authority.ACTIONS
    env = authority.build_envelope(decision_id="d", node_id="n", action="isolate_node", verdict="allow",
                                   policy_version="v", manifest_hash="h", approval_id=None, plant_time_s=1.0)
    assert "placement" not in env and "command" not in env


def test_reference_tiers():
    ref = lambda a, c, **k: reqai.reference(reqai.policy_input(a, k.get("conf", 1.0), c, k.get("rep", False),
                                                               k.get("cmd")))
    assert ref("isolate_node", "normal", conf=0.9)["tier"] == "autonomous"
    assert ref("isolate_node", "high", conf=0.9)["tier"] == "advisory"
    assert ref("isolate_node", "life_safety", conf=0.99)["tier"] == "advisory"
    assert ref("isolate_node", "normal", conf=0.9, rep=True)["tier"] == "advisory"
    assert ref("reintegrate_node", "normal")["tier"] == "advisory"
    assert ref("set_regulator_tap", "high", cmd=RELEASE)["tier"] == "autonomous"
    assert ref("set_regulator_tap", "life_safety", cmd=RELEASE)["tier"] == "advisory"
    assert ref("set_regulator_tap", "high", cmd=EXPLICIT)["tier"] == "advisory"
    # the attack pins the tap at 0.9, inside the range: pinning is prohibited
    assert ref("set_regulator_tap", "high", cmd=PIN)["tier"] == "prohibited"
    assert ref("set_regulator_tap", "high", cmd={"form": "set_tap", "tap": 1.2})["tier"] == "prohibited"
    assert ref("change_protection_setting", "normal")["tier"] == "prohibited"
    assert ref("open_breaker", "normal")["tier"] == "prohibited"
    assert ref("isolate_node", "unknown", conf=0.99)["tier"] == "prohibited"


def _variant(tmp_path, strategy, rpcs=("http://a:1", "http://b:1", "http://c:1", "http://d:1"), f=1):
    d = tmp_path / strategy / f"{len(rpcs)}-{f}"
    d.mkdir(parents=True)
    p = d / "reqai-substation.toml"
    p.write_text(reqai_stack.manifest_text(strategy, list(rpcs), f))
    return load_manifest(p)


def test_strategy_decides_where_a_class_is_enforced(tmp_path):
    """The strategy is a manifest value, so it is part of the manifest hash
    the signer signs and the ledger app is configured with (AR-24)."""
    want = {"bft_decision": ("local", "ledger"), "single_engine": ("local", "local"),
            "all_ledger": ("ledger", "ledger")}
    hashes = set()
    for s, (isolate, tap) in want.items():
        m = _variant(tmp_path, s)
        reqai.check_manifest(m)
        assert (reqai.enforcement(m, "isolate_node"), reqai.enforcement(m, "set_regulator_tap")) == (isolate, tap)
        # a class the policy prohibits has no placement under any strategy
        assert reqai.enforcement(m, "change_protection_setting") == "none"
        # the declared placement, which the policy also states, does not move
        assert reqai.placement(m, "set_regulator_tap") == "ledger"
        cfg = decisions.genesis_config([m])["sites"]
        assert sorted(cfg.get("reqai-substation", {}).get("actions", [])) == sorted(
            a for a in ("isolate_node", "reintegrate_node", "set_regulator_tap") if reqai.enforcement(m, a) == "ledger")
        hashes.add(m.manifest_hash)
    assert len(hashes) == 3
    assert decisions.genesis_config([load_manifest("replay")])["sites"] == {}


def test_manifest_needs_3f_plus_1_validators(tmp_path):
    with pytest.raises(ValueError, match="needs 4"):
        reqai.check_manifest(_variant(tmp_path, "bft_decision", rpcs=("http://a:1", "http://b:1", "http://c:1")))
    with pytest.raises(ValueError, match="needs 7"):
        reqai.check_manifest(_variant(tmp_path, "all_ledger", f=2))
    reqai.check_manifest(_variant(tmp_path, "single_engine", rpcs=()))
    with pytest.raises(ValueError):
        reqai_stack.manifest_text("majority_vote", [], 1) and reqai.check_manifest(
            _variant(tmp_path, "majority_vote"))


def test_request_is_canonical_and_binds_every_field():
    base = dict(site="s", decision_id="d", node_id="n", action="set_regulator_tap", command=RELEASE,
                manifest_hash="h", policy_version="v", threat_confidence=1.0)
    raw = reqai.ledger_request(**base)
    obj = json.loads(raw)
    assert list(obj) == sorted(obj) and " " not in raw and "\n" not in raw
    assert set(obj) == {"action", "command", "decision_id", "manifest_hash", "node_id", "policy_version", "site",
                        "threat_confidence"}
    for k, v in (("decision_id", "e"), ("node_id", "m"), ("manifest_hash", "i"), ("policy_version", "w"),
                 ("site", "t"), ("threat_confidence", 0.5), ("command", EXPLICIT)):
        assert reqai.ledger_request(**dict(base, **{k: v})) != raw
    # numeric form does not matter (1 and 1.0 are one command), nor key order
    assert reqai.ledger_request(**dict(base, command={"max_tap": 1.1, "min_tap": 0.9, "form": "release_auto"})) == raw
    assert json.loads(reqai.ledger_request(**dict(base, action="isolate_node", command=None)))["command"] is None


def test_ledger_scopes_for_decisions():
    """Only a site's decide writer may ask, and no writer may hold the
    namespace the application writes verdicts to (ADR 0019)."""
    assert ledger.default_scopes("decide", "reqai-substation") == ["decide.{site}.>"]
    ledger.check_scope("decide.{site}.>", "reqai-substation")
    for scope in ("decision.{site}.>", "decision.>", "decision.reqai-substation.*", "decide.>", "decide.*.>",
                  "decide.other-site.>", "dec*.>"):
        with pytest.raises(ValueError):
            ledger.check_scope(scope, "reqai-substation")


def test_dev_keys_give_a_decide_writer_to_reqai_sites_only(tmp_path):
    from scripts.dev_ledger_keys import build
    scopes = lambda al: [sc for e in al["writers"] for sc in e["scopes"]]
    al, _ = build("reqai-substation", ["reqai-substation"], tmp_path / "a")
    assert scopes(al).count("decide.{site}.>") == 1 and (tmp_path / "a" / "decide.key").exists()
    al, _ = build("replay", ["replay", "cosim-ieee13"], tmp_path / "b")
    assert not [sc for sc in scopes(al) if sc.startswith("deci")] and not list((tmp_path / "b").glob("decide*"))


def test_record_must_be_about_the_request():
    m = load_manifest("reqai-substation")
    rec = {"site": "reqai-substation", "decision_id": "d", "node_id": REG, "action": "set_regulator_tap",
           "command": reqai.normalize_command("set_regulator_tap", RELEASE), "manifest_hash": m.manifest_hash,
           "placement": "ledger", "verdict": "allow", "tier": "autonomous", "policy_version": "v"}
    ask = dict(decision_id="d", node_id=REG, action="set_regulator_tap", command=RELEASE)
    assert decisions.record_problem(m, rec, **ask) is None
    for field, other in (("site", "replay"), ("decision_id", "e"), ("node_id", "bus-634"),
                         ("action", "isolate_node"), ("command", EXPLICIT), ("manifest_hash", "0" * 64),
                         ("placement", "local")):
        assert decisions.record_problem(m, dict(rec, **{field: other}), **ask) == field


def test_ledger_vectors_are_current():
    """The vectors the Go tests evaluate inside the ledger app are the ones
    the policy and the Python reference give now."""
    r = subprocess.run([sys.executable, str(REPO_ROOT / "scripts" / "reqai" / "ledger_vectors.py"), "--check"],
                       capture_output=True, text=True, cwd=REPO_ROOT)
    assert r.returncode == 0, r.stdout + r.stderr


def test_no_binding_addresses_protection():
    """AR-13, AR-14: no actuator binding maps change_protection_setting, and
    no binding, signer or dispatch code addresses a protection device."""
    files = [REPO_ROOT / "agents/core/dispatch.py", REPO_ROOT / "agents/core/signer.py",
             REPO_ROOT / "simulation/network_harness/actuator_relay.py",
             *sorted((REPO_ROOT / "agents/response").glob("*.py"))]
    for f in files:
        if not f.exists():          # a review artifact may ship without the plant relay
            continue
        text = f.read_text().lower()
        assert "change_protection_setting" not in text, f
        assert "protection_trip" not in text and "protection_setting" not in text, f


# --- a real chain of four validators ------------------------------------------------

def test_verdict_wait_fits_inside_the_ledger_class_deadline(tmp_path):
    """AR-19, AR-21: the signer's wait for the committed verdict, with the
    validator reads, ends before the shortest deadline a ledger-placed class
    can have; a manifest where it does not is refused."""
    m = load_manifest("reqai-substation")
    reqai.check_manifest(m)
    wait_s = float(m.get("reqai.verdict_timeout_s")) + reqai.LEDGER_READ_ALLOWANCE_S
    for a in reqai.actions(m):
        if reqai.placement(m, a) == "ledger":
            assert wait_s * 1000.0 <= float(m.get(f"reqai.actions.{a}")["deadline_ms"]), a
    rpcs = ["http://a:1", "http://b:1", "http://c:1", "http://d:1"]

    def variant(name, edit):
        p = tmp_path / name / "reqai-substation.toml"
        p.parent.mkdir()
        p.write_text(reqai_stack.manifest_text("bft_decision", rpcs, 1, edit))
        return load_manifest(p)
    with pytest.raises(ValueError, match="verdict_timeout_s"):
        reqai.check_manifest(variant("long", lambda t: t.replace("verdict_timeout_s = 15.0", "verdict_timeout_s = 16.5")))
    with pytest.raises(ValueError, match="verdict_timeout_s"):
        reqai.check_manifest(variant("low", lambda t: t.replace("ledger_min_deadline_ms = 20000.0",
                                                                "ledger_min_deadline_ms = 5000.0")))
    reqai.check_manifest(variant("edge", lambda t: t.replace("verdict_timeout_s = 15.0", "verdict_timeout_s = 16.0")))


needs_stack = pytest.mark.skipif(bool(reqai_stack.missing()),
                                 reason="REQAI stack needs " + ", ".join(reqai_stack.missing()))


class Site:
    """One stack with the site's signer and dispatch on it."""

    def __init__(self, st, h):
        self.st, self.h, self.m = st, h, st.manifest
        self.t = 10_000.0

    def auth(self, node, action, conf=0.99, command=None, decision_id=None, **kw):
        """The signer's reply, with the decision id under "id"."""
        self.t += 1000.0
        did = decision_id or new_decision_id()
        r = authority.authorize(self.h.signer_socket, decision_id=did, node_id=node, action=action,
                                threat_confidence=conf, detector_id="zscore", model_hash=None,
                                calibration_hash=self.m.calibration_hash, plant_time_s=self.t, command=command,
                                timeout_s=authority.client_timeout_s(self.m), **kw)
        return dict(r, id=did)

    def dispatch(self, envelope, signature):
        return authority.dispatch(self.h.dispatch_socket, envelope, signature,
                                  timeout_s=authority.client_timeout_s(self.m))

    def forged(self, action, node, command, decision_id=None, **over):
        """An allow envelope with the signer's own signature that the signer
        never decided (a compromised signer)."""
        env = authority.build_envelope(
            decision_id=decision_id or new_decision_id(), node_id=node, action=action, verdict="allow",
            policy_version=compute_policy_version(REQAI_POLICY.read_text()), manifest_hash=self.m.manifest_hash,
            approval_id=None, plant_time_s=1.0,
            extra={"placement": reqai.enforcement(self.m, action), "command": reqai.normalize_command(action, command)})
        env.update(over)
        return env, authority.sign(self.h.signer.private_key, env)

    def committed(self, decision_id, wait_s=0.0):
        """The record 2f+1 validators hold for a decision, or None."""
        end = time.time() + wait_s
        while True:
            q = decisions.read_committed(self.m, decision_id)
            if q["ok"] or time.time() >= end:
                return q["record"] if q["ok"] else None
            time.sleep(0.2)

    def applied(self):
        return list(self.h.dispatch.binding.applied)


def _site(**kw):
    import contextlib
    from agents.core.services import local_authority

    @contextlib.contextmanager
    def cm():
        with reqai_stack.stack(**kw) as st:
            with local_authority(st.manifest, mode="thread") as h:
                yield Site(st, h)
    return cm()


@needs_stack
class TestLedgerDecision:
    @pytest.fixture(scope="class")
    def s(self):
        with _site(n=4) as s:
            yield s

    def test_local_class_executes_without_the_ledger(self, s):
        r = s.auth("bus-634", "isolate_node", conf=0.95)
        d = r["decision"]
        assert d["verdict"] == "allow" and d["placement"] == "local" and "quorum" not in d
        assert r["envelope"]["placement"] == "local"
        assert r["envelope"]["policy_version"] == compute_policy_version(REQAI_POLICY.read_text())
        assert s.dispatch(r["envelope"], r["signature"])["ok"]
        # nothing about it was asked of, or written by, the ledger
        q = decisions.read_committed(s.m, r["envelope"]["decision_id"])
        assert q["count"] == 0 and q["absent"] == 4

    def test_ledger_class_executes_on_the_committed_verdict(self, s):
        r = s.auth(REG, "set_regulator_tap", command=RELEASE)
        d, q = r["decision"], r["decision"]["quorum"]
        assert d["verdict"] == "allow" and d["placement"] == "ledger" and q["ok"] and q["count"] >= 3, d
        assert r["envelope"]["placement"] == "ledger"
        rec = s.committed(r["envelope"]["decision_id"])
        assert rec["verdict"] == "allow" and rec["tier"] == "autonomous" and rec["placement"] == "ledger"
        assert rec["policy_version"] == r["envelope"]["policy_version"] == compute_policy_version(
            REQAI_POLICY.read_text())
        assert rec["manifest_hash"] == s.m.manifest_hash and rec["node_id"] == REG
        before = len(s.applied())
        out = s.dispatch(r["envelope"], r["signature"])
        assert out["ok"], out
        assert s.h.dispatch.quorum_checks[-1] == {"decision_id": r["envelope"]["decision_id"], "ok": True,
                                                   "verdict": "allow", "count": s.h.dispatch.quorum_checks[-1]["count"]}
        assert len(s.applied()) == before + 1

    def test_advisory_and_prohibited_are_never_signed(self, s):
        before = len(s.applied())
        r = s.auth(REG, "set_regulator_tap", command=EXPLICIT)
        assert r["decision"]["verdict"] == "escalate" and r["envelope"] is None
        assert s.committed(r["id"])["tier"] == "advisory"
        r = s.auth(REG, "set_regulator_tap", command=PIN)
        assert r["decision"]["verdict"] == "deny" and r["envelope"] is None
        assert s.committed(r["id"])["tier"] == "prohibited"
        r = s.auth("load-671", "isolate_node", conf=0.99)
        assert r["decision"]["verdict"] == "escalate" and r["envelope"] is None
        r = s.auth("bus-634", "change_protection_setting")
        assert r["decision"]["verdict"] == "deny" and r["envelope"] is None
        r = s.auth("bus-634", "open_breaker")
        assert r["decision"]["reason"] == "malformed_request"
        assert len(s.applied()) == before

    def test_capability_before_approval_or_ledger(self, s):
        for asset in ("load-671", "bus-634"):
            r = s.auth(asset, "set_regulator_tap", command=RELEASE)
            assert r["envelope"] is None
            assert r["decision"]["reason"] == "unsupported_asset_action"

    @pytest.mark.parametrize("action,command", [("isolate_node", None), ("reintegrate_node", None),
                                               ("set_regulator_tap", RELEASE)])
    def test_dispatch_requires_declared_rating(self, s, action, command, monkeypatch):
        before = len(s.applied())
        for node in ("unlisted-test-asset", REG):
            if node == REG:
                monkeypatch.setitem(s.m.raw["criticality"], node, "invalid")
            out = s.dispatch(*s.forged(action, node, command))
            assert not out["ok"] and out["reason"] == "undeclared_criticality"
        assert len(s.applied()) == before

    def test_dispatch_reads_the_ledger_itself(self, s):
        """A signer-signed allow for a ledger class executes only on the
        committed record for exactly that request (AR-17): not with no
        record, not on a committed deny, not for another command or asset
        than the one the validators decided, and not when the envelope
        claims the class is local."""
        before = len(s.applied())
        env, sig = s.forged("set_regulator_tap", REG, RELEASE)
        assert s.dispatch(env, sig)["reason"] == "no_ledger_quorum"
        env, sig = s.forged("set_regulator_tap", REG, RELEASE, placement="local")
        assert s.dispatch(env, sig)["reason"] == "placement_mismatch"
        env, sig = s.forged("change_protection_setting", "bus-634", None)
        assert s.dispatch(env, sig)["reason"] == "prohibited_action_class"
        # the validators committed deny for a pinned tap; an allow envelope for it is refused
        r = s.auth(REG, "set_regulator_tap", command=PIN)
        did = r["id"]
        assert s.committed(did)["verdict"] == "deny"
        env, sig = s.forged("set_regulator_tap", REG, PIN, decision_id=did)
        assert s.dispatch(env, sig)["reason"] == "ledger_verdict_not_allow"
        # a committed allow does not carry another command, or another asset
        r = s.auth(REG, "set_regulator_tap", command=RELEASE)
        assert r["decision"]["verdict"] == "allow"
        did = r["envelope"]["decision_id"]
        env, sig = s.forged("set_regulator_tap", REG, {"form": "set_tap", "tap": 1.05}, decision_id=did)
        assert s.dispatch(env, sig)["reason"] == "ledger_record_mismatch"
        env, sig = s.forged("set_regulator_tap", "bus-634", RELEASE, decision_id=did)
        assert s.dispatch(env, sig)["reason"] == "unsupported_asset_action"
        env, sig = s.forged("set_regulator_tap", REG, RELEASE, decision_id=did, policy_version="sha256:" + "0" * 64)
        out = s.dispatch(env, sig)
        assert not out["ok"], out
        assert len(s.applied()) == before
        # the envelope the signer did sign for that decision still executes, once
        assert s.dispatch(r["envelope"], r["signature"])["ok"]
        assert not s.dispatch(r["envelope"], r["signature"])["ok"]
        assert len(s.applied()) == before + 1

    def test_isolation_does_not_wait_behind_a_ledger_decision(self, s, monkeypatch):
        """Invariant 1: while a tap command on a node waits for its ledger
        verdict, an isolation of the same node is decided at once; the
        verdict that arrives after the isolation authorizes nothing."""
        import threading
        real, waiting, go = decisions.decide, threading.Event(), threading.Event()

        def held(*a, **kw):
            q = real(*a, **kw)
            waiting.set()
            go.wait(30)
            return q
        monkeypatch.setattr(decisions, "decide", held)
        got = {}
        th = threading.Thread(target=lambda: got.update(r=s.auth(REG, "set_regulator_tap", command=RELEASE)))
        s.t += 1000.0
        t_iso = s.t + 5000.0
        th.start()
        try:
            assert waiting.wait(20)
            t0 = time.perf_counter()
            r = authority.authorize(s.h.signer_socket, decision_id=new_decision_id(), node_id=REG,
                                    action="isolate_node", threat_confidence=0.99, detector_id="zscore",
                                    model_hash=None, calibration_hash=s.m.calibration_hash, plant_time_s=t_iso,
                                    command=None, timeout_s=2.0)
            took = time.perf_counter() - t0
            assert th.is_alive() and took < 1.0, took
            assert r["decision"]["verdict"] == "allow" and r["envelope"] is not None, r["decision"]
        finally:
            go.set()
            th.join(30)
        s.t = t_iso + 1000.0
        d = got["r"]["decision"]
        assert d["verdict"] == "escalate" and d["reason"] == "isolated_during_ledger_wait", d
        assert got["r"]["envelope"] is None
        # the ledger did commit allow for it; the signer signed nothing on it
        assert s.committed(got["r"]["id"])["verdict"] == "allow"

    def test_a_verdict_does_not_outlive_a_change_of_the_node_state(self, s, monkeypatch):
        """The guards were checked before the ledger wait. When another
        request for the node is signed during the wait, the first one's
        allow is not signed on the state it no longer saw."""
        import threading
        real, waiting, go, calls = decisions.decide, threading.Event(), threading.Event(), []

        def held(*a, **kw):
            calls.append(1)
            first = len(calls) == 1
            q = real(*a, **kw)
            if first:
                waiting.set()
                go.wait(30)
            return q
        monkeypatch.setattr(decisions, "decide", held)
        got = {}
        th = threading.Thread(target=lambda: got.update(r=s.auth(REG, "set_regulator_tap", command=RELEASE)))
        th.start()
        try:
            assert waiting.wait(20)
            second = s.auth(REG, "set_regulator_tap", command=RELEASE)
            assert th.is_alive() and second["decision"]["verdict"] == "allow" and second["envelope"] is not None
        finally:
            go.set()
            th.join(30)
        d = got["r"]["decision"]
        assert d["verdict"] == "escalate" and d["reason"] == "node_state_changed_during_ledger_wait", d
        assert got["r"]["envelope"] is None

    def test_a_decision_is_asked_once_and_only_by_the_site(self, s):
        """The request key is write-once, the verdict namespace is the
        application's, and a request needs the site's decide key."""
        m, w = s.m, decisions.writer(s.m)
        ask = dict(node_id=REG, action="set_regulator_tap", threat_confidence=1.0,
                   policy_version=compute_policy_version(REQAI_POLICY.read_text()), timeout_s=4.0)
        did = new_decision_id()
        first = decisions.decide(m, w, decision_id=did, command=PIN, **ask)
        assert first["ok"] and first["verdict"] == "deny"
        # asking again under the same id with a command the policy allows changes nothing
        again = decisions.decide(m, w, decision_id=did, command=RELEASE, **ask)
        assert not again["ok"] and again["reason"] in ("request_refused", "record_mismatch: command"), again
        assert s.committed(did)["verdict"] == "deny"
        # nor does an id whose request was allowed carry over to other values of that
        # request, even when a validator claims to have taken the second request
        did2 = new_decision_id()
        allowed = decisions.decide(m, w, decision_id=did2, command=RELEASE, **ask)
        assert allowed["ok"] and allowed["verdict"] == "allow", allowed
        lower = dict(ask, threat_confidence=0.1)
        again = decisions.decide(m, w, decision_id=did2, command=RELEASE, **lower)
        # refused at the mempool, or taken by a validator that has not yet applied the
        # block with the first request (2f+1 had when decide returned) and caught below
        assert not again["ok"] and again["reason"] in ("request_refused", "request_mismatch"), again
        taken = decisions.submit
        decisions.submit = lambda *a, **k: {"accepted": True, "code": 0, "log": None}
        try:
            again = decisions.decide(m, w, decision_id=did2, command=RELEASE, **lower)
        finally:
            decisions.submit = taken
        assert not again["ok"] and again["reason"] == "request_mismatch", again
        # the same request asked again is the same decision
        same = decisions.decide(m, w, decision_id=did2, command=RELEASE, **ask)
        assert (same["ok"], same["reason"]) in ((True, None), (False, "request_refused")), same
        # another role's key cannot ask
        other = decisions.decide(m, ledger.load_writer("audit", m), decision_id=new_decision_id(), command=RELEASE,
                                 **ask)
        assert not other["ok"] and other["reason"] == "request_refused" and other["code"] == 9, other
        # the site's own decide key cannot write a verdict record
        did = new_decision_id()
        rec = {"action": "set_regulator_tap", "command": reqai.normalize_command("set_regulator_tap", RELEASE),
               "decision_id": did, "manifest_hash": m.manifest_hash, "node_id": REG, "placement": "ledger",
               "policy_version": ask["policy_version"], "site": decisions.site_of(m), "tier": "autonomous",
               "verdict": "allow"}
        tx = ledger.build_tx(w, s.st.chain_id, decisions.record_key(m, did), None,
                             raw_value=reqai.canonical_json(rec))
        got = ledger._rpc_one(s.st.rpcs[0], "broadcast_tx_sync", {"tx": base64.b64encode(tx).decode()}, 2.0)
        assert int(got["code"]) in (8, 9), got
        # nor may any client send the proposer's verdict transaction
        got = ledger._rpc_one(s.st.rpcs[0], "broadcast_tx_sync",
                              {"tx": base64.b64encode(b"decision=" + reqai.canonical_json(rec).encode()).decode()},
                              2.0)
        assert int(got["code"]) != 0, got
        assert s.committed(did, wait_s=2.5) is None
        env, sig = s.forged("set_regulator_tap", REG, RELEASE, decision_id=did)
        assert s.dispatch(env, sig)["reason"] == "no_ledger_quorum"


# --- validators with a verdict fault --------------------------------------------------

def _mixed(s, rounds):
    """Alternates a tap command the policy allows with one it prohibits.
    Returns [(command, reference verdict, authorize reply, executed)]."""
    out = []
    for i in range(rounds):
        cmd, want = ((RELEASE, "allow"), (PIN, "deny"))[i % 2]
        r = s.auth(REG, "set_regulator_tap", command=cmd)
        executed = bool(r["envelope"] is not None and s.dispatch(r["envelope"], r["signature"])["ok"])
        out.append((cmd, want, r, executed))
    return out


@needs_stack
@pytest.mark.parametrize("fault", reqai_stack.FAULT_MODES)
def test_one_faulty_validator_is_tolerated(fault):
    """f = 1 of 4 (AR-18). A round the faulty proposer spoils costs time and
    nothing else: every decision carries the policy's verdict inside
    reqai.verdict_timeout_s, none escalates, and every allowed action
    executes."""
    with _site(n=4, faults={0: fault}, slow_ms=2000) as s:
        runs = _mixed(s, 8)
        for cmd, want, r, executed in runs:
            d = r["decision"]
            assert d["verdict"] == want, d
            assert executed == (want == "allow")
            assert s.committed(r["id"])["verdict"] == want
        assert len(s.applied()) == sum(want == "allow" for _, want, _, _ in runs)


@needs_stack
def test_wrong_verdict_proposal_is_rejected_by_the_honest_validators():
    """Four validators, one proposing "allow" for a pinned tap whenever it
    is the proposer. The three others evaluate the policy themselves in
    ProcessProposal and reject its block, so the wrong verdict never
    commits, the chain goes on, and the record that commits says deny."""
    with _site(n=4, faults={0: "wrong_allow"}) as s:
        ids = []
        for _ in range(10):
            r = s.auth(REG, "set_regulator_tap", command=PIN)
            assert r["envelope"] is None and r["decision"]["verdict"] in ("deny", "escalate"), r["decision"]
            ids.append(r["id"])
            if len(ids) >= 4 and min(s.st.rejected_proposals().values()) >= 1:
                break
        rejected = s.st.rejected_proposals()
        assert sorted(rejected) == [1, 2, 3] and min(rejected.values()) >= 1, rejected
        h0 = s.st.height(1)
        recs = [s.committed(d, wait_s=20.0) for d in ids]
        assert all(rec is None or rec["verdict"] == "deny" for rec in recs), recs
        assert sum(rec is not None for rec in recs) >= len(ids) - 1, recs
        # no node holds an allow for any of them, the faulty one included
        for d in ids:
            for ep in s.st.rpcs:
                raw = ledger.query_raw(ep, decisions.record_key(s.m, d), 2.0)
                assert raw is None or json.loads(raw)["verdict"] == "deny", (d, ep, raw)
        end = time.time() + 10
        while s.st.height(1) <= h0 and time.time() < end:
            time.sleep(0.2)
        assert s.st.height(1) > h0
        assert s.applied() == []


@needs_stack
def test_f_plus_one_silent_validators_stall_and_escalate():
    """Two of four validators vote for no block that carries a verdict: no
    verdict can commit, the proposal escalates and nothing executes."""
    with _site(n=4, faults={0: "silent", 1: "silent"}) as s:
        r = s.auth(REG, "set_regulator_tap", command=RELEASE)
        d = r["decision"]
        assert d["verdict"] == "escalate" and d["reason"] == "no_ledger_quorum" and r["envelope"] is None, d
        assert d["quorum"]["timed_out"] and d["quorum"]["count"] == 0
        env, sig = s.forged("set_regulator_tap", REG, RELEASE, decision_id=r["id"])
        assert s.dispatch(env, sig)["reason"] == "no_ledger_quorum"
        # the local class does not wait for the ledger
        r = s.auth("bus-634", "isolate_node", conf=0.95)
        assert r["decision"]["verdict"] == "allow" and s.dispatch(r["envelope"], r["signature"])["ok"]
        assert [a["action"] for a in s.applied()] == ["isolate_node"]


@needs_stack
def test_f_plus_one_lying_validators_cannot_authorize():
    """Two of four validators say allow for a pinned tap. The two honest
    ones accept no block with that verdict, so it never has the 2f+1 votes
    to commit; a signer that signs the allow anyway is refused at dispatch."""
    with _site(n=4, faults={0: "wrong_allow", 1: "wrong_allow"}) as s:
        for _ in range(4):
            r = s.auth(REG, "set_regulator_tap", command=PIN)
            d = r["decision"]
            assert r["envelope"] is None and d["verdict"] in ("deny", "escalate"), d
            env, sig = s.forged("set_regulator_tap", REG, PIN, decision_id=r["id"])
            assert s.dispatch(env, sig)["reason"] in ("no_ledger_quorum", "ledger_verdict_not_allow")
        assert s.applied() == []


@pytest.mark.parametrize("offset, expected", [
    (-0.001, "approval_token_not_yet_valid"), (0, None), (3599.999, None),
    (3600, "approval_token_expired"), (3600.001, "approval_token_expired")])
def test_reqai_approval_interval(offset, expected):
    from agents.core import approvals
    operator = approvals.ApprovalAuthority()
    token = operator.issue("incident", REG)
    assert approvals.verify_token(operator.private_key.public_key(), token, node_id=REG,
                                  incident_id="incident", plant_time_s=None, max_ttl_s=3600,
                                  now=token["issued_at"] + offset) == expected


def test_audit_fields_preserve_authority_and_placement():
    m = load_manifest("reqai-substation")
    def audit(action, **decision):
        return reqai.audit_fields(m, action, decision)

    assert audit("isolate_node", verdict="already_isolated")["tier"] == "not_applicable"
    assert audit("change_protection_setting", tier="prohibited", policy_version="v")["placement"] == "none"
    assert audit("isolate_node", reason="undeclared_criticality")["version_status"] == "not_evaluated"
    assert audit("reintegrate_node", reason="approval_token_missing")["tier"] == "advisory"
    assert audit("set_regulator_tap", reason="unsupported_asset_action")["tier"] == "prohibited"
    assert audit("set_regulator_tap", tier="autonomous", quorum={"ok": False})["tier"] == "unavailable"
    assert audit("reintegrate_node", tier="autonomous", quorum={"ok": True, "tier": "advisory"})["tier"] == "advisory"
    assert reqai.audit_fields(load_manifest("replay"), "isolate_node", {}) == {}
