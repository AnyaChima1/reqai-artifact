"""Operator approval path (PLAN.md WS2/WS4, round 3 item 9).

The approval authority is the only issuer: a runner asks on the approval
socket and is answered "pending" until a human decides on the separate
decision socket; then it receives one freshly issued token that the signer's
verify_token accepts. The scripted operator answers through the same client.
"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import threading
import time
from pathlib import Path

import pytest

from agents.core import approvals
from agents.core.manifest import load_manifest, set_active_manifest
from agents.healing import operator, reintegrate_cli

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def sockdir():
    d = tempfile.mkdtemp(prefix="dop-", dir="/tmp")   # AF_UNIX paths must stay short
    yield Path(d)
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def site(sockdir):
    """The replay manifest with a private runtime dir and a declared token TTL."""
    text = (ROOT / "sites/replay.toml").read_text()
    text = text.replace('runtime_dir = "~/.daaisa/run"', f'runtime_dir = "{sockdir}/run"')
    if "approval_token_ttl_s" not in text:
        text = text.replace("[recovery]\n", "[recovery]\napproval_token_ttl_s = 1234.0\n", 1)
    p = sockdir / "replay-op.toml"
    p.write_text(text)
    m = load_manifest(p)
    set_active_manifest(m)
    yield m
    set_active_manifest(load_manifest("replay"))


def _human(sockdir, ttl=600.0):
    return operator.HumanOperator(approvals.ApprovalAuthority(), token_ttl_s=ttl,
                                  decision_log=sockdir / "decisions.jsonl")


def _req(inc="inc-1", node="bus-634", t=10.0, **kw):
    return {"op": "request_approval", "incident_id": inc, "node_id": node, "plant_time_s": t, **kw}


def _seen(op, inc="inc-1"):
    """What the listing showed the human for an incident."""
    p = [r for r in op.list_pending() if r["incident_id"] == inc][0]
    return {"request_id": p["request_id"], "node_id": p["node_id"], "evidence_hash": p["evidence_hash"]}


def _seen_sock(listing, inc):
    p = [r for r in listing["pending"] if r["incident_id"] == inc][0]
    return {"request_id": p["request_id"], "node_id": p["node_id"], "evidence_hash": p["evidence_hash"]}


def test_pending_then_approved_once(sockdir):
    op = _human(sockdir)
    first = op.handle(_req())
    assert first["pending"] and not first["approved"] and first["token"] is None
    assert op.handle(_req())["request_id"] == first["request_id"]          # one pending record
    assert [p["incident_id"] for p in op.list_pending()] == ["inc-1"]
    assert op.decide("inc-1", True, "alice", **_seen(op))["ok"]
    got = op.handle(_req())
    assert got["approved"] and got["approved_by"] == "alice"
    pub = approvals.Ed25519PublicKey.from_public_bytes(bytes.fromhex(op.authority.public_key_hex()))
    assert approvals.verify_token(pub, got["token"], node_id="bus-634", incident_id="inc-1", plant_time_s=10.0) is None
    assert got["token"]["expires_at"] - got["token"]["issued_at"] == pytest.approx(600.0)
    # the token binds the reviewed request and the moment of the decision
    assert got["token"]["request_id"] == first["request_id"]
    assert got["token"]["decided_at"] <= got["token"]["issued_at"]
    # collected once: the next request is pending again
    assert op.handle(_req())["pending"]
    log = [json.loads(line) for line in (sockdir / "decisions.jsonl").read_text().splitlines()]
    assert log[0]["approved"] is True and log[0]["by"] == "alice"


def test_deny_and_wrong_node(sockdir):
    op = _human(sockdir)
    op.handle(_req())
    seen = _seen(op)
    assert not op.decide("other", True, "bob", **seen)["ok"]                # nothing pending for it
    assert op.decide("inc-1", False, "bob", "plant not safe", **seen)["ok"]
    # a request naming another node does not collect the decision
    out = op.handle(_req(node="load-671"))
    assert out["reason"] == "pending_request_conflict" and not out["approved"]
    out = op.handle(_req())
    assert out["approved"] is False and out["pending"] is False and out["reason"] == "operator_denied"


def test_token_ttl_from_manifest(site, sockdir):
    op = operator.HumanOperator.for_site(site, key_dir=sockdir / "keys", pubkey_out=sockdir / "approval.pub")
    assert op.token_ttl_s == float(site.require("recovery.approval_token_ttl_s"))
    assert (sockdir / "keys/approval.key").stat().st_mode & 0o777 == 0o600
    key = (sockdir / "keys/approval.key").read_text()
    operator.load_operator_authority(site, sockdir / "keys", sockdir / "approval.pub")
    assert (sockdir / "keys/approval.key").read_text() == key                # generated once
    assert (sockdir / "approval.pub").read_text() == op.authority.public_key_hex()


def test_await_approval_over_sockets_with_human_decision(sockdir):
    op = _human(sockdir)
    stop = threading.Event()
    asock, dsock = str(sockdir / "a.sock"), str(sockdir / "d.sock")
    operator.start(op, asock, dsock, stop)
    assert os.stat(dsock).st_mode & 0o777 == 0o600
    try:
        def human():
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                listing = operator.list_pending(dsock)
                if listing["pending"]:
                    inc = listing["pending"][0]["incident_id"]
                    assert operator.approve(inc, "carol", dsock, **_seen_sock(listing, inc))["ok"]
                    return
                time.sleep(0.05)
        th = threading.Thread(target=human)
        th.start()
        out = operator.await_approval(asock, incident_id="inc-9", node_id="bus-634", plant_time_s=5.0,
                                      wait_s=10.0, poll_s=0.05, plant_time_fn=lambda: 6.0)
        th.join()
        assert out["approved"] and out["token"]["incident_id"] == "inc-9" and out["approved_by"] == "carol"
    finally:
        stop.set()


def test_await_approval_expires_and_aborts(sockdir):
    op = _human(sockdir)
    stop = threading.Event()
    asock, dsock = str(sockdir / "a.sock"), str(sockdir / "d.sock")
    operator.start(op, asock, dsock, stop)
    try:
        out = operator.await_approval(asock, incident_id="i", node_id="n", plant_time_s=None, wait_s=0.3, poll_s=0.05)
        assert out == {**out, "approved": False, "token": None, "reason": "approval_wait_expired"}
        out = operator.await_approval(asock, incident_id="i", node_id="n", plant_time_s=None, wait_s=5,
                                      poll_s=0.05, should_stop=lambda: True)
        assert out["reason"] == "approval_wait_aborted"
        assert operator.await_approval(None, incident_id="i", node_id="n", plant_time_s=None, wait_s=1,
                                       poll_s=0.1)["reason"] == "approval_authority_unconfigured"
        assert operator.deny("i", "dave", "no", dsock, **_seen_sock(operator.list_pending(dsock), "i"))["ok"]
        out = operator.await_approval(asock, incident_id="i", node_id="n", plant_time_s=None, wait_s=1, poll_s=0.05)
        assert out["approved"] is False and out["reason"] == "operator_denied"
    finally:
        stop.set()


def test_await_approval_with_scripted_operator(sockdir):
    stop, ready = threading.Event(), threading.Event()
    sock = str(sockdir / "s.sock")
    threading.Thread(target=approvals.serve, args=(approvals.ScriptedOperator(approvals.ApprovalAuthority()), sock,
                                                   ready, stop), daemon=True).start()
    ready.wait(5)
    try:
        t0 = time.monotonic()
        out = operator.await_approval(sock, incident_id="x", node_id="bus-634", plant_time_s=1.0, wait_s=5,
                                      poll_s=1.0)
        assert out["approved"] and out["token"]["incident_id"] == "x" and time.monotonic() - t0 < 1.0
    finally:
        stop.set()


def test_reintegrate_cli_approves_pending_and_never_restores(sockdir, monkeypatch):
    from agents.response import actions
    calls = []
    monkeypatch.setattr(actions, "request_action", lambda *a, **k: calls.append((a, k)))
    op = _human(sockdir)
    stop = threading.Event()
    asock, dsock = str(sockdir / "a.sock"), str(sockdir / "d.sock")
    operator.start(op, asock, dsock, stop)
    try:
        out = reintegrate_cli.request_approval("bus-634", socket_path=dsock, request_id="r", evidence_hash="h")
        assert out["handed_off"] is False and "no pending request" in out["reason"]
        approvals.request_approval(asock, incident_id="inc-1", node_id="bus-634", plant_time_s=1.0)
        approvals.request_approval(asock, incident_id="inc-2", node_id="bus-634", plant_time_s=1.0)
        seen = _seen_sock(operator.list_pending(dsock), "inc-2")
        # without the reviewed request named, nothing is approved
        out = reintegrate_cli.request_approval("bus-634", socket_path=dsock)
        assert out["handed_off"] is False and "--request-id" in out["reason"]
        out = reintegrate_cli.request_approval("bus-634", socket_path=dsock, request_id=seen["request_id"],
                                               evidence_hash="0" * 64)
        assert out["handed_off"] is False and "request_changed" in out["reason"]
        out = reintegrate_cli.request_approval("bus-634", incident_id="inc-2", socket_path=dsock,
                                               request_id=seen["request_id"], evidence_hash=seen["evidence_hash"])
        assert out["handed_off"] and out["approved"] and out["reintegrated"] is False and out["incident_id"] == "inc-2"
        assert calls == []
        assert approvals.request_approval(asock, incident_id="inc-2", node_id="bus-634", plant_time_s=1.0)["approved"]
    finally:
        stop.set()
    # authority down: refused, nothing approved
    out = reintegrate_cli.request_approval("bus-634", socket_path=str(sockdir / "gone.sock"), request_id="r",
                                           evidence_hash="h")
    assert out["handed_off"] is False and "unreachable" in out["reason"]


def test_serve_does_not_need_a_scripted_operator_site():
    """The human authority runs on a site whose manifest refuses the scripted operator."""
    m = load_manifest("hil-rtds")
    assert m.get("authority.allow_scripted_operator") is False
    src = (ROOT / "agents/healing/operator.py").read_text()
    assert "allow_scripted_operator" not in src.split("def main", 1)[1]


# --- round 3, findings 1 and 2 ------------------------------------------------------

def test_second_request_never_replaces_the_reviewed_one(sockdir):
    """Finding 1: a second request for a pending incident used to replace its
    node, and decide() took only the incident id, so a human could approve
    a node they never saw."""
    op = _human(sockdir)
    first = op.handle(_req(evidence={"verify_clean": True, "window_s": 2700}))
    seen = _seen(op)
    swap = op.handle(_req(node="load-671", evidence={"verify_clean": True, "window_s": 2700}))
    assert swap["reason"] == "pending_request_conflict" and not swap["pending"]
    assert op.list_pending()[0]["node_id"] == "bus-634" and op.list_pending()[0]["request_id"] == first["request_id"]
    # the decision must name exactly what the listing showed
    assert op.decide("inc-1", True, "alice")["ok"] is False
    assert op.decide("inc-1", True, "alice", **dict(seen, node_id="load-671"))["reason"] == "request_changed"
    assert op.decide("inc-1", True, "alice", **dict(seen, evidence_hash="0" * 64))["reason"] == "request_changed"
    assert op.decide("inc-1", True, "alice", **dict(seen, request_id="r0"))["reason"] == "request_changed"
    # new evidence (a re-verification) supersedes the reviewed request: the
    # old listing can no longer be decided, the new one must be reviewed
    other = op.handle(_req(evidence={"verify_clean": True, "window_s": 1}))
    assert other["pending"] and other["request_id"] != first["request_id"]
    assert op.decide("inc-1", True, "alice", **seen)["reason"] == "request_changed"
    seen2 = _seen(op)
    assert op.decide("inc-1", True, "alice", **seen2)["ok"]
    tok = op.handle(_req(evidence={"verify_clean": True, "window_s": 1}))["token"]
    assert tok["node_id"] == "bus-634" and tok["evidence_hash"] == seen2["evidence_hash"]
    assert tok["request_id"] == seen2["request_id"]


def test_concurrent_approve_and_deny_decide_once(sockdir):
    op = _human(sockdir)
    op.handle(_req())
    seen = _seen(op)
    barrier = threading.Barrier(8)
    results = []

    def go(i):
        barrier.wait()
        results.append(op.decide("inc-1", i % 2 == 0, f"op{i}", **seen))
    threads = [threading.Thread(target=go, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(1 for r in results if r["ok"]) == 1
    # exactly one token or one denial is delivered, once
    first, second = op.handle(_req()), op.handle(_req())
    assert first["pending"] is False and second["pending"] is True
    assert (first["token"] is not None) == first["approved"]


def test_isolation_after_decision_drops_it(sockdir):
    """Finding 2: a decision made before the node's last signed isolation is
    dropped undelivered, and a pending request from before it is replaced."""
    iso = {"t": None}
    op = operator.HumanOperator(approvals.ApprovalAuthority(), token_ttl_s=60, decision_log=sockdir / "d.jsonl",
                                isolation_fn=lambda node: iso["t"])
    r1 = op.handle(_req())
    assert op.decide("inc-1", True, "alice", **_seen(op))["ok"]
    time.sleep(0.01)
    iso["t"] = time.time()                     # the signer signs a new isolation of the node
    out = op.handle(_req())
    assert out["pending"] and out["request_id"] != r1["request_id"] and out["token"] is None
    assert op.superseded and op.superseded[0]["kind"] == "decision"
    log = [json.loads(x) for x in (sockdir / "d.jsonl").read_text().splitlines()]
    assert log[-1]["event"] == "decision_superseded_by_isolation"
    # a pending request first seen before a later isolation is replaced too
    time.sleep(0.01)
    iso["t"] = time.time()
    again = op.handle(_req())
    assert again["pending"] and again["request_id"] != out["request_id"]
    # the request's own claim of the isolation counts as well (it can only drop more)
    op2 = _human(sockdir)
    op2.handle(_req(inc="x"))
    assert op2.decide("x", True, "bob", **_seen(op2, "x"))["ok"]
    time.sleep(0.01)
    assert op2.handle(_req(inc="x", last_isolation_wall_s=time.time()))["pending"]


def test_human_token_carries_decision_time_and_signer_refuses_a_pre_isolation_decision(sockdir):
    """Finding 2, the binding check: the token's decided_at is the moment the
    human decided; the signer compares it with its own record of the last
    signed isolation, so a decision made before an isolation is refused
    even when the token is collected after it."""
    from agents.core.audit import new_decision_id
    from agents.core.signer import Signer
    site = load_manifest("replay")
    op = _human(sockdir)
    signer = Signer(site, approval_public_key=op.authority.private_key.public_key())
    op.handle(_req())
    assert op.decide("inc-1", True, "alice", **_seen(op))["ok"]
    time.sleep(0.01)
    iso = signer.handle({"op": "authorize", "decision_id": new_decision_id(), "node_id": "bus-634",
                         "action": "isolate_node", "threat_confidence": 0.99, "detector_id": "zscore",
                         "calibration_hash": site.calibration_hash, "plant_time_s": 1_000.0})
    if iso["envelope"] is None:
        pytest.skip(f"isolation not signed here (needs the OPA sidecar): {iso['decision']}")
    tok = op.handle(_req())["token"]                  # no isolation_fn: collected after the isolation
    assert tok["decided_at"] < iso["envelope"]["timestamp"] <= tok["issued_at"]
    r = signer.handle({"op": "authorize", "decision_id": new_decision_id(), "node_id": "bus-634",
                       "action": "reintegrate_node", "threat_confidence": 0.0, "incident_id": "inc-1",
                       "calibration_hash": site.calibration_hash, "plant_time_s": 2_000.0, "approval_token": tok})
    assert r["decision"]["reason"] == "approval_predates_isolation"


def test_clock_skew_is_declared_and_applied():
    pub_auth = approvals.ApprovalAuthority()
    pub = pub_auth.private_key.public_key()
    now = time.time()
    tok = pub_auth.issue("i", "n", decided_at=now - 0.5)
    kw = dict(node_id="n", incident_id="i", plant_time_s=None)
    assert approvals.verify_token(pub, tok, last_isolation_wall_s=now - 1.0, **kw) is None
    # with a declared skew of 1 s, a decision 0.5 s after the isolation may predate it
    assert approvals.verify_token(pub, tok, last_isolation_wall_s=now - 1.0, clock_skew_s=1.0, **kw) == \
        "approval_predates_isolation"
    future = pub_auth.issue("i", "n", decided_at=now + 30)
    assert approvals.verify_token(pub, future, clock_skew_s=1.0, **kw) == "approval_decided_in_future"
    nan = pub_auth.issue("i", "n", decided_at=float("nan"))
    assert approvals.verify_token(pub, nan, **kw) == "approval_token_malformed"
    with pytest.raises(ValueError):
        approvals.approval_clock_skew(type("M", (), {"name": "m", "get": lambda self, k, d=None: -1})())


# --- round 3, finding 11: per-node commit lock ----------------------------------

def test_commit_lock_is_per_node_with_timeout():
    """A slow write on one node no longer blocks another node's commit, and a
    commit that cannot get its node's lock is refused, not left waiting."""
    from agents.healing import reintegration_commit as rc

    class Gov:
        def decide(self, *a, **k):
            return type("D", (), {"verdict": "allow"})()
    rc.reset()
    try:
        for inc, node in (("a1", "n-a"), ("a2", "n-a"), ("b1", "n-b")):
            rc.grant_approval(inc, node)
        release, entered = threading.Event(), threading.Event()

        def slow_write():
            entered.set()
            release.wait(5)
            return {"ok": 1}
        th = threading.Thread(target=rc.commit_and_write, args=("a1", "normal", Gov(), lambda: {"verify_clean": True},
                                                               lambda: 0, slow_write), kwargs={"node_id": "n-a"})
        th.start()
        assert entered.wait(5)
        t0 = time.monotonic()
        other = rc.commit_and_write("b1", "normal", Gov(), lambda: {"verify_clean": True}, lambda: 0,
                                    lambda: {"ok": 2}, node_id="n-b")
        assert other.committed and time.monotonic() - t0 < 1.0
        same = rc.commit_and_write("a2", "normal", Gov(), lambda: {"verify_clean": True}, lambda: 0,
                                   lambda: {"ok": 3}, node_id="n-a", lock_timeout_s=0.2)
        assert not same.committed and same.reason == "commit_lock_timeout"
        release.set()
        th.join(5)
        # a withdrawal still lands (before or after, never inside a commit)
        rc.withdraw_approval("a2")
        assert not rc.is_approved("a2")
    finally:
        release.set()
        rc.reset()


def test_new_evidence_supersedes_pending_request_and_stale_decision(sockdir):
    """A re-verification's new evidence replaces the pending request; a
    decision taken on older evidence is not delivered."""
    op = _human(sockdir)
    first = op.handle(_req(evidence={"v": 1}))
    assert first["pending"]
    second = op.handle(_req(evidence={"v": 2}))
    assert second["pending"] and second["request_id"] != first["request_id"]
    assert op.handle(_req(node="load-671", evidence={"v": 2}))["reason"] == "pending_request_conflict"
    assert op.decide("inc-1", True, "tester", **_seen(op))["ok"]
    stale = op.handle(_req(evidence={"v": 3}))
    assert stale["pending"] and stale["token"] is None
