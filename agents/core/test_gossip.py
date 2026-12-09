"""WS9 gossip tests: validator rules, then two libp2p peers on loopback."""
from __future__ import annotations

import json
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agents.core.gossip import GossipNode, GossipSigner, GossipValidator, MAX_MESSAGE_BYTES


def _validator(*signers, **kw):
    return GossipValidator({s.origin: s.public_key for s in signers}, **kw)


def test_accepts_signed_and_rejects_forged_untrusted_replayed_stale_large():
    a = GossipSigner("site-a")
    v = _validator(a)
    raw = a.make({"indicator": "malicious_setpoint", "node": "bus-634"})
    msg, why = v.check(raw)
    assert msg and why is None
    assert v.check(raw)[1] == "replay"
    forged = json.loads(a.make({"x": 1}))
    forged["indicator"] = {"x": 2}
    assert v.check(json.dumps(forged).encode())[1] == "bad_signature"
    imposter = GossipSigner("site-a", Ed25519PrivateKey.generate())
    assert v.check(imposter.make({"x": 3}))[1] == "bad_signature"
    assert v.check(GossipSigner("site-z").make({}))[1] == "untrusted_origin"
    old = a.make({"x": 4})
    assert v.check(old, now=time.time() + 120)[1] == "stale_or_future"
    big = a.make({"blob": "x" * MAX_MESSAGE_BYTES})
    assert v.check(big)[1] == "too_large"


def test_flood_is_rate_limited_per_origin():
    a, b = GossipSigner("a"), GossipSigner("b")
    v = _validator(a, b, rate_per_s=5.0, burst=10.0)
    now = time.time()
    results = [v.check(a.make({"i": i}), now=now)[1] for i in range(100)]
    assert results.count(None) == 10 and results.count("rate_limited") == 90
    assert v.check(b.make({"i": 0}), now=now)[1] is None   # one flooding origin does not silence another


def test_two_peers_exchange_validated_alerts():
    a, b = GossipSigner("site-a"), GossipSigner("site-b")
    got_b: list = []
    na = GossipNode(_validator(a, b), lambda m: None)
    nb = GossipNode(_validator(a, b), got_b.append)
    try:
        nb.connect(na.addr)
        time.sleep(2.0)
        for i in range(5):
            na.publish(a.make({"seq_hint": i}))
        na.publish(GossipSigner("site-a", Ed25519PrivateKey.generate()).make({"forged": True}))
        deadline = time.time() + 15
        while len(got_b) < 5 and time.time() < deadline:
            time.sleep(0.1)
        assert len(got_b) == 5 and all(m["origin"] == "site-a" for m in got_b)
        assert nb.validator.rejected.get("bad_signature", 0) >= 1
    finally:
        na.close()
        nb.close()


def test_malformed_fields_never_raise():
    a = GossipSigner("site-a")
    v = _validator(a)
    bad = json.loads(a.make({"x": 1}))
    for field, val in (("issued_at", "not-a-number"), ("seq", {"x": 1}), ("signature", 5)):
        m = dict(bad, **{field: val})
        assert v.check(json.dumps(m).encode())[0] is None
    assert v.check(b"\xff\xfe")[1] in ("malformed",)


# --- round 3: restart, reorder window, topic validator, resilient loop ------------

def test_restarted_origin_is_not_silenced():
    key = Ed25519PrivateKey.generate()
    first = GossipSigner("site-a", key)
    v = GossipValidator({"site-a": key.public_key()})
    for i in range(3):
        assert v.check(first.make({"i": i}))[1] is None
    time.sleep(0.001)
    restarted = GossipSigner("site-a", key)      # a new process: seq restarts from time_ns
    assert v.check(restarted.make({"i": 0}))[1] is None


def test_out_of_order_within_window_accepted_replay_and_old_rejected():
    a = GossipSigner("site-a", seq_start=1000)
    v = GossipValidator({"site-a": a.public_key}, window=8)
    msgs = [a.make({"i": i}) for i in range(12)]     # seqs 1001..1012
    assert v.check(msgs[5])[1] is None
    assert v.check(msgs[2])[1] is None               # earlier, inside the window
    assert v.check(msgs[2])[1] == "replay"           # the same one again
    assert v.check(msgs[11])[1] is None              # high = 1012
    assert v.check(msgs[9])[1] is None
    assert v.check(msgs[1])[1] == "replay"           # 1002 <= 1012 - 8: outside the window
    assert v.last_seq["site-a"] == 1012


def test_non_integer_seq_rejected():
    a = GossipSigner("site-a")
    v = _validator(a)
    m = json.loads(a.make({"x": 1}))
    for bad in (True, 1.5, -3, "7"):
        body = dict(m, seq=bad)
        body["signature"] = a.private_key.sign(__import__("agents.core.gossip", fromlist=["_canonical"])._canonical(body)).hex()
        assert v.check(json.dumps(body).encode())[0] is None


class _FakeNode(GossipNode):
    """GossipNode's validator and delivery hooks without starting libp2p."""

    def __init__(self, validator, on_alert, allowed_peers=None):
        from collections import OrderedDict
        self.validator, self.on_alert = validator, on_alert
        self.allowed_peers = allowed_peers
        self.origin = None
        self._accepted = OrderedDict()
        self.errors, self.last_error = {}, None


def test_topic_validator_drops_invalid_and_disallowed_peers():
    a = GossipSigner("site-a")
    got = []
    node = _FakeNode(_validator(a), got.append, allowed_peers={"peerA"})
    good = a.make({"x": 1})
    assert node.topic_validator("peerA", good, local=False) is True
    node.deliver(good)
    assert len(got) == 1
    # replay of the same payload, forged, untrusted origin: not forwarded
    assert node.topic_validator("peerA", good, local=False) is False
    assert node.topic_validator("peerA", GossipSigner("site-a", Ed25519PrivateKey.generate()).make({}),
                                local=False) is False
    assert node.topic_validator("peerA", GossipSigner("site-z").make({}), local=False) is False
    # a valid message forwarded by a peer outside the allowlist
    assert node.topic_validator("peerX", a.make({"x": 2}), local=False) is False
    assert node.validator.rejected["peer_not_allowed"] == 1
    # a message that never passed the validator is not delivered
    node.deliver(a.make({"x": 3}))
    assert len(got) == 1


def test_on_alert_exception_is_counted_not_raised():
    a = GossipSigner("site-a")

    def boom(msg):
        raise ValueError("callback bug")
    node = _FakeNode(_validator(a), boom)
    raw = a.make({"x": 1})
    assert node.topic_validator("p", raw, local=False)
    node.deliver(raw)
    assert node.errors["on_alert"] == 1


def test_node_survives_bad_peer_and_raising_callback():
    a, b = GossipSigner("site-a"), GossipSigner("site-b")
    got_b: list = []

    def flaky(msg):
        got_b.append(msg)
        if len(got_b) == 1:
            raise RuntimeError("first callback fails")
    na = GossipNode(_validator(a, b), lambda m: None)
    nb = GossipNode(_validator(a, b), flaky)
    try:
        nb.connect("/ip4/127.0.0.1/tcp/1/p2p/QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N")   # nothing listens
        nb.connect(na.addr)
        time.sleep(2.0)
        for i in range(3):
            na.publish(a.make({"i": i}))
        deadline = time.time() + 15
        while len(got_b) < 3 and time.time() < deadline:
            time.sleep(0.1)
        assert len(got_b) == 3 and nb.alive
        assert nb.errors.get("on_alert") == 1
        deadline = time.time() + 10
        while not nb.errors.get("connect") and time.time() < deadline:
            time.sleep(0.1)
        assert nb.errors.get("connect", 0) >= 1 and nb.alive
    finally:
        na.close()
        nb.close()


def test_start_from_manifest_reads_listen_address_and_trust(tmp_path):
    from agents.core import gossip

    class M:
        name = "site-m"

        def __init__(self, g):
            self.raw = {"gossip": g, "authority": {"runtime_dir": str(tmp_path / "run")}}

        def section(self, n):
            return dict(self.raw.get(n, {}))

        def get(self, dotted, default=None):
            node = self.raw
            for part in dotted.split("."):
                if not isinstance(node, dict) or part not in node:
                    return default
                node = node[part]
            return node

    other = GossipSigner("site-o")
    svc = gossip.start_from_manifest(M({"listen_host": "127.0.0.1", "listen_port": 0,
                                        "trusted": {"site-o": other.public_key.public_bytes_raw().hex()}}),
                                     lambda m: None)
    try:
        assert svc.node.addr.startswith("/ip4/127.0.0.1/")
        assert set(svc.validator.trusted) == {"site-m", "site-o"}
        key_file = tmp_path / "run" / "gossip.key"
        assert key_file.stat().st_mode & 0o777 == 0o600
        assert svc.status()["alive"]
    finally:
        svc.close()


def test_message_rejected_by_relay_is_not_forwarded():
    """a -> b -> c in a line. b does not trust site-x; c does. A site-x
    message must not reach c through b (the validator runs before forwarding),
    while a site-a message does."""
    a, x = GossipSigner("site-a"), GossipSigner("site-x")
    got_c: list = []
    na = GossipNode(_validator(a, x), lambda m: None)
    nb = GossipNode(_validator(a), lambda m: None)
    nc = GossipNode(_validator(a, x), got_c.append)
    try:
        nb.connect(na.addr)
        nc.connect(nb.addr)
        time.sleep(2.5)
        na.publish(x.make({"from": "x"}))
        na.publish(a.make({"from": "a"}))
        deadline = time.time() + 10
        while not got_c and time.time() < deadline:
            time.sleep(0.1)
        time.sleep(1.0)
        assert [m["origin"] for m in got_c] == ["site-a"]
        assert nb.validator.rejected.get("untrusted_origin", 0) >= 1
    finally:
        for n in (na, nb, nc):
            n.close()


# --- round 3, finding 7 -----------------------------------------------------------

def test_non_finite_or_non_numeric_issued_at_is_refused():
    from agents.core.gossip import _canonical
    a = GossipSigner("site-a")
    v = _validator(a)
    for val in (float("nan"), float("inf"), True, "1e9", None):
        msg = {"v": 1, "topic": "daaisa.threat_intel", "origin": "site-a", "seq": time.time_ns(), "issued_at": val,
               "indicator": {"x": 1}}
        msg["signature"] = a.private_key.sign(_canonical(msg)).hex()
        got, why = v.check(json.dumps(msg).encode())
        assert got is None and why == "malformed", (val, why)


def test_trust_file_and_key_are_permission_checked(tmp_path):
    import os
    import pytest
    from agents.core.gossip import _load_or_create_key, _trusted_from_manifest
    a = GossipSigner("site-a")
    trust = tmp_path / "trust.json"
    trust.write_text(json.dumps({"site-a": a.public_key.public_bytes_raw().hex()}))
    os.chmod(trust, 0o644)

    class M:
        def __init__(self, path):
            self.path = path

        def get(self, k, d=None):
            return {"gossip.trust_file": self.path}.get(k, d)
    assert set(_trusted_from_manifest(M(str(trust)))) == {"site-a"}
    os.chmod(trust, 0o666)
    with pytest.raises(PermissionError):
        _trusted_from_manifest(M(str(trust)))
    os.chmod(trust, 0o644)
    link = tmp_path / "link.json"
    link.symlink_to(trust)
    with pytest.raises(PermissionError, match="symlink"):
        _trusted_from_manifest(M(str(link)))
    key = tmp_path / "gossip.key"
    _load_or_create_key(str(key))
    assert oct(os.stat(key).st_mode & 0o777) == "0o600"
    _load_or_create_key(str(key))
    keylink = tmp_path / "keylink"
    keylink.symlink_to(key)
    with pytest.raises(PermissionError, match="symlink"):
        _load_or_create_key(str(keylink))
