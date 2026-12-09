"""WS9 policy distribution tests (ADR 0017). Registration goes to the
in-process policy ledger from conftest (the policy registry's ledger in
this test session); one test runs against the local CometBFT node when it
lists a policy writer. Never touches the live OPA sidecar (installs go to a
stub that answers like OPA)."""
from __future__ import annotations

import http.server
import json
import threading
from pathlib import Path

import pytest
import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agents.core.governance import stamp_policy
from agents.core.policy_hub import BundleStore, PolicyAuthority, PolicyPeer, sync_once, verify_bundle

REAL_LEDGER = "http://127.0.0.1:26657"
ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _ledger(policy_registry_ledger):
    global LEDGER
    import os
    LEDGER = os.environ["DAAISA_POLICY_LEDGER_RPC"]


class _StubOPA(http.server.BaseHTTPRequestHandler):
    """Answers GET /v1/policies with the last installed module and PUT
    with 200, like OPA (install_into_opa reads the live set back)."""
    received: list = []

    def do_PUT(self):
        n = int(self.headers["Content-Length"])
        _StubOPA.received.append(self.rfile.read(n).decode())
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        mods = [{"id": "policies/policy.rego", "raw": _StubOPA.received[-1]}] if _StubOPA.received else []
        body = json.dumps({"result": mods}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def opa_stub():
    _StubOPA.received = []
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StubOPA)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _variant(marker: str) -> str:
    base = (ROOT / "governance/policies/policy.rego").read_text()
    return stamp_policy(base + f"\n# variant {marker}\n")


def test_registered_bundle_spreads_peer_to_peer_and_installs(opa_stub):
    auth = PolicyAuthority()
    bundle = auth.sign_bundle(_variant("a"))
    auth.register(LEDGER, bundle)
    origin_store = BundleStore()
    origin_store.add(bundle)
    origin = PolicyPeer(origin_store, auth.public_key, LEDGER)
    relay_store = BundleStore()
    relay = PolicyPeer(relay_store, auth.public_key, LEDGER)
    try:
        # a second site learns it from the origin and can then serve it itself
        r1 = sync_once([origin.url], relay_store, auth.public_key, LEDGER, None, None)
        assert r1.reason == "installed" or r1.installed == bundle["version"]
        origin.close()
        r2 = sync_once([origin.url, relay.url], BundleStore(), auth.public_key, LEDGER, opa_stub, None)
        assert r2.installed == bundle["version"] and r2.peer == relay.url
        assert _StubOPA.received and _StubOPA.received[-1] == bundle["text"]
    finally:
        relay.close()


def test_unregistered_forged_and_tampered_bundles_refused(opa_stub):
    auth = PolicyAuthority()
    unregistered = auth.sign_bundle(_variant("unregistered"))
    assert verify_bundle(unregistered, auth.public_key, LEDGER) == "unregistered_version"
    rogue = PolicyAuthority(Ed25519PrivateKey.generate())
    forged = rogue.sign_bundle(_variant("forged"))
    rogue.register(LEDGER, forged)
    assert verify_bundle(forged, auth.public_key, LEDGER) == "bad_signature"
    # the rogue's own registration does not register the version for our authority
    assert verify_bundle(dict(forged, signature=auth.sign_bundle(forged["text"])["signature"],
                              issued_at=forged["issued_at"]), auth.public_key, LEDGER) in \
        ("bad_signature", "unregistered_version")
    good = auth.sign_bundle(_variant("good"))
    auth.register(LEDGER, good)
    tampered = dict(good, text=good["text"].replace("> 0.85", "> 0.10"))
    assert verify_bundle(tampered, auth.public_key, LEDGER) == "bad_signature"
    store = BundleStore()
    store.add(forged)
    bad_peer = PolicyPeer(store, auth.public_key, LEDGER)
    try:
        r = sync_once([bad_peer.url], BundleStore(), auth.public_key, LEDGER, opa_stub, None)
        assert r.installed is None and "bad_signature" in r.reason and _StubOPA.received == []
        # a peer refuses to store an unregistered bundle pushed to it
        resp = requests.post(f"{bad_peer.url}/bundle", json=unregistered, timeout=2)
        assert resp.status_code == 403 and resp.json()["error"] == "unregistered_version"
    finally:
        bad_peer.close()


def test_no_peer_keeps_last_policy(opa_stub):
    auth = PolicyAuthority()
    r = sync_once(["http://127.0.0.1:9"], BundleStore(), auth.public_key, LEDGER, opa_stub, "v-current")
    assert r.installed is None and "keeping last valid policy" in r.reason and _StubOPA.received == []


def test_no_rollback_and_bad_peer_does_not_block(opa_stub):
    auth = PolicyAuthority()
    old = auth.sign_bundle(_variant("old"))
    auth.register(LEDGER, old)
    new = auth.sign_bundle(_variant("new"))
    auth.register(LEDGER, new)
    rogue = PolicyAuthority(Ed25519PrivateKey.generate()).sign_bundle(_variant("rogue"))
    s_bad, s_old, s_new = BundleStore(), BundleStore(), BundleStore()
    s_bad.add(rogue); s_old.add(old); s_new.add(new)
    peers = [PolicyPeer(s_bad, auth.public_key, LEDGER), PolicyPeer(s_old, auth.public_key, LEDGER),
             PolicyPeer(s_new, auth.public_key, LEDGER)]
    try:
        r = sync_once([p.url for p in peers], BundleStore(), auth.public_key, LEDGER, opa_stub, None)
        assert r.installed == new["version"]          # the invalid first peer did not stop the sync
        r2 = sync_once([peers[1].url], BundleStore(), auth.public_key, LEDGER, opa_stub, new["version"],
                       current_issued_at=new["issued_at"])
        assert r2.installed is None and "rollback" in r2.reason
    finally:
        for p in peers:
            p.close()


def test_against_the_local_ledger_when_it_lists_a_policy_writer(tmp_path, monkeypatch):
    """The same registration and revocation against the standing CometBFT
    node (DAAISA ledger app, ADR 0016), when its allowlist has a policy
    writer whose key this host holds (scripts/dev_ledger_keys.py)."""
    import os
    from agents.core import ledger
    from agents.core.policy_hub import registration_status
    try:
        requests.get(f"{REAL_LEDGER}/status", timeout=1).raise_for_status()
    except requests.RequestException:
        pytest.skip("local CometBFT not running")
    dev_key = Path(os.path.expanduser("~/.daaisa/run/ledger/policy.key"))
    if not dev_key.exists():
        pytest.skip("no dev policy writer key (scripts/dev_ledger_keys.py)")
    monkeypatch.setenv("DAAISA_LEDGER_WRITER_KEY_POLICY", str(dev_key))
    ledger.reset_writers()
    auth = PolicyAuthority()
    b = auth.sign_bundle(_variant("real-ledger"))
    try:
        auth.register(REAL_LEDGER, b)
    except ledger.LedgerRejected as e:
        pytest.skip(f"the local chain does not accept this policy writer: {e}")
    assert verify_bundle(b, auth.public_key, REAL_LEDGER) is None
    auth.revoke(REAL_LEDGER, b["version"])
    assert registration_status(b["version"], auth.public_key, REAL_LEDGER)[1] == "revoked_version"
    ledger.reset_writers()


# --- round-3 review: squatting, revocation, staleness, OPA restart, caps ------------

def _wait(cond, timeout_s=3.0):
    import time
    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return cond()


def test_revocation_cannot_be_blocked(tmp_path, monkeypatch):
    """On the DAAISA app's rules (StubLedger), the policy writer can write an
    authority's registration or revocation key only with that authority's
    co-signature: a pre-written revocation by anyone else is refused, so
    the authority can always revoke."""
    from agents.core import ledger
    from agents.core.policy_hub import registration_status, revocation_key
    from agents.core.test_ledger_support import StubLedger
    pub = ledger.generate_writer_key(tmp_path / "policy.key")
    al = ledger.make_allowlist([ledger.role_entry("policy-writer", pub, "policy", "replay")])
    writer = ledger.LedgerWriter.from_file(tmp_path / "policy.key", "policy")
    auth, rogue = PolicyAuthority(), PolicyAuthority()
    b = auth.sign_bundle(_variant("unblockable"))
    with StubLedger(al) as stub:
        import os
        monkeypatch.setenv("DAAISA_LEDGER_CHAIN_ID", stub.chain)      # quorum reads count the pinned chain
        os.environ["DAAISA_LEDGER_WRITER_KEY_POLICY"] = str(tmp_path / "policy.key")
        ledger.reset_writers()
        try:
            auth.register(stub.url, b)
            assert registration_status(b["version"], auth.public_key, stub.url)[1] is None
            squat = {"kind": "policy_revocation", "version": b["version"], "revoked_at": 1.0, "reason": "squat"}
            for kw in ({}, {"authority": rogue.private_key}):
                with pytest.raises(ledger.LedgerRejected) as e:
                    ledger.commit(stub.url, revocation_key(auth.public_key, b["version"]), squat, writer=writer, **kw)
                assert e.value.code == 9
            # a registration for the rogue's own key is fine and changes nothing for ours
            rogue.register_version(stub.url, b["version"])
            auth.revoke(stub.url, b["version"], reason="test")
            assert registration_status(b["version"], auth.public_key, stub.url)[1] == "revoked_version"
        finally:
            os.environ.pop("DAAISA_LEDGER_WRITER_KEY_POLICY", None)
            ledger.reset_writers()


def test_revoked_version_dropped_within_refresh_interval():
    from agents.core.policy_hub import AcceptedVersions
    auth = PolicyAuthority()
    b = auth.sign_bundle(_variant("drop-on-revoke"))
    auth.register(LEDGER, b)
    acc = AcceptedVersions(auth.public_key, LEDGER, refresh_s=0.1, live_versions=lambda: {b["version"]}).start()
    try:
        assert _wait(lambda: acc.check(b["version"]) is None)
        auth.revoke(LEDGER, b["version"])
        assert _wait(lambda: acc.check(b["version"]) == "revoked_version", timeout_s=1.0)
    finally:
        acc.stop()


def test_stale_revocation_read_fails_closed(fake_ledger):
    """While the ledger cannot be read the set keeps what it learned, but
    only for max_stale_s; then the version is rejected."""
    import time
    from agents.core.policy_hub import AcceptedVersions
    auth = PolicyAuthority()
    b = auth.sign_bundle(_variant("stale"))
    auth.register(fake_ledger.url, b)
    acc = AcceptedVersions(auth.public_key, fake_ledger.url, refresh_s=0.05, max_stale_s=0.3,
                           live_versions=lambda: {b["version"]})
    acc.refresh_once()
    assert acc.check(b["version"]) is None
    fake_ledger.down = True
    acc.refresh_once()
    assert acc.check(b["version"]) is None                    # within the bound
    time.sleep(0.35)
    acc.refresh_once()                                         # still unreadable
    assert acc.check(b["version"]) == "policy_acceptance_stale"
    fake_ledger.down = False
    acc.refresh_once()
    assert acc.check(b["version"]) is None


def test_miss_wakes_refresher_and_is_retryable():
    """The first allow after a policy change finds the version unverified;
    the miss wakes the refresher, so the next decision succeeds without a
    ledger call on the dispatch path."""
    from agents.core.policy_hub import AcceptedVersions
    auth = PolicyAuthority()
    b = auth.sign_bundle(_variant("wake"))
    auth.register(LEDGER, b)
    acc = AcceptedVersions(auth.public_key, LEDGER, refresh_s=60.0).start()
    try:
        reason = acc.check(b["version"])
        assert reason == "policy_version_not_yet_verified" and acc.retry_after_s(reason) is not None
        assert _wait(lambda: acc.check(b["version"]) is None, timeout_s=2.0)
        assert acc.retry_after_s("revoked_version") is None
    finally:
        acc.stop()


def test_quorum_read_of_revocation():
    """With several ledger endpoints, one node hiding a revocation does not
    keep a version accepted, and an absence needs a majority to answer."""
    from agents.core.conftest import FakeLedger
    from agents.core.policy_hub import registration_status
    auth = PolicyAuthority()
    v = auth.sign_bundle(_variant("quorum"))["version"]
    a, b, c = FakeLedger(), FakeLedger(), FakeLedger()
    try:
        for led in (a, b, c):
            auth.register_version(led.url, v)
        auth.revoke(b.url, v)                          # only node b shows it (a and c lag or hide it)
        assert registration_status(v, auth.public_key, f"{a.url},{b.url},{c.url}")[1] == "revoked_version"
        assert registration_status(v, auth.public_key, f"{a.url},{c.url}")[1] is None
        c.down = True
        assert registration_status(v, auth.public_key, f"{a.url},{c.url}")[1].startswith("ledger_unreachable")
        # round-4 review: one node listed twice (in any spelling, or under
        # another address that reports the same node id) answers once
        assert registration_status(v, auth.public_key, f"{a.url},{a.url},{c.url}")[1].startswith("ledger_unreachable")
        alias = a.url.replace("127.0.0.1", "localhost")
        assert registration_status(v, auth.public_key, f"{a.url},{a.url}/,{c.url}")[1].startswith("ledger_unreachable")
        a.node_id = "aa" * 20
        assert registration_status(v, auth.public_key, f"{a.url},{alias},{c.url}")[1].startswith("ledger_unreachable")
    finally:
        for led in (a, b, c):
            led.close()


def _byzantine_trio(auth, v):
    """Three nodes with distinct ids, the version registered on each."""
    from agents.core.conftest import FakeLedger
    nodes = [FakeLedger() for _ in range(3)]
    for i, led in enumerate(nodes):
        led.node_id = f"{i:02x}" * 20
        auth.register_version(led.url, v)
    return nodes


def _garbage_revocation(led, auth, v, payload):
    """Writes `payload` at the authority's revocation key on one node, as a
    lying node (or a squatter on an unbound chain) would show it."""
    from agents.core import ledger
    ledger.commit(led.url, policy_hub_mod().revocation_key(auth.public_key, v), payload)


def policy_hub_mod():
    from agents.core import policy_hub
    return policy_hub


def test_one_byzantine_node_cannot_deny_a_version():
    """Round-4 review, finding 1: a foreign or invalid record at the
    revocation key shown by one node used to make the version not accepted
    on that node's word. Now it raises an alert and the quorum judges it:
    the two honest nodes of three keep the version accepted."""
    ph = policy_hub_mod()
    auth = PolicyAuthority()
    v = auth.sign_bundle(_variant("byzantine"))["version"]
    a, b, c = _byzantine_trio(auth, v)
    rpc = f"{a.url},{b.url},{c.url}"
    try:
        for i, payload in enumerate(({"garbage": True}, "not a record",
                                     {"kind": "policy_revocation", "version": v, "revoked_at": 1.0,
                                      "signature": "00" * 64})):
            vv = auth.sign_bundle(_variant(f"byzantine-{i}"))["version"]
            for led in (a, b, c):
                auth.register_version(led.url, vv)
            _garbage_revocation(b, auth, vv, payload if not isinstance(payload, dict) else dict(payload, version=vv))
            before = len(ph.dispute_alerts)
            assert ph.registration_status(vv, auth.public_key, rpc)[1] is None
            alert = ph.dispute_alerts[-1]
            assert len(ph.dispute_alerts) == before + 1 and alert["version"] == vv and not alert["decided"]
            assert alert["disputed"] == ["revocation_key_squatted"]
        # a quorum (2 of 3) shows the foreign record: the chain holds it, fail closed
        _garbage_revocation(a, auth, v, {"squat": 1})
        _garbage_revocation(b, auth, v, {"squat": 1})
        assert ph.registration_status(v, auth.public_key, rpc)[1] == "revocation_key_squatted"
        assert ph.dispute_alerts[-1]["decided"]
        # the authority's own signed revocation on one node still revokes
        w = auth.sign_bundle(_variant("byzantine-revoke"))["version"]
        for led in (a, b, c):
            auth.register_version(led.url, w)
        auth.revoke(c.url, w)
        assert ph.registration_status(w, auth.public_key, rpc)[1] == "revoked_version"
        # one disputed, one honest, one down: no quorum either way, nothing learned
        x = auth.sign_bundle(_variant("byzantine-split"))["version"]
        for led in (a, b, c):
            auth.register_version(led.url, x)
        _garbage_revocation(a, auth, x, {"squat": 1})
        c.down = True
        assert ph.registration_status(x, auth.public_key, rpc)[1].startswith("ledger_unreachable")
    finally:
        for led in (a, b, c):
            led.close()


def test_node_on_another_chain_does_not_count():
    """Round-4 review, finding 3: an endpoint that serves another chain is
    no answer for this one, so it cannot make up a quorum for "not revoked"."""
    ph = policy_hub_mod()
    auth = PolicyAuthority()
    v = auth.sign_bundle(_variant("other-chain"))["version"]
    a, b, c = _byzantine_trio(auth, v)
    try:
        auth.revoke(a.url, v)
        b.down = True
        c.chain = "attacker-chain"
        status = ph.registration_status(v, auth.public_key, f"{b.url},{c.url},{a.url}")[1]
        assert status == "revoked_version"
        status = ph.registration_status(v, auth.public_key, f"{b.url},{c.url}")[1]
        assert status.startswith("ledger_unreachable")
        a2 = ph.registration_status(v, auth.public_key, f"{c.url},{b.url},{a.url}")
        assert a2[1] == "revoked_version"
    finally:
        for led in (a, b, c):
            led.close()


def test_accepted_set_survives_one_lying_node():
    """The accepted set (dispatch) keeps a version accepted when one node of
    three shows an invalid revocation record; the refresh learns, it does
    not lapse to stale."""
    ph = policy_hub_mod()
    auth = PolicyAuthority()
    v = auth.sign_bundle(_variant("acc-byzantine"))["version"]
    a, b, c = _byzantine_trio(auth, v)
    try:
        _garbage_revocation(c, auth, v, {"kind": "policy_revocation", "version": v, "revoked_at": 2.0,
                                         "signature": "11" * 64})
        acc = ph.AcceptedVersions(auth.public_key, f"{a.url},{b.url},{c.url}", refresh_s=60.0,
                                  live_versions=lambda: {v}, max_stale_s=60.0)
        acc.refresh_once()
        assert acc.check(v) is None
    finally:
        for led in (a, b, c):
            led.close()


class _OPA(http.server.BaseHTTPRequestHandler):
    """A stub OPA keeping modules by id. `corrupt` makes the live text differ
    from what was PUT (a failed install); `fail_put` refuses the PUT."""
    modules: dict = {}
    corrupt = False
    fail_put = False

    def do_PUT(self):
        n = int(self.headers["Content-Length"])
        body = self.rfile.read(n).decode()
        if _OPA.fail_put and "variant new" in body:
            self.send_response(500)
            self.end_headers()
            return
        _OPA.modules[self.path.split("/v1/policies/", 1)[1]] = body + ("\n# corrupted" if _OPA.corrupt and "variant new" in body else "")
        self.send_response(200)
        self.end_headers()

    def do_DELETE(self):
        _OPA.modules.pop(self.path.split("/v1/policies/", 1)[1], None)
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        body = json.dumps({"result": [{"id": k, "raw": v} for k, v in _OPA.modules.items()]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def opa_modules():
    boot = (ROOT / "governance/policies/policy.rego").read_text()
    _OPA.modules, _OPA.corrupt, _OPA.fail_put = {"policies/policy.rego": boot}, False, False
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OPA)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", boot
    srv.shutdown()


def test_failed_install_restores_previous_module(opa_modules):
    from agents.core.policy_hub import install_into_opa
    url, boot = opa_modules
    new = _variant("new")
    _OPA.corrupt = True
    with pytest.raises(RuntimeError, match="previous module restored"):
        install_into_opa(url, new)
    assert _OPA.modules == {"policies/policy.rego": boot}
    _OPA.corrupt, _OPA.fail_put = False, True
    with pytest.raises(RuntimeError, match="previous module restored"):
        install_into_opa(url, new)
    assert _OPA.modules == {"policies/policy.rego": boot}
    _OPA.fail_put = False
    assert install_into_opa(url, new) == "policies/policy.rego" and _OPA.modules["policies/policy.rego"] == new
    # a text that would leave an invalid live set is not installed at all
    with pytest.raises(RuntimeError, match="not installed"):
        install_into_opa(url, new.replace('policy_version := "', 'policy_version := "0'))
    assert _OPA.modules["policies/policy.rego"] == new


def test_opa_restart_reinstalls_newer_policy(opa_modules, tmp_path):
    """After an OPA restart the sidecar runs its boot policy again; the
    next sync compares with the live OPA, not with its state file, and
    installs the newer bundle again (from the state file when no peer is
    reachable). The stored issued_at stays the rollback floor."""
    url, boot = opa_modules
    auth = PolicyAuthority()
    old = auth.sign_bundle(_variant("old-r"))
    auth.register(LEDGER, old)
    new = auth.sign_bundle(_variant("new-r"))
    auth.register(LEDGER, new)
    store = BundleStore()
    store.add(new)
    peer = PolicyPeer(store, auth.public_key, LEDGER)
    state = str(tmp_path / "state.json")
    try:
        r = sync_once([peer.url], BundleStore(), auth.public_key, LEDGER, url, None, state_path=state)
        assert r.installed == new["version"]
        assert sync_once([peer.url], BundleStore(), auth.public_key, LEDGER, url, None,
                         state_path=state).reason.startswith("already current")
        _OPA.modules = {"policies/policy.rego": boot}             # OPA restarted on its boot policy
        r = sync_once([], BundleStore(), auth.public_key, LEDGER, url, None, state_path=state)
        assert r.installed == new["version"] and r.peer == "local-state", r
        assert _OPA.modules["policies/policy.rego"] == new["text"]
        # rollback floor: an older bundle is still refused after the restart
        _OPA.modules = {"policies/policy.rego": boot}
        s_old = BundleStore()
        s_old.add(old)
        p_old = PolicyPeer(s_old, auth.public_key, LEDGER)
        try:
            import os
            os.remove(state)       # only the floor in memory: an older peer bundle is refused
            r = sync_once([p_old.url], BundleStore(), auth.public_key, LEDGER, url, None,
                          current_issued_at=new["issued_at"])
            assert r.installed is None and "rollback" in r.reason
        finally:
            p_old.close()
    finally:
        peer.close()


def test_resource_caps(tmp_path):
    import http.client
    from agents.core import policy_hub
    auth = PolicyAuthority()
    big = dict(auth.sign_bundle(_variant("big")), text="x" * (policy_hub.MAX_POLICY_TEXT_BYTES + 1))
    assert verify_bundle(big, auth.public_key, LEDGER) == "too_large"
    assert verify_bundle(dict(big, version="../etc"), auth.public_key, LEDGER) == "malformed"
    store = BundleStore(max_bundles=3)
    for i in range(5):
        b = auth.sign_bundle(_variant(f"cap{i}"))
        store.add(b)
    assert len(store.bundles) == 3 and store.latest()["version"] == b["version"]
    peer = PolicyPeer(BundleStore(), auth.public_key, LEDGER)
    try:
        host, port = peer.url.rsplit(":", 1)
        for length, want in (("-1", 400), ("abc", 400), (str(policy_hub.MAX_BUNDLE_BYTES + 1), 413)):
            c = http.client.HTTPConnection(host.split("//")[1], int(port), timeout=5)
            c.putrequest("POST", "/bundle")
            c.putheader("Content-Length", length)
            c.endheaders()
            assert c.getresponse().status == want, length
            c.close()
        assert requests.get(f"{peer.url}/bundle/..%2f..%2fetc", timeout=2).status_code == 404
    finally:
        peer.close()
    acc = policy_hub.AcceptedVersions(auth.public_key, LEDGER, max_versions=4)
    for i in range(10):
        acc.check(f"{i:064x}")
    assert len(acc._pending) <= 4
    acc.refresh_once()
    assert len(acc._state) <= 4
