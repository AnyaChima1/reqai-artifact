"""Signed ledger client and the DAAISA ledger app's rules (ADR 0016).

Unit tests run against agents/core/test_ledger_support.StubLedger. The live
test runs the same authorization probe that E6 runs on its cluster against
the compose ledger, when it is up with the DAAISA app and the dev writer
keys (scripts/dev_ledger_keys.py) are on its allowlist.
"""
from __future__ import annotations

import base64
import json
import os
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agents.core import ledger
from agents.core.test_ledger_support import StubLedger, signed_ledger, writer_keys  # noqa: F401

LIVE = os.environ.get("DAAISA_TEST_LEDGER_RPC", "http://127.0.0.1:26657")


def test_cross_language_vector():
    """Same seed, chain, key and value as daaisa_app_test.go TestCrossLanguageSigningVector."""
    w = ledger.LedgerWriter(Ed25519PrivateKey.from_private_bytes(bytes([1] * 32)))
    assert w.pubkey_hex == "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c"
    value = ledger.encode_value({"a": 1})
    assert value == "eyJhIjogMX0"
    assert w.sign("daaisa-test", "audit.reflex.x", value) == (
        "4bc61e8406daa6e79e8357eaf33d0cb2001bf3eb275ef8f9804bca1b60baa519"
        "ddffd74e16b309b9d2e7cd2d1efa66833dd44e9ff3ac96386ad00ffab35a9f0a")
    env = json.loads(ledger.build_tx(w, "daaisa-test", "audit.reflex.x", {"a": 1}))
    assert set(env) == {"key", "value", "writer_pubkey", "sig"}


def test_scope_matcher_matches_go():
    for p, k, ok in [("a.>", "a.b.c", True), ("a.>", "a", False), ("a.*", "a.b", True), ("a.*", "a.b.c", False),
                     ("a.b*", "a.bc", True), ("a.b*", "a.cb", False), ("a.b", "a.b", True), ("a.b", "a.b.c", False),
                     ("fl.*.*.site-a", "fl.r.1.site-a", True), ("fl.*.*.site-a", "fl.r.1.site-a-evil", False),
                     ("req12fed*", "req12fed_prod_s7_c0_r1", True)]:
        assert ledger.scope_matches(p, k) is ok, (p, k)


def test_role_for_key():
    assert ledger.role_for_key("audit.reflex.x") == "audit"
    assert ledger.role_for_key("model.abc") == "model"
    assert ledger.role_for_key("policy.v1") == "policy"
    assert ledger.role_for_key("fl.run.1.site-a") == "fl"
    assert ledger.role_for_key("req12fed_prod_s7_c0_r1") == "fl"
    assert ledger.role_for_key("decoy.replay.d1.3") == "decoy"
    assert ledger.role_for_key("e6.fin4.0.1") == "default"


def test_commit_signs_query_unchanged_and_provenance(signed_ledger):
    r = ledger.commit(signed_ledger.url, "audit.replay.reflex.abc", {"x": 1})
    assert r["height"] == 1
    assert ledger.query(signed_ledger.url, "audit.replay.reflex.abc") == {"x": 1}
    # a provenance check needs the trusted writers: a valid signature by an
    # unknown key proves nothing (round-3 review, reader trust)
    with pytest.raises(ValueError):
        ledger.verify_provenance(signed_ledger.url, "audit.replay.reflex.abc", None)
    audit_pub = ledger.public_key_of(signed_ledger.key_dir / "audit.key")
    prov = ledger.verify_provenance(signed_ledger.url, "audit.replay.reflex.abc", {audit_pub})
    assert prov["writer"] == "replay-audit" and prov["site"] == "replay"
    assert ledger.verify_provenance(signed_ledger.url, "audit.replay.reflex.abc", {"00" * 32}) is None
    # a model record is written by the model writer and co-signed by its authority
    auth = Ed25519PrivateKey.generate()
    apub = auth.public_key().public_bytes_raw().hex()
    ledger.commit(signed_ledger.url, f"model.{apub}.digest1", {"m": 1}, authority=auth)
    prov = ledger.query_provenance(signed_ledger.url, f"model.{apub}.digest1")
    assert prov["writer"] == "replay-model" and prov["authority_pubkey"] == apub
    assert ledger.expected_writer(prov, authority_pubkey=apub) is None
    # without the co-signature the model writer cannot write the authority's key
    with pytest.raises(ledger.LedgerRejected) as e:
        ledger.commit(signed_ledger.url, f"model.{apub}.digest2", {"m": 1})
    assert e.value.code == 9


def test_overwrite_out_of_scope_and_unlisted_refused(signed_ledger):
    ledger.commit(signed_ledger.url, "audit.replay.reflex.k", {"v": 1})
    with pytest.raises(ledger.LedgerRejected) as e:
        ledger.commit(signed_ledger.url, "audit.replay.reflex.k", {"v": 2})
    assert e.value.code == 6 and not isinstance(e.value, ledger.LedgerSquatted)   # our own record
    assert ledger.query(signed_ledger.url, "audit.replay.reflex.k") == {"v": 1}
    with pytest.raises(ledger.LedgerRejected) as e:
        ledger.commit(signed_ledger.url, "model.k", {"v": 1}, role="audit")
    assert e.value.code == 9
    with pytest.raises(ledger.LedgerRejected) as e:                 # another site's audit namespace
        ledger.commit(signed_ledger.url, "audit.cosim-ieee13.reflex.k", {"v": 1})
    assert e.value.code == 9
    stranger = ledger.LedgerWriter(Ed25519PrivateKey.generate())
    with pytest.raises(ledger.LedgerRejected) as e:
        ledger.commit(signed_ledger.url, "audit.replay.reflex.k2", {"v": 1}, writer=stranger)
    assert e.value.code == 3


def _two_site_ledger(tmp_path, scopes_b=None):
    """Audit writers of sites a and b; scopes_b overrides b's scopes without
    the allowlist checks (a chain created with an older, unbound allowlist)."""
    pa = ledger.generate_writer_key(tmp_path / "a.key")
    pb = ledger.generate_writer_key(tmp_path / "b.key")
    al = ledger.make_allowlist([ledger.role_entry("a-audit", pa, "audit", "site-a"),
                                ledger.role_entry("b-audit", pb, "audit", "site-b")])
    if scopes_b is not None:
        al["writers"][1]["scopes"] = scopes_b
    return al, ledger.LedgerWriter.from_file(tmp_path / "a.key", "audit"), \
        ledger.LedgerWriter.from_file(tmp_path / "b.key", "audit")


def test_audit_key_squat_refused_by_scope(tmp_path):
    al, a, b = _two_site_ledger(tmp_path)
    with StubLedger(al) as stub:
        with pytest.raises(ledger.LedgerRejected) as e:
            ledger.commit(stub.url, "audit.site-a.reflex.victim", {"squat": True}, writer=b)
        assert e.value.code == 9
        ledger.commit(stub.url, "audit.site-a.reflex.victim", {"v": 1}, writer=a)


def test_squat_on_unbound_chain_is_detected(tmp_path):
    """On a chain whose allowlist did not bind the namespace, a pre-written
    key is reported as squatted (LedgerSquatted), not as our own record."""
    al, a, b = _two_site_ledger(tmp_path, scopes_b=["audit.>"])
    with StubLedger(al) as stub:
        ledger.commit(stub.url, "audit.site-a.reflex.victim", {"squat": True}, writer=b)
        with pytest.raises(ledger.LedgerSquatted) as e:
            ledger.commit(stub.url, "audit.site-a.reflex.victim", {"v": 1}, writer=a)
        assert e.value.code == 6 and e.value.provenance["writer_pubkey"] == b.pubkey_hex
        prov = ledger.query_provenance(stub.url, "audit.site-a.reflex.victim")
        assert ledger.expected_writer(prov, writer_pubkeys={a.pubkey_hex}) == "squatted"


def test_canonical_envelope_only(signed_ledger):
    w = ledger.load_writer("audit")
    chain = ledger.chain_id(signed_ledger.url)
    tx = ledger.build_tx(w, chain, "audit.replay.reflex.c", {"v": 1})
    env = json.loads(tx)
    for bad in (tx + b" ", tx + b'{"key":"audit.replay.x"}', json.dumps(env, indent=1).encode(),
                json.dumps(dict(reversed(list(env.items())))).encode()):
        assert ledger.broadcast_raw(signed_ledger.url, bad)["check_tx"] == 2
    assert ledger.broadcast_raw(signed_ledger.url, tx)["check_tx"] == 0


def test_chain_id_cache_invalidated_on_signature_error(signed_ledger):
    ledger.commit(signed_ledger.url, "audit.replay.reflex.c1", {"v": 1})
    signed_ledger.chain = "stub-chain-reset"          # the dev chain was reset: a new chain id
    ledger.commit(signed_ledger.url, "audit.replay.reflex.c2", {"v": 1})
    assert ledger.chain_id(signed_ledger.url) == "stub-chain-reset"
    pub = ledger.public_key_of(signed_ledger.key_dir / "audit.key")
    # readers keep the pinned id: the reset chain verifies only once it is re-pinned
    assert ledger.verify_provenance(signed_ledger.url, "audit.replay.reflex.c2", {pub}) is None
    ledger.write_chain_pin("stub-chain-reset", signed_ledger.key_dir / ledger.CHAIN_PIN_FILE)
    assert ledger.verify_provenance(signed_ledger.url, "audit.replay.reflex.c2", {pub}) is not None


def test_verified_reads_use_the_pinned_chain_id(signed_ledger, monkeypatch):
    """Post-r10 review: the signature is checked for the pinned chain id,
    never for the one the node reports. A node that serves a record signed
    for another chain, and reports that chain, is refused."""
    from agents.core.test_ledger_support import StubLedger
    pub = ledger.public_key_of(signed_ledger.key_dir / "audit.key")
    ledger.commit(signed_ledger.url, "audit.replay.reflex.pin", {"decision_id": "pin"})
    assert ledger.verified_query(signed_ledger.url, "audit.replay.reflex.pin", {pub}) == ({"decision_id": "pin"}, None)
    with StubLedger(signed_ledger.allowlist) as other:
        other.chain = "other-chain"                       # the same writer key, another chain
        ledger.commit(other.url, "audit.replay.reflex.pin", {"decision_id": "replayed"})
        # the node reports its own chain: refused, whatever its signatures say
        assert ledger.verified_query(other.url, "audit.replay.reflex.pin", {pub}) == (None, "chain_mismatch")
        assert ledger.verify_provenance(other.url, "audit.replay.reflex.pin", {pub}) is None
        # the node lies about its chain: the signature is checked for the pin and fails
        orig = other.handle

        def lying(method, params):
            out = orig(method, params)
            if method == "status":
                out["node_info"]["network"] = "stub-chain"
            return out
        other.handle = lying
        ledger.invalidate_chain_id(other.url)
        assert ledger.verified_query(other.url, "audit.replay.reflex.pin", {pub}) == (None, "unverified")
        assert ledger.verify_provenance(other.url, "audit.replay.reflex.pin", {pub}) is None
        other.handle = orig
        ledger.invalidate_chain_id(other.url)
        # several endpoints: one on another chain is skipped by verified_query,
        # and makes verify_provenance refuse (every answering endpoint must agree)
        both = f"{other.url},{signed_ledger.url}"
        assert ledger.verified_query(both, "audit.replay.reflex.pin", {pub}) == ({"decision_id": "pin"}, None)
        assert ledger.verify_provenance(both, "audit.replay.reflex.pin", {pub}) is None
        assert ledger.verify_provenance(f"http://127.0.0.1:9,{signed_ledger.url}", "audit.replay.reflex.pin",
                                        {pub}) is not None
    # the manifest's or the environment's pin wins over the file; no pin verifies nothing
    monkeypatch.setenv("DAAISA_LEDGER_CHAIN_ID", "another-chain")
    assert ledger.expected_chain_id() == "another-chain"
    assert ledger.verified_query(signed_ledger.url, "audit.replay.reflex.pin", {pub}) == (None, "chain_mismatch")
    monkeypatch.delenv("DAAISA_LEDGER_CHAIN_ID")
    (signed_ledger.key_dir / ledger.CHAIN_PIN_FILE).unlink()
    from agents.core.manifest import load_manifest, set_active_manifest
    set_active_manifest(load_manifest("replay"))
    assert ledger.expected_chain_id() is None
    assert ledger.verified_query(signed_ledger.url, "audit.replay.reflex.pin", {pub}) == (None, "chain_unpinned")
    assert ledger.verify_provenance(signed_ledger.url, "audit.replay.reflex.pin", {pub}) is None


def test_chain_pin_file_must_be_private(signed_ledger):
    pin = signed_ledger.key_dir / ledger.CHAIN_PIN_FILE
    os.chmod(pin, 0o666)
    with pytest.raises(ledger.LedgerAuthError):
        ledger.expected_chain_id()
    os.chmod(pin, 0o600)
    assert ledger.expected_chain_id() == "stub-chain"


def test_failover_and_quorum_helpers(signed_ledger):
    both = f"http://127.0.0.1:9,{signed_ledger.url}"
    assert ledger.endpoints(both) == ["http://127.0.0.1:9", signed_ledger.url]
    ledger.commit(both, "audit.replay.reflex.f", {"v": 1})              # first endpoint down: the next
    assert ledger.query(both, "audit.replay.reflex.f") == {"v": 1}
    answers, errors, quorum = ledger.quorum_answers(both, lambda ep: ledger.query(ep, "audit.replay.reflex.f"))
    assert answers == [{"v": 1}] and len(errors) == 1 and quorum == 2


def test_quorum_counts_each_node_once(signed_ledger):
    """Round-4 review, finding 3: a quorum is a majority of the configured
    endpoints, one answer per address and per node, unreachable endpoints
    are no answer, and an endpoint that serves another chain does not count."""
    from agents.core.test_ledger_support import StubLedger
    url = signed_ledger.url
    alias = url.replace("127.0.0.1", "localhost")
    assert ledger.endpoints(f"{url},{url}/,{url.upper().replace('HTTP', 'http')}") == [url]
    fn = lambda ep: "absent"
    answers, errors, quorum = ledger.quorum_answers(f"{url},{url},http://127.0.0.1:9", fn)
    assert answers == ["absent"] and quorum == 2 and len(errors) == 1        # 1 of 2, no quorum
    # another address of the same node (same status id) answers once
    orig = signed_ledger.handle

    def with_id(method, params):
        out = orig(method, params)
        if method == "status":
            out["node_info"]["id"] = "ab" * 20
        return out
    signed_ledger.handle = with_id
    answers, errors, quorum = ledger.quorum_answers(f"{url},{alias},http://127.0.0.1:9", fn)
    assert len(answers) == 1 and quorum == 2 and any("already answered" in e for e in errors)
    signed_ledger.handle = orig
    with StubLedger() as other:
        other.chain = "attacker-chain"
        answers, excluded, errors, quorum = ledger.quorum_answers_detail(
            f"{url},{other.url},http://127.0.0.1:9", fn)
        assert len(answers) == 1 and len(excluded) == 1 and quorum == 2
        assert any("attacker-chain" in e or "stub-chain" in e for e in errors)


def test_verified_query_checks_the_signature_locally(signed_ledger):
    """The audit reconciliation's read: a write by the trusted writer whose
    signature verifies; a node that alters the stored value is caught."""
    ledger.commit(signed_ledger.url, "audit.replay.reflex.vq", {"decision_id": "vq"})
    pub = ledger.public_key_of(signed_ledger.key_dir / "audit.key")
    assert ledger.verified_query(signed_ledger.url, "audit.replay.reflex.vq", {pub}) == ({"decision_id": "vq"}, None)
    assert ledger.verified_query(signed_ledger.url, "audit.replay.reflex.none", {pub}) == (None, "absent")
    assert ledger.verified_query(signed_ledger.url, "audit.replay.reflex.vq", {"cd" * 32})[1] == "squatted"
    signed_ledger.store["audit.replay.reflex.vq"] = ledger.encode_value({"decision_id": "other"})
    assert ledger.verified_query(signed_ledger.url, "audit.replay.reflex.vq", {pub}) == (None, "unverified")
    signed_ledger.provenance.pop("audit.replay.reflex.vq")
    assert ledger.verified_query(signed_ledger.url, "audit.replay.reflex.vq", {pub}) == (None, "unverified")


def test_retry_of_committed_write_is_idempotent(signed_ledger):
    """The audit sink retries after a client timeout; if the first attempt
    committed, the retry must succeed, not dead-letter a record that is on
    the ledger."""
    first = ledger.commit(signed_ledger.url, "audit.replay.reflex.r", {"v": 1})
    again = ledger.commit(signed_ledger.url, "audit.replay.reflex.r", {"v": 1})
    assert again["already_committed"] and again["height"] == first["height"]


def test_writer_key_resolution_and_file_checks(tmp_path, monkeypatch):
    for var in list(os.environ):
        if var.startswith("DAAISA_LEDGER_WRITER_KEY") or var == "DAAISA_LEDGER_KEY_DIR":
            monkeypatch.delenv(var)
    ledger.reset_writers()
    key = tmp_path / "w.key"
    pub = ledger.generate_writer_key(key)
    assert key.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        ledger.generate_writer_key(key)
    monkeypatch.setenv("DAAISA_LEDGER_WRITER_KEY_AUDIT", str(key))
    assert ledger.load_writer("audit").pubkey_hex == pub
    monkeypatch.setenv("DAAISA_LEDGER_KEY_DIR", str(tmp_path / "dir"))
    assert ledger.writer_key_path("model") == tmp_path / "dir" / "model.key"
    with pytest.raises(ledger.LedgerAuthError, match="no ledger writer key"):
        ledger.load_writer("model")
    os.chmod(key, 0o644)
    ledger.reset_writers()
    with pytest.raises(ledger.LedgerAuthError, match="0600"):
        ledger.load_writer("audit")
    os.chmod(key, 0o600)
    link = tmp_path / "link.key"
    link.symlink_to(key)
    monkeypatch.setenv("DAAISA_LEDGER_WRITER_KEY_AUDIT", str(link))
    with pytest.raises(ledger.LedgerAuthError, match="link"):
        ledger.load_writer("audit")
    # a site's own audit key is preferred over the shared one
    monkeypatch.delenv("DAAISA_LEDGER_WRITER_KEY_AUDIT")
    from agents.core.manifest import load_manifest
    m = load_manifest("replay")
    assert ledger.writer_key_path("audit", m) == tmp_path / "dir" / "audit.key"
    (tmp_path / "dir").mkdir()
    ledger.generate_writer_key(tmp_path / "dir" / "audit-replay.key")
    assert ledger.writer_key_path("audit", m) == tmp_path / "dir" / "audit-replay.key"
    ledger.reset_writers()


def test_bad_key_refused_client_side(signed_ledger):
    with pytest.raises(ValueError):
        ledger.commit(signed_ledger.url, "audit.replay.bad key", {"v": 1})


def test_authz_probe_on_stub(signed_ledger):
    bench = ledger.LedgerWriter.from_file(signed_ledger.key_dir / "bench.key", "bench")
    res = ledger.authz_probe(signed_ledger.url, bench, f"e6.authz.{time.time_ns()}", "audit.authz.x")
    assert res["all_pass"], res


def test_allowlist_helpers():
    with pytest.raises(ValueError):
        ledger.allowlist_entry("x", "00", ["a.>"])
    with pytest.raises(ValueError):
        ledger.allowlist_entry("x", "00" * 32, [])
    al = ledger.make_allowlist([ledger.allowlist_entry("x", "00" * 32, ["a.>"])])
    assert al == {"version": 1, "writers": [{"name": "x", "pubkey": "00" * 32, "scopes": ["a.>"]}]}
    # the same rules as daaisa_app.go checkScope (TestAllowlistRefusesWholeKeyspaceAndUnboundScopes)
    for scopes, site in ((["*"], None), (["*.*"], None), (["*.>"], None), ([">"], None), (["{self}.>"], None),
                         (["aud*"], None), (["pol*"], None), (["audit.>"], None), (["audit.{site}.>"], None),
                         (["audit.site-b.>"], "site-a"), (["model.>"], None), (["policy.>"], None),
                         (["policy.revoked.>"], None), (["a.>.b"], None), (["_w.x"], None), (["e6.>"], "bad.site")):
        with pytest.raises(ValueError):
            ledger.allowlist_entry("x", "00" * 32, scopes, site=site)
    for scopes, site in ((["audit.{site}.>"], "site-a"), (["audit.{self}.>"], None), (["model.{authority}.*"], None),
                         (["policy.{authority}.*", "policy.revoked.{authority}.*"], None), (["req12fed*"], None)):
        ledger.allowlist_entry("x", "00" * 32, scopes, site=site)
    # duplicate pubkeys differing only in case
    with pytest.raises(ValueError, match="twice"):
        ledger.make_allowlist([ledger.allowlist_entry("x", "ab" * 32, ["e6.>"]),
                               {"name": "y", "pubkey": "AB" * 32, "scopes": ["bench.>"]}])
    assert ledger.scope_matches("audit.{site}.>", "audit.s.x", site="s")
    assert not ledger.scope_matches("audit.{site}.>", "audit.s.x")
    assert not ledger.scope_matches("model.{authority}.*", "model.ab.x", self_pubkey="ab")


def test_dev_ledger_keys_script(tmp_path):
    import subprocess
    import sys
    out = tmp_path / "allowlist.json"
    cmd = [sys.executable, "scripts/dev_ledger_keys.py", "--key-dir", str(tmp_path / "k"), "--allowlist", str(out)]
    root = __import__("pathlib").Path(__file__).resolve().parents[2]
    subprocess.run(cmd, cwd=root, check=True, capture_output=True)
    al = json.loads(out.read_text())
    names = {w["name"] for w in al["writers"]}
    assert {"dev-audit-replay", "dev-audit-cosim-ieee13", "dev-model", "dev-policy", "dev-fl-replay",
            "dev-decoy-replay"} <= names
    assert all((tmp_path / "k" / f).stat().st_mode & 0o777 == 0o600
               for f in ("audit.key", "audit-cosim-ieee13.key", "fl.key"))
    ledger.validate_allowlist(al)
    assert next(w for w in al["writers"] if w["name"] == "dev-audit-cosim-ieee13")["scopes"] == ["audit.{site}.>"]
    second = subprocess.run(cmd, cwd=root, check=True, capture_output=True, text=True)
    assert "unchanged" in second.stdout          # keys are kept, not regenerated


# --- live: the compose ledger ---------------------------------------------------

def _live_daaisa() -> dict | None:
    try:
        return ledger.query_allowlist(LIVE, timeout_s=1.0)
    except Exception:
        return None


def test_live_ledger_enforces_authorization():
    allowlist = _live_daaisa()
    if not allowlist:
        pytest.skip("compose ledger not running the DAAISA app")
    ledger.reset_writers()
    try:
        from agents.core.manifest import load_manifest
        bench = ledger.load_writer("bench", load_manifest("replay"))   # the dev keys' runtime dir
    except ledger.LedgerAuthError:
        pytest.skip("no dev bench writer key (scripts/dev_ledger_keys.py)")
    if bench.pubkey_hex not in {w["pubkey"] for w in allowlist["writers"]}:
        pytest.skip("dev bench key not on the running chain's allowlist (reset the dev chain)")
    ns = time.time_ns()
    res = ledger.authz_probe(LIVE, bench, f"e6.authz.{ns}", f"audit.authz.{ns}")
    assert res["all_pass"], res["checks"]
    # the validator set is genesis only
    vals = ledger._rpc(LIVE, "validators", {}, 5.0)
    assert int(vals["total"]) == 1


def test_live_raw_kvstore_tx_refused():
    if not _live_daaisa():
        pytest.skip("compose ledger not running the DAAISA app")
    r = ledger.broadcast_raw(LIVE, f"audit.x{time.time_ns()}={base64.b64encode(b'{}').decode()}".encode())
    assert r["check_tx"] == 2


def test_live_ledger_refuses_cross_site_audit_and_unsigned_policy_keys():
    """On the compose chain (dev allowlist): one site's audit writer cannot
    write another site's audit key, and the policy writer cannot write an
    authority's revocation key without that authority's co-signature."""
    allowlist = _live_daaisa()
    if not allowlist:
        pytest.skip("compose ledger not running the DAAISA app")
    from agents.core.manifest import load_manifest, private_runtime_dir
    key_dir = private_runtime_dir(load_manifest("replay")) / "ledger"     # the dev keys, not conftest's
    try:
        audit = ledger.LedgerWriter.from_file(key_dir / "audit.key", "audit")
        policy = ledger.LedgerWriter.from_file(key_dir / "policy.key", "policy")
    except ledger.LedgerAuthError:
        pytest.skip("no dev writer keys (scripts/dev_ledger_keys.py)")
    listed = {w["pubkey"] for w in allowlist["writers"]}
    if not {audit.pubkey_hex, policy.pubkey_hex} <= listed:
        pytest.skip("dev keys not on the running chain's allowlist (reset the dev chain)")
    ns = time.time_ns()
    with pytest.raises(ledger.LedgerRejected) as e:
        ledger.commit(LIVE, f"audit.cosim-ieee13.reflex.{ns}", {"squat": True}, writer=audit)
    assert e.value.code == 9
    victim = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    with pytest.raises(ledger.LedgerRejected) as e:
        ledger.commit(LIVE, f"policy.revoked.{victim}.{'ab' * 32}", {"squat": True}, writer=policy)
    assert e.value.code == 9


# --- audit key per ledger site (round 3 follow-up, review item 0) -----------------------

def _derived_manifest(tmp_path, name, ledger_site=None):
    from agents.core.manifest import REPO_ROOT, load_manifest
    text = (REPO_ROOT / "sites/cosim-ieee13.toml").read_text().replace('name = "cosim-ieee13"', f'name = "{name}"')
    if ledger_site is not None:
        text = text.replace("\n[audit]\n", f'\n[audit]\nledger_site = "{ledger_site}"\n', 1)
    p = tmp_path / f"{name}.toml"
    p.write_text(text)
    return load_manifest(p)


def _clean_ledger_env(monkeypatch, key_dir):
    for var in list(os.environ):
        if var.startswith("DAAISA_LEDGER_WRITER_KEY"):
            monkeypatch.delenv(var)
    monkeypatch.setenv("DAAISA_LEDGER_KEY_DIR", str(key_dir))
    ledger.reset_writers()


def test_audit_key_is_never_another_sites(tmp_path, monkeypatch):
    """A derived manifest (the full-stack test's cosim-ieee13-fullstack) with
    no key of its own used to fall back to the shared audit.key of another
    site, and every record was refused out of scope (14/14 dead-lettered)."""
    keys = tmp_path / "keys"
    keys.mkdir()
    ledger.generate_writer_key(keys / "audit.key")
    (keys / "audit.key.site").write_text("replay\n")
    parent_pub = ledger.generate_writer_key(keys / "audit-cosim-ieee13.key")
    _clean_ledger_env(monkeypatch, keys)
    derived = _derived_manifest(tmp_path, "cosim-ieee13-fullstack")
    assert ledger.ledger_site(derived) == "cosim-ieee13-fullstack"
    assert ledger.writer_key_path("audit", derived) == keys / "audit-cosim-ieee13-fullstack.key"
    with pytest.raises(ledger.LedgerAuthError, match="audit-cosim-ieee13-fullstack.key") as e:
        ledger.load_writer("audit", derived)
    assert "dev_ledger_keys.py" in str(e.value) and "no other site's key" in str(e.value)
    # the derived manifest keeps its parent's ledger identity: key and scope
    kept = _derived_manifest(tmp_path, "cosim-ieee13-fullstack2", ledger_site="cosim-ieee13")
    assert ledger.ledger_site(kept) == "cosim-ieee13"
    assert ledger.load_writer("audit", kept).pubkey_hex == parent_pub
    from agents.core.audit import AuditSink
    sink = AuditSink(kept, ledger_rpc=None, postgres_dsn=None)
    assert sink.key_for("reflex", "abc") == "audit.cosim-ieee13.reflex.abc"
    # the shared key is the marker's site's: replay gets it, a declared copy of it
    # for another site is refused
    from agents.core.manifest import load_manifest
    assert ledger.writer_key_path("audit", load_manifest("replay")) == keys / "audit.key"
    monkeypatch.setenv("DAAISA_LEDGER_WRITER_KEY_AUDIT", str(keys / "audit.key"))
    with pytest.raises(ledger.LedgerAuthError, match="belongs to site 'replay'"):
        ledger.load_writer("audit", kept)
    ledger.reset_writers()


def test_single_site_key_dir_keeps_the_shared_audit_key(tmp_path, monkeypatch):
    """A key directory with only audit.key and no marker (a cloud host) is a
    single-site directory: its key is used."""
    keys = tmp_path / "keys"
    keys.mkdir()
    ledger.generate_writer_key(keys / "audit.key")
    _clean_ledger_env(monkeypatch, keys)
    assert ledger.writer_key_path("audit", _derived_manifest(tmp_path, "any-site")) == keys / "audit.key"
    ledger.generate_writer_key(keys / "audit-other.key")          # now a multi-site directory
    assert ledger.writer_key_path("audit", _derived_manifest(tmp_path, "any-site")) == keys / "audit-any-site.key"
    ledger.reset_writers()


def test_ledger_site_must_be_a_site_name(tmp_path):
    with pytest.raises(ValueError, match="ledger_site"):
        ledger.ledger_site(_derived_manifest(tmp_path, "bad", ledger_site="a.b"))


def test_dev_ledger_keys_marks_the_shared_audit_key(tmp_path):
    import subprocess
    import sys
    root = __import__("pathlib").Path(__file__).resolve().parents[2]
    subprocess.run([sys.executable, "scripts/dev_ledger_keys.py", "--key-dir", str(tmp_path / "k"), "--allowlist",
                    str(tmp_path / "a.json")], cwd=root, check=True, capture_output=True)
    assert (tmp_path / "k" / "audit.key.site").read_text().strip() == "replay"


def test_full_stack_manifest_keeps_the_parent_ledger_site():
    src = (__import__("pathlib").Path(__file__).resolve().parents[1] / "full_stack_integration_test.py").read_text()
    assert 'ledger_site = "cosim-ieee13"' in src


def test_quorum_uses_the_pinned_chain_not_the_majority(signed_ledger, monkeypatch):
    """With a chain pin, endpoints on another chain do not count even when
    they are the majority of those answering (the residual ADR 0016 named:
    a majority on a wrong chain could otherwise assert an absence)."""
    from agents.core.test_ledger_support import StubLedger
    fn = lambda ep: "absent"
    with StubLedger() as a, StubLedger() as b:
        a.chain = b.chain = "attacker-chain"
        monkeypatch.setenv("DAAISA_LEDGER_CHAIN_ID", "stub-chain")
        answers, excluded, errors, quorum = ledger.quorum_answers_detail(f"{signed_ledger.url},{a.url},{b.url}", fn)
        assert len(answers) == 1 and len(excluded) == 2 and quorum == 2
        monkeypatch.setenv("DAAISA_LEDGER_CHAIN_ID", "attacker-chain")
        answers, excluded, errors, quorum = ledger.quorum_answers_detail(f"{signed_ledger.url},{a.url},{b.url}", fn)
        assert len(answers) == 2 and len(excluded) == 1
