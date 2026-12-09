"""Policy integrity (ADR 0017, round-3 review finding 2), against a real OPA
container started for this module (conftest.opa_sandbox) with token
authentication and the repository's system authorization policy. The
policy registry ledger is the in-process one from conftest.

  - the OPA API: no token gets nothing but /health; the reader token gets
    decisions and the module list and cannot write; the writer token can;
  - the live version covers every module that can add rules to
    data.grid.governance: a second module, or one in the parent package,
    makes it unavailable (dispatch rejects, the signer escalates an allow)
    unless the manifest declares the module set;
  - dispatch accepts only a version the policy authority signed and
    registered, and stops accepting it once revoked; a version it never
    checked is rejected;
  - the policy hub installs over the boot module (no second module), never
    rolls back across a restart, and reports instead of raising.
"""
from __future__ import annotations

import time

import pytest
import requests

from agents.core import authority, policy_hub
from agents.core.audit import new_decision_id
from agents.core.governance import (compute_policy_version, live_policy_state, stamp_policy)
from agents.core.manifest import REPO_ROOT, load_manifest, set_active_manifest
from agents.core.services import local_authority

POLICY_FILE = REPO_ROOT / "governance/policies/policy.rego"
BOOT_ID = "policies/policy.rego"


@pytest.fixture
def box(opa_sandbox):
    yield opa_sandbox
    w = opa_sandbox.session("write")
    w.put(f"{opa_sandbox.url}/v1/policies/{BOOT_ID}", data=POLICY_FILE.read_bytes(), timeout=5).raise_for_status()
    for m in w.get(f"{opa_sandbox.url}/v1/policies", timeout=5).json()["result"]:
        if m["id"] not in (BOOT_ID, "authz/authz.rego"):
            w.delete(f"{opa_sandbox.url}/v1/policies/{m['id']}", timeout=5)
    # the process's shared policy-state watchers see the restored policy now,
    # not up to one interval later (the next test's first decision)
    from agents.core import governance
    for watcher in list(governance._watchers.values()):
        watcher.poll_once()


@pytest.fixture
def site(box):
    m = load_manifest("replay")
    set_active_manifest(m)
    return m


def _authorize(h, site, conf=0.95, t=10_000.0, node="bus-634"):
    return authority.authorize(h.signer_socket, decision_id=new_decision_id(), node_id=node, action="isolate_node",
                               threat_confidence=conf, detector_id="zscore", model_hash=None,
                               calibration_hash=site.calibration_hash, plant_time_s=t)


def _dispatch(h, r):
    return authority.dispatch(h.dispatch_socket, r["envelope"], r["signature"])


def _watched(h, timeout_s=2.0):
    """Waits until the signer's and dispatch's policy-state watcher threads
    have each completed two reads (so at least one started after the
    caller's last policy change): a change is seen within one watch
    interval plus one read, not on the next call."""
    watchers = [h.dispatch.policy_watcher, h.signer.governance.policy_watcher]
    start = [w.polls for w in watchers]
    deadline = time.monotonic() + timeout_s
    while any(w.polls < s0 + 2 for w, s0 in zip(watchers, start)):
        assert time.monotonic() < deadline, "policy watcher did not poll"
        time.sleep(0.01)


def test_opa_api_requires_tokens(box):
    decision = {"input": {"action": "isolate_node", "threat_confidence": 0.9,
                          "affected_node": {"criticality": "normal"}, "recent_repeat": False}}
    assert requests.get(f"{box.url}/health", timeout=2).ok
    assert requests.post(f"{box.url}/v1/data/grid/governance", json=decision, timeout=2).status_code == 401
    assert requests.get(f"{box.url}/v1/policies", timeout=2).status_code == 401
    r = box.session("read")
    assert r.post(f"{box.url}/v1/data/grid/governance", json=decision, timeout=2).json()["result"]["allow"] is True
    assert r.get(f"{box.url}/v1/policies", timeout=2).ok
    # a reader can neither write policy nor read the token hashes or other data
    assert r.put(f"{box.url}/v1/policies/x", data=b"package x\n", timeout=2).status_code == 401
    assert r.get(f"{box.url}/v1/data/daaisa_opa_tokens", timeout=2).status_code == 401
    assert r.post(f"{box.url}/v1/data/system/authz", json={}, timeout=2).status_code == 401
    w = box.session("write")
    assert w.put(f"{box.url}/v1/policies/x", data=b"package x\n", timeout=2).ok


def test_unstamped_and_unregistered_replacements_fail_closed(site, box):
    original = POLICY_FILE.read_text()
    w = box.session("write")
    with local_authority(site, mode="thread") as h:
        r = _authorize(h, site)
        assert r["envelope"]["policy_version"] == compute_policy_version(original)
        tampered = original.replace("input.threat_confidence > 0.85", "input.threat_confidence > 0.10")
        w.put(f"{box.url}/v1/policies/{BOOT_ID}", data=tampered.encode(), timeout=2).raise_for_status()
        _watched(h)
        out = _dispatch(h, r)
        assert out["reason"] == "policy_version_unavailable" and out["detail"] == "policy_unstamped"
        # restamped: a valid content hash, but nobody signed or registered it
        restamped = stamp_policy(tampered)
        w.put(f"{box.url}/v1/policies/{BOOT_ID}", data=restamped.encode(), timeout=2).raise_for_status()
        _watched(h)
        assert _dispatch(h, r)["reason"] == "policy_version_mismatch"
        # the signer escalates an allow under a version it does not accept
        r2 = _authorize(h, site, conf=0.5, t=20_000.0)          # allowed by the tampered policy
        assert r2["decision"]["verdict"] == "escalate" and r2["envelope"] is None, r2
        assert r2["decision"]["reason"].startswith("policy_version_not_accepted")
        # and dispatch refuses one signed anyway (a signer that skips the check)
        accepted, h.signer.governance.accepted = h.signer.governance.accepted, None
        try:
            r2 = _authorize(h, site, conf=0.5, t=25_000.0)
            assert r2["decision"]["verdict"] == "allow"
            out = _dispatch(h, r2)
            assert out["reason"] == "policy_version_not_accepted", out
            h.dispatch.accepted.refresh_once()
            out = _dispatch(h, _authorize(h, site, conf=0.5, t=30_000.0))
            assert out["reason"] == "policy_version_not_accepted" and out["detail"] == "unregistered_version"
        finally:
            h.signer.governance.accepted = accepted
        assert h.dispatch.binding.applied == []


def test_second_module_in_package_is_refused(site, box):
    """A module that adds `allow` to grid.governance without touching the
    stamped one used to leave the version dispatch checked unchanged."""
    w = box.session("write")
    with local_authority(site, mode="thread") as h:
        assert _authorize(h, site)["decision"]["verdict"] == "allow"
        w.put(f"{box.url}/v1/policies/extra", timeout=2,
              data=b'package grid.governance\n\nallow if input.action == "isolate_node"\n').raise_for_status()
        assert live_policy_state(box.url, 2, box.session("read"))[1] == "multiple_policy_modules"
        _watched(h)
        r = _authorize(h, site, conf=0.5, t=20_000.0)        # extra allow fires at 0.5
        assert r["decision"]["verdict"] == "escalate" and "policy_set_mismatch" in r["decision"]["reason"]
        w.delete(f"{box.url}/v1/policies/extra", timeout=2).raise_for_status()
        # a parent-package module defining governance.allow through a rule-head ref
        w.put(f"{box.url}/v1/policies/parent", timeout=2,
              data=b'package grid\n\ngovernance.allow if input.action == "isolate_node"\n').raise_for_status()
        assert live_policy_state(box.url, 2, box.session("read"))[1] == "multiple_policy_modules"
        _watched(h)
        r = _authorize(h, site, conf=0.5, t=30_000.0)
        assert r["decision"]["verdict"] == "escalate"
        # an envelope signed before the module appeared does not execute either
        w.delete(f"{box.url}/v1/policies/parent", timeout=2).raise_for_status()
        _watched(h)
        good = _authorize(h, site, t=40_000.0)
        assert good["envelope"] is not None, good
        w.put(f"{box.url}/v1/policies/parent", timeout=2,
              data=b'package grid\n\ngovernance.allow if input.action == "isolate_node"\n').raise_for_status()
        _watched(h)
        assert _dispatch(h, good)["reason"] == "policy_version_unavailable"
        assert h.dispatch.binding.applied == []


def test_declared_module_set_is_hashed_in_full(site, box, tmp_path):
    from agents.core.governance import compute_policy_set_version, policy_set_version
    a = ("policies/policy.rego", POLICY_FILE.read_text())
    b = ("helpers", "package grid.governance\n\nhelper_flag := true\n")
    v = compute_policy_set_version([a, b])
    assert v != compute_policy_version(a[1])
    assert policy_set_version([a, b])[1] == "multiple_policy_modules"
    assert policy_set_version([a, b], ["policies/policy.rego", "helpers"])[1] == "policy_unstamped"
    assert policy_set_version([a, ("other", b[1])], ["policies/policy.rego", "helpers"])[1] == \
        "policy_modules_differ_from_declared"


def test_signed_registered_version_accepted_then_revoked(site, box):
    original = POLICY_FILE.read_text()
    tightened = stamp_policy(original.replace("input.threat_confidence > 0.85", "input.threat_confidence > 0.9"))
    auth = policy_hub.local_policy_authority(site)
    rpc = policy_hub.policy_ledger_rpc(site)
    bundle = auth.sign_bundle(tightened)
    auth.register(rpc, bundle)
    w = box.session("write")
    with local_authority(site, mode="thread") as h:
        policy_hub.install_into_opa(box.url, tightened, session=w)
        _watched(h)
        h.dispatch.accepted.refresh_once()
        h.signer.governance.accepted.refresh_once()
        r = _authorize(h, site, conf=0.95)
        assert r["envelope"]["policy_version"] == bundle["version"]
        assert _dispatch(h, r)["ok"]
        auth.revoke(rpc, bundle["version"], reason="test")
        h.dispatch.accepted.refresh_once()
        out = _dispatch(h, _authorize(h, site, conf=0.95, t=20_000.0))
        assert out["reason"] == "policy_version_not_accepted" and out["detail"] == "revoked_version"
        assert policy_hub.registration_status(bundle["version"], auth.public_key, rpc)[1] == "revoked_version"
        assert len(h.dispatch.binding.applied) == 1


def test_forged_registration_is_not_accepted(site, box, fake_ledger):
    """A registration record at the authority's key with a bad signature, or
    a registration by another authority, is not acceptance. The in-process
    ledger checks no scopes (like a chain created with an unbound
    allowlist), so a record written there by someone else is reported as
    squatted and fails closed; on the DAAISA app such a write is refused
    (agents/core/test_policy_hub.py test_revocation_cannot_be_blocked)."""
    from agents.core import ledger
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    auth = policy_hub.local_policy_authority(site)
    v = "ab" * 32
    rogue = policy_hub.PolicyAuthority(Ed25519PrivateKey.generate())
    rogue.register_version(fake_ledger.url, v)
    assert policy_hub.registration_status(v, auth.public_key, fake_ledger.url)[1] == "unregistered_version"
    forged = {"kind": "policy_registration", "version": v, "issued_at": 1.0,
              "authority_pubkey": auth.public_key.public_bytes_raw().hex(), "signature": "00" * 64}
    # co-signed by the authority's ledger key but with a bad record signature
    ledger.commit(fake_ledger.url, policy_hub.registration_key(auth.public_key, v), forged,
                  role="policy", authority=auth.private_key)
    assert policy_hub.registration_status(v, auth.public_key, fake_ledger.url)[1] == "bad_registration_signature"
    # written by someone else at the authority's key: squatted, not accepted
    v2 = "ef" * 32
    ledger.commit(fake_ledger.url, policy_hub.registration_key(auth.public_key, v2), dict(forged, version=v2))
    assert policy_hub.registration_status(v2, auth.public_key, fake_ledger.url)[1] == "registration_key_squatted"
    # a revocation key held by someone else blocks the authority's own
    # revocation, so the version is no longer accepted (fail closed), and
    # the authority's attempt to revoke reports the squat
    good = "cd" * 32
    auth.register_version(fake_ledger.url, good)
    assert policy_hub.registration_status(good, auth.public_key, fake_ledger.url)[1] is None
    ledger.commit(fake_ledger.url, policy_hub.revocation_key(auth.public_key, good),
                  {"kind": "policy_revocation", "version": good, "revoked_at": 1.0, "reason": "x",
                   "signature": "00" * 64})
    assert policy_hub.registration_status(good, auth.public_key, fake_ledger.url)[1] == "revocation_key_squatted"
    with pytest.raises(ledger.LedgerSquatted):
        auth.revoke(fake_ledger.url, good)


def test_never_verified_version_is_rejected(site, box, fake_ledger):
    """No ledger answer since start: nothing is accepted (fail closed)."""
    from agents.core.dispatch import DispatchCore, RecordingBinding
    from agents.core.signer import Signer
    fake_ledger.down = True
    signer = Signer(site)
    req = {"op": "authorize", "decision_id": new_decision_id(), "node_id": "bus-634",
           "action": "isolate_node", "threat_confidence": 0.95, "detector_id": "zscore",
           "calibration_hash": site.calibration_hash, "plant_time_s": 1e4}
    signer.governance.accepted = policy_hub.AcceptedVersions(policy_hub.policy_authority_public_key(site),
                                                             fake_ledger.url, 60.0)
    r = signer.handle(req)
    # the signer escalates first (its own accepted set has no answer either)
    assert r["envelope"] is None and r["decision"]["verdict"] == "escalate", r
    assert r["decision"]["reason"] == "policy_version_not_accepted: policy_version_not_yet_verified"
    signer.governance.accepted = None                    # a signer that skips it: dispatch still refuses
    acc = policy_hub.AcceptedVersions(policy_hub.policy_authority_public_key(site), fake_ledger.url, 60.0)
    core = DispatchCore(site, signer.private_key.public_key(), RecordingBinding(), accepted_versions=acc)
    r = signer.handle(dict(req, decision_id=new_decision_id(), plant_time_s=2e4))
    out = core.handle({"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]})
    assert out["reason"] == "policy_version_not_accepted" and out["detail"] == "policy_version_not_yet_verified"
    acc.refresh_once()                                   # ledger still down: still nothing learned
    out = core.handle({"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]})
    assert out["detail"] == "policy_version_not_yet_verified"
    # no authority configured at all
    bare = policy_hub.AcceptedVersions(None, fake_ledger.url)
    assert bare.check("x") == "policy_authority_unconfigured"


def test_check_is_off_the_dispatch_call(site, box, fake_ledger):
    """The accepted-set check is a lookup: a ledger that hangs does not
    slow dispatch (Invariant 1)."""
    from agents.core.dispatch import DispatchCore, RecordingBinding
    from agents.core.signer import Signer
    rpc = policy_hub.policy_ledger_rpc(site)
    signer = Signer(site)
    policy_hub.bootstrap_policy(site)
    live = compute_policy_version(POLICY_FILE.read_text())
    acc = policy_hub.AcceptedVersions(policy_hub.policy_authority_public_key(site), rpc, 60.0,
                                      live_versions=lambda: {live})
    acc.refresh_once()                                   # start-up refresh
    acc.ledger_rpc = "http://10.255.255.1:9"             # unroutable from now on
    core = DispatchCore(site, signer.private_key.public_key(), RecordingBinding(), accepted_versions=acc)
    r = signer.handle({"op": "authorize", "decision_id": new_decision_id(), "node_id": "bus-634",
                       "action": "isolate_node", "threat_confidence": 0.95, "detector_id": "zscore",
                       "calibration_hash": site.calibration_hash, "plant_time_s": 1e4})
    t0 = time.perf_counter()
    out = core.handle({"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]})
    assert out["ok"], out
    assert time.perf_counter() - t0 < 0.5


def test_install_replaces_boot_module_and_needs_writer(site, box):
    text = stamp_policy(POLICY_FILE.read_text() + "\n# installed by the hub\n")
    with pytest.raises(Exception):
        policy_hub.install_into_opa(box.url, text, session=box.session("read"))
    mid = policy_hub.install_into_opa(box.url, text, session=box.session("write"))
    assert mid == BOOT_ID
    ids = [m["id"] for m in box.session("read").get(f"{box.url}/v1/policies", timeout=2).json()["result"]]
    assert sorted(ids) == ["authz/authz.rego", BOOT_ID]
    assert live_policy_state(box.url, 2, box.session("read"))[0] == compute_policy_version(text)


def test_sync_persists_issued_at_and_reports_failures(site, box, tmp_path):
    rpc = policy_hub.policy_ledger_rpc(site)
    auth = policy_hub.local_policy_authority(site)
    old = auth.sign_bundle(stamp_policy(POLICY_FILE.read_text() + "\n# old\n"))
    auth.register(rpc, old)
    time.sleep(0.01)
    new = auth.sign_bundle(stamp_policy(POLICY_FILE.read_text() + "\n# new\n"))
    auth.register(rpc, new)
    s_old, s_new = policy_hub.BundleStore(), policy_hub.BundleStore()
    s_old.add(old)
    s_new.add(new)
    p_old = policy_hub.PolicyPeer(s_old, auth.public_key, rpc)
    p_new = policy_hub.PolicyPeer(s_new, auth.public_key, rpc)
    state = str(tmp_path / "sync_state.json")
    w = box.session("write")
    try:
        r = policy_hub.sync_once([p_new.url], policy_hub.BundleStore(), auth.public_key, rpc, box.url, None,
                                 state_path=state, opa=w)
        assert r.installed == new["version"], r
        # "restart": no version or issued_at passed in, only the state file
        r2 = policy_hub.sync_once([p_old.url], policy_hub.BundleStore(), auth.public_key, rpc, box.url, None,
                                  state_path=state, opa=w)
        assert r2.installed is None and "rollback" in r2.reason
        # an install failure is a result, not an exception
        newer = auth.sign_bundle(stamp_policy(POLICY_FILE.read_text() + "\n# newer\n"))
        auth.register(rpc, newer)
        s_new.add(newer)
        r3 = policy_hub.sync_once([p_new.url], policy_hub.BundleStore(), auth.public_key, rpc, box.url, None,
                                  state_path=state, opa=box.session("read"))
        assert r3.installed is None and r3.reason.startswith("install failed")
    finally:
        p_old.close()
        p_new.close()


def test_policy_hub_cli_bootstrap_and_sync_once(site, box):
    import json as _json
    import os
    import subprocess
    import sys
    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT))
    out = subprocess.run([sys.executable, "-m", "agents.core.policy_hub", "bootstrap", "--site", "replay"],
                         cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    boot = _json.loads(out.stdout.strip().splitlines()[-1])
    assert compute_policy_version(POLICY_FILE.read_text()) in boot["versions"]
    out = subprocess.run([sys.executable, "-m", "agents.core.policy_hub", "sync", "--site", "replay", "--once"],
                         cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stdout + out.stderr


# --- round 3, finding 5: signed bundles -----------------------------------------

@pytest.fixture(scope="module")
def signed_opa(tmp_path_factory):
    """A throwaway OPA in signed-bundle mode: the repository policy and
    authz module in a bundle OPA verifies with the test's ES256 key."""
    import shutil
    import subprocess
    from agents.core import governance as g
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    d = tmp_path_factory.mktemp("signed-opa")
    tokens = g.ensure_opa_tokens(d / "opa")
    keys = g.ensure_bundle_key(d / "bundle")
    version = g.build_signed_bundle(d / "bundle" / "governance.tar.gz", keys["signing_key"])
    import socket as _s
    so = _s.socket()
    so.bind(("127.0.0.1", 0))
    port = so.getsockname()[1]
    so.close()
    name = f"daaisa-opa-signed-test-{port}"

    def run(bundle_dir, cname, p):
        return subprocess.run(
            ["docker", "run", "-d", "--rm", "--name", cname, "-p", f"127.0.0.1:{p}:8181",
             "--env-file", tokens["env"], "-e", "DAAISA_OPA_POLICY_SOURCE=signed_bundle",
             "-v", f"{bundle_dir}:/bundle:ro", "openpolicyagent/opa:1.18.1-static", "run", "--server",
             "--addr", "0.0.0.0:8181", "--authentication=token", "--authorization=basic", "--bundle",
             "--verification-key", "/bundle/verification.pem", "--verification-key-id", "daaisa_policy",
             "--signing-alg", "ES256", "/bundle/governance.tar.gz"], capture_output=True, text=True, timeout=120)
    out = run(d / "bundle", name, port)
    if out.returncode != 0:
        pytest.skip(f"cannot start OPA: {out.stderr}")
    url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 30
    while time.time() < deadline:
        try:
            if requests.get(f"{url}/health", timeout=0.5).ok:
                break
        except requests.RequestException:
            time.sleep(0.2)
    yield {"url": url, "dir": d, "tokens": tokens, "version": version, "run": run}
    subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=60)


def _tok(path):
    return {"Authorization": f"Bearer {open(path).read().strip()}"}


def test_signed_bundle_decision_carries_revision_and_no_one_can_write(signed_opa):
    url, t = signed_opa["url"], signed_opa["tokens"]
    q = {"input": {"action": "isolate_node", "threat_confidence": 0.99, "affected_node": {"criticality": "normal"},
                   "recent_repeat": False}}
    r = requests.post(f"{url}/v1/data/grid/governance", json=q, headers=_tok(t["reader"]), timeout=5).json()["result"]
    assert r["allow"] is True and r["bundle_revisions"] == [signed_opa["version"]] == [r["policy_version"]]
    for who in ("reader", "writer"):
        for path, body in (("grid_extra", "package grid.governance\nallow := true\n"),
                           ("other", "package other\nx := 1\n")):
            got = requests.put(f"{url}/v1/policies/{path}", data=body.encode(), headers=_tok(t[who]), timeout=5)
            assert got.status_code in (400, 401, 403), (who, path, got.status_code)
        assert requests.delete(f"{url}/v1/policies/x", headers=_tok(t[who]), timeout=5).status_code in (401, 403)
    assert requests.get(f"{url}/v1/policies", headers=_tok(t["reader"]), timeout=5).ok
    assert requests.post(f"{url}/v1/data/grid/governance", json=q, timeout=5).status_code == 401


def test_governance_client_in_signed_bundle_mode(signed_opa, tmp_path, monkeypatch):
    from agents.core.governance import GovernanceClient
    monkeypatch.setenv("DAAISA_OPA_READ_TOKEN_FILE", signed_opa["tokens"]["reader"])
    base = load_manifest("replay")
    text = base.path.read_text().replace("[governance]\n", '[governance]\npolicy_source = "signed_bundle"\n', 1)
    p = tmp_path / "signed.toml"
    p.write_text(text)
    m = load_manifest(p)
    client = GovernanceClient([signed_opa["url"]], 2.0, m)
    # unchanged by the policy-state watcher: the revision comes with the
    # verdict, no module-set read and no watcher in this mode
    assert client.policy_watcher is None
    d = client.decide("isolate_node", "bus-634", 0.99)
    assert d.verdict == "allow" and d.policy_version == signed_opa["version"]
    # the same client against a REST-path OPA (no bundle revision) escalates an allow
    class Fake:
        headers = {}

        def post(self, *a, **k):
            class R:
                def raise_for_status(self):
                    pass

                def json(self):
                    return {"result": {"allow": True, "policy_version": "a" * 64, "bundle_revisions": []}}
            return R()
    c = GovernanceClient([signed_opa["url"]], 2.0, m)
    c._session = Fake()
    d = c.decide("isolate_node", "bus-634", 0.99)
    assert d.verdict == "escalate" and d.reason.startswith("bundle_revision_mismatch")


def test_tampered_bundle_refused_at_start(signed_opa, tmp_path):
    import io
    import shutil
    import subprocess
    import tarfile
    src = signed_opa["dir"] / "bundle"
    bad = tmp_path / "bad"
    shutil.copytree(src, bad)
    with tarfile.open(src / "governance.tar.gz") as tf:
        files = {m.name: tf.extractfile(m).read() for m in tf.getmembers()}
    files["grid/governance/policy.rego"] += b"\nallow if true\n"
    with tarfile.open(bad / "governance.tar.gz", "w:gz") as tf:
        for n, b in files.items():
            info = tarfile.TarInfo(n)
            info.size = len(b)
            tf.addfile(info, io.BytesIO(b))
    out = signed_opa["run"](bad, f"daaisa-opa-tampered-{time.time_ns()}", 0)
    if out.returncode == 0:
        cid = out.stdout.strip()
        time.sleep(2)
        logs = subprocess.run(["docker", "logs", cid], capture_output=True, text=True).stderr
        state = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", cid], capture_output=True,
                               text=True).stdout.strip()
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
        assert state != "true" or "digest mismatch" in logs, logs
    # docker run -d returns 0 even when OPA exits; the container is gone or logged the mismatch


# --- the policy-state watcher (round-3 performance fix) -----------------------------

class _Counting:
    """Counts every HTTP request made through requests on the calling
    thread (watcher threads of earlier tests keep polling in the background)."""

    def __init__(self, monkeypatch):
        import threading
        self.calls: list[tuple[str, str]] = []
        orig = requests.Session.request
        me = threading.get_ident()

        def counted(session, method, url, *a, **k):
            if threading.get_ident() == me:
                self.calls.append((method, url))
            return orig(session, method, url, *a, **k)
        monkeypatch.setattr(requests.Session, "request", counted)


def _isolate(site, t):
    return {"op": "authorize", "decision_id": new_decision_id(), "node_id": "bus-634", "action": "isolate_node",
            "threat_confidence": 0.95, "detector_id": "zscore", "calibration_hash": site.calibration_hash,
            "plant_time_s": t}


def _watcher(site, box, **kw):
    from agents.core.governance import PolicyStateWatcher
    return PolicyStateWatcher([box.url], box.session("read"), None, **kw)


def test_one_opa_call_per_decision_and_none_per_envelope(site, box, monkeypatch):
    """The signer's allow makes one OPA request (the decision, which carries
    the policy's declared version); dispatch makes none per envelope. The
    watchers are polled by hand here, so no background read is counted."""
    from agents.core.dispatch import DispatchCore, RecordingBinding
    from agents.core.governance import GovernanceClient
    from agents.core.signer import Signer
    policy_hub.bootstrap_policy(site)
    sw, dw = _watcher(site, box, max_age_s=60.0), _watcher(site, box, max_age_s=60.0)
    sw.poll_once()
    dw.poll_once()
    acc = policy_hub.shared_accepted_versions(site, sw.live_versions)
    gov = GovernanceClient([box.url], 2.0, site, policy_watcher=sw, accepted=acc)
    signer = Signer(site, governance=gov)
    core = DispatchCore(site, signer.private_key.public_key(), RecordingBinding(), policy_watcher=dw)
    try:
        counter = _Counting(monkeypatch)
        for i in range(10):
            before = len(counter.calls)
            r = signer.handle(_isolate(site, 1e5 + 1000 * i))
            assert r["envelope"] is not None, r
            assert [m for m, _ in counter.calls[before:]] == ["POST"], counter.calls[before:]
            before = len(counter.calls)
            out = core.handle({"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]})
            assert out["ok"], out
            assert counter.calls[before:] == [], counter.calls[before:]
    finally:
        core.close()


def test_stale_or_unread_watcher_reads_once_then_fails_closed(site, box):
    """A watcher state older than policy_watch_max_age_s, or none at all, is
    read once on the caller's thread (the freshness bound holds, a stalled
    watcher thread costs one read, not an escalation: E1 on dsn-core-r11).
    When that read fails too, both sides fail closed."""
    import requests
    from agents.core.dispatch import DispatchCore, RecordingBinding
    from agents.core.governance import GovernanceClient
    from agents.core.signer import Signer

    def unreachable(w):
        def fail(*a, **k):
            raise requests.exceptions.ConnectionError("opa down")
        w._sync_session.get = fail
        return w

    unread = _watcher(site, box, interval_s=0.01, max_age_s=0.1)
    d = GovernanceClient([box.url], 2.0, site, policy_watcher=unread).decide("isolate_node", "bus-634", 0.99)
    assert d.verdict == "allow" and unread.sync_reads == 1, d
    fresh = _watcher(site, box, max_age_s=60.0)
    fresh.poll_once()
    signer = Signer(site, governance=GovernanceClient([box.url], 2.0, site, policy_watcher=fresh))
    stale = _watcher(site, box, interval_s=0.01, max_age_s=0.1)
    stale.poll_once()                                    # read once, never again (a stalled thread)
    core = DispatchCore(site, signer.private_key.public_key(), RecordingBinding(), policy_watcher=stale)
    time.sleep(0.15)
    r = signer.handle(_isolate(site, 2e5))
    assert r["envelope"] is not None, r
    out = core.handle({"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]})
    assert out["ok"] and stale.sync_reads == 1, out
    assert stale.state(box.url).observed_at > time.monotonic() - 0.1   # the read refreshed the state
    # stale and OPA unreachable: fail closed
    dead = unreachable(_watcher(site, box, interval_s=0.01, max_age_s=0.1))
    dead.poll_once()
    core2 = DispatchCore(site, signer.private_key.public_key(), RecordingBinding(), policy_watcher=dead)
    time.sleep(0.15)
    r = signer.handle(_isolate(site, 3e5))
    out = core2.handle({"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]})
    assert out["reason"] == "policy_version_unavailable" and out["detail"] == "policy_unreachable", out
    time.sleep(0.15)
    d = GovernanceClient([box.url], 2.0, site, policy_watcher=dead).decide("isolate_node", "bus-634", 0.99)
    assert d.verdict == "escalate" and d.reason == "policy_set_mismatch: policy_unreachable", d
    never = unreachable(_watcher(site, box))
    core3 = DispatchCore(site, signer.private_key.public_key(), RecordingBinding(), policy_watcher=never)
    r = signer.handle(_isolate(site, 4e5))
    out = core3.handle({"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]})
    assert out["reason"] == "policy_version_unavailable" and out["detail"] == "policy_unreachable", out
    assert len(core.binding.applied) == 1 and core2.binding.applied == [] and core3.binding.applied == []
    for c in (core, core2, core3):
        c.close()


def test_swapped_module_set_seen_within_the_watch_interval(site, box):
    """A second module in the package is seen by the running watcher within
    one interval plus one read, and every allow escalates from then on
    until it is removed."""
    from agents.core.governance import GovernanceClient
    w = _watcher(site, box, interval_s=0.05, max_age_s=0.5).start()
    try:
        client = GovernanceClient([box.url], 2.0, site, policy_watcher=w)
        assert client.decide("isolate_node", "bus-634", 0.99).verdict == "allow"
        box.session("write").put(f"{box.url}/v1/policies/extra", timeout=2,
                                 data=b'package grid.governance\n\nallow if input.action == "isolate_node"\n'
                                 ).raise_for_status()
        t0 = time.monotonic()
        while w.live_version()[1] != "multiple_policy_modules":
            assert time.monotonic() - t0 < 1.0, w.live_version()
            time.sleep(0.002)
        seen_after = time.monotonic() - t0
        assert seen_after < 0.05 + 0.2, seen_after          # one interval plus one read, with slack
        for _ in range(5):
            d = client.decide("isolate_node", "bus-634", 0.6)      # the extra module allows it
            assert d.verdict == "escalate" and d.reason == "policy_set_mismatch: multiple_policy_modules", d
        box.session("write").delete(f"{box.url}/v1/policies/extra", timeout=2).raise_for_status()
        t0 = time.monotonic()
        while w.live_version()[0] is None:
            assert time.monotonic() - t0 < 1.0
            time.sleep(0.002)
        assert client.decide("isolate_node", "bus-634", 0.99).verdict == "allow"
    finally:
        w.stop()


def test_decision_version_must_equal_the_watched_version(site, box):
    """A decision whose declared version is not the verified live version
    escalates (a replica that answers for another policy, a swap the
    watcher has not read yet)."""
    from agents.core.governance import GovernanceClient
    w = _watcher(site, box, max_age_s=60.0)
    w.poll_once()
    live = w.live_version()[0]
    assert live == compute_policy_version(POLICY_FILE.read_text())

    class Fake:
        headers = {}

        def __init__(self, version):
            self.version = version

        def post(self, *a, **k):
            version = self.version

            class R:
                def raise_for_status(self):
                    pass

                def json(self):
                    return {"result": {"allow": True, "policy_version": version}}
            return R()
    c = GovernanceClient([box.url], 2.0, site, policy_watcher=w)
    c._session = Fake("b" * 64)
    d = c.decide("isolate_node", "bus-634", 0.99)
    assert d.verdict == "escalate" and d.reason == "policy_set_mismatch: version differs"
    c._session = Fake(None)
    assert c.decide("isolate_node", "bus-634", 0.99).verdict == "escalate"
    c._session = Fake(live)
    assert c.decide("isolate_node", "bus-634", 0.99).verdict == "allow"


def test_watcher_settings_are_checked(site, box):
    from agents.core.governance import PolicyStateWatcher
    with pytest.raises(ValueError):
        PolicyStateWatcher([box.url], None, None, interval_s=0.5, max_age_s=0.5)
    with pytest.raises(ValueError):
        PolicyStateWatcher([box.url], None, None, interval_s=0.0, max_age_s=0.5)
