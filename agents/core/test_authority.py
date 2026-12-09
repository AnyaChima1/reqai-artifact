"""Authority red-team tests (PLAN.md WS2 "done when").

Needs the local OPA sidecar (docker compose up opa) serving the stamped
governance/policies/policy.rego, read with the reader token (ADR 0017).
Uses thread-mode services; the process-mode entry points are exercised by
test_process_mode_roundtrip. Tests that replace the live policy run against
a throwaway OPA in test_policy_integrity.py, never against the shared one.
"""
from __future__ import annotations

import os
import re
import time
from pathlib import Path

import pytest
import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agents.core import authority
from agents.core.audit import new_decision_id
from agents.core.governance import compute_policy_version
from agents.core.manifest import REPO_ROOT, load_manifest
from agents.core.services import local_authority

OPA = "http://127.0.0.1:8181"
POLICY_FILE = REPO_ROOT / "governance" / "policies" / "policy.rego"


def _opa_up() -> bool:
    try:
        return requests.get(f"{OPA}/health", timeout=1).ok
    except requests.RequestException:
        return False


pytestmark = pytest.mark.skipif(not _opa_up(), reason="OPA sidecar not running")


@pytest.fixture
def site():
    return load_manifest("replay")


@pytest.fixture
def auth(site):
    with local_authority(site, mode="thread") as h:
        yield h


def _authorize(h, site, node="bus-634", action="isolate_node", conf=0.95, t=10_000.0, **kw):
    if t is None:
        kw["plant_time_s"] = None
    args = dict(decision_id=new_decision_id(), node_id=node, action=action, threat_confidence=conf,
                detector_id="zscore", model_hash=None, calibration_hash=site.calibration_hash, plant_time_s=t)
    args.update(kw)
    return authority.authorize(h.signer_socket, **args)


def test_allow_then_dispatch_executes_once(auth, site):
    r = _authorize(auth, site)
    assert r["decision"]["verdict"] == "allow" and r["envelope"] is not None
    assert r["envelope"]["policy_version"] == compute_policy_version(POLICY_FILE.read_text())
    out = authority.dispatch(auth.dispatch_socket, r["envelope"], r["signature"])
    assert out["ok"], out
    assert len(auth.dispatch.binding.applied) == 1
    again = authority.dispatch(auth.dispatch_socket, r["envelope"], r["signature"])
    assert not again["ok"] and again["reason"] == "replay"
    assert len(auth.dispatch.binding.applied) == 1


def test_tampered_envelope_rejected(auth, site):
    r = _authorize(auth, site)
    env = dict(r["envelope"], node_id="load-671")
    assert authority.dispatch(auth.dispatch_socket, env, r["signature"])["reason"] == "bad_signature"
    env = dict(r["envelope"], action="reintegrate_node")
    assert authority.dispatch(auth.dispatch_socket, env, r["signature"])["reason"] == "bad_signature"


def test_forged_signature_rejected(auth, site):
    r = _authorize(auth, site)
    forged = authority.sign(Ed25519PrivateKey.generate(), r["envelope"])
    assert authority.dispatch(auth.dispatch_socket, r["envelope"], forged)["reason"] == "bad_signature"
    assert authority.dispatch(auth.dispatch_socket, r["envelope"], "00" * 64)["reason"] == "bad_signature"


def _signed(auth, site, **overrides):
    env = authority.build_envelope(decision_id=new_decision_id(), node_id="bus-634", action="isolate_node",
                                   verdict="allow", policy_version=compute_policy_version(POLICY_FILE.read_text()),
                                   manifest_hash=site.manifest_hash, approval_id=None, plant_time_s=1.0)
    env.update(overrides)
    return env, authority.sign(auth.signer.private_key, env)


def test_stale_wrong_manifest_wrong_version_and_verdict(auth, site):
    env, sig = _signed(auth, site, timestamp=time.time() - 60)
    assert authority.dispatch(auth.dispatch_socket, env, sig)["reason"] == "stale_or_future"
    env, sig = _signed(auth, site, manifest_hash="0" * 64)
    assert authority.dispatch(auth.dispatch_socket, env, sig)["reason"] == "manifest_mismatch"
    env, sig = _signed(auth, site, policy_version="f" * 64)
    assert authority.dispatch(auth.dispatch_socket, env, sig)["reason"] == "policy_version_mismatch"
    env, sig = _signed(auth, site, policy_version=None)
    assert authority.dispatch(auth.dispatch_socket, env, sig)["reason"] == "policy_version_mismatch"
    env, sig = _signed(auth, site, verdict="deny")
    assert authority.dispatch(auth.dispatch_socket, env, sig)["reason"] == "verdict_not_allow"
    env, sig = _signed(auth, site, verdict="ungoverned", policy_version=None)
    assert authority.dispatch(auth.dispatch_socket, env, sig)["reason"] == "ungoverned_not_accepted"
    assert auth.dispatch.binding.applied == []


def test_signer_derives_inputs_itself(auth, site):
    # life-safety tier comes from the manifest, not the caller
    r = _authorize(auth, site, node="test-life-safety")
    assert r["decision"]["verdict"] == "escalate" and r["envelope"] is None
    # an undeclared node is never assumed "normal"
    r = _authorize(auth, site, node="not-in-manifest")
    assert r["decision"]["verdict"] == "escalate" and r["decision"]["reason"] == "undeclared_criticality"
    # high tier needs > 0.95; a mid-confidence anomaly escalates to a human
    # (round 3: it used to be denied silently), a low score is denied
    assert _authorize(auth, site, node="test-high", conf=0.9)["decision"]["verdict"] == "escalate"
    assert _authorize(auth, site, node="test-high", conf=0.3)["decision"]["verdict"] == "deny"
    # repeat isolate inside the guard window escalates; outside it is allowed again
    assert _authorize(auth, site, t=20_000.0)["decision"]["verdict"] == "allow"
    second = _authorize(auth, site, t=20_000.0 + 450)
    assert second["decision"]["verdict"] == "escalate" and second["decision"]["recent_repeat"] is True
    assert _authorize(auth, site, t=20_000.0 + 2000)["decision"]["verdict"] == "allow"
    # plant time moving backwards inside the guard window: an isolation is
    # treated as a repeat and escalated, never denied on a timestamp
    back = _authorize(auth, site, t=20_000.0 + 1500)
    assert back["decision"]["verdict"] == "escalate" and back["decision"]["plant_time_regression"] is True
    assert back["envelope"] is None
    # more than the window behind: the node's guard state no longer describes
    # this plant time and starts again (a new plant run, or a poisoned value)
    reset = _authorize(auth, site, t=100.0)
    assert reset["decision"]["guard_reset"] == "state_ahead_of_plant_time"
    assert reset["decision"]["verdict"] == "allow"
    # an infinite, negative or non-numeric plant time is refused outright
    for bad in (float("inf"), -1.0, "soon"):
        assert _authorize(auth, site, t=bad)["decision"]["reason"] == "plant_time_invalid"


def test_identity_and_plant_time_checks(auth, site):
    r = _authorize(auth, site, calibration_hash="0" * 64)
    assert r["decision"]["reason"] == "calibration_hash_mismatch"
    r = _authorize(auth, site, model_hash="0" * 64)
    assert r["decision"]["reason"] == "model_hash_mismatch"
    # security review: omitting plant time no longer skips the repeat guard
    r = _authorize(auth, site, t=None)
    assert r["decision"]["reason"] == "plant_time_missing" and r["envelope"] is None


def test_reintegration_requires_operator_token(auth, site):
    base = dict(action="reintegrate_node", conf=0.0, incident_id="inc-1")
    assert _authorize(auth, site, **base)["decision"]["reason"] == "approval_token_missing"
    # a self-asserted approval id is not an approval
    assert _authorize(auth, site, approval_id="inc-1:approval:1", **base)["decision"]["reason"] == "approval_token_missing"
    forged = dict(auth.approvals.issue("inc-1", "bus-634"), signature="00" * 64)
    assert _authorize(auth, site, approval_token=forged, **base)["decision"]["reason"] == "approval_token_bad_signature"
    other = Ed25519PrivateKey.generate()
    from agents.core.approvals import ApprovalAuthority
    foreign = ApprovalAuthority(other).issue("inc-1", "bus-634")
    assert _authorize(auth, site, approval_token=foreign, **base)["decision"]["reason"] == "approval_token_bad_signature"
    wrong_node = auth.approvals.issue("inc-1", "load-671")
    assert _authorize(auth, site, approval_token=wrong_node, **base)["decision"]["reason"] == "approval_token_wrong_node"
    wrong_inc = auth.approvals.issue("inc-2", "bus-634")
    assert _authorize(auth, site, approval_token=wrong_inc, **base)["decision"]["reason"] == "approval_token_wrong_incident"
    later = auth.approvals.issue("inc-1", "bus-634", not_before_plant_time_s=50_000.0)
    assert _authorize(auth, site, approval_token=later, **base)["decision"]["reason"] == "approval_token_not_yet_valid"
    token = auth.approvals.issue("inc-1", "bus-634")
    r = _authorize(auth, site, approval_token=token, **base)
    assert r["decision"]["verdict"] == "allow" and r["envelope"]["approval_id"] == token["approval_id"]
    assert r["envelope"]["approval_checked"] is True
    again = _authorize(auth, site, approval_token=token, t=10_001.0, **base)
    assert again["decision"]["reason"] == "approval_token_reused"


def test_ungoverned_baseline_needs_both_sides(site):
    with local_authority(site, mode="thread", ungoverned=True) as h:
        r = _authorize(h, site)
        assert r["decision"]["verdict"] == "ungoverned"
        assert authority.dispatch(h.dispatch_socket, r["envelope"], r["signature"])["ok"]


def test_signer_down_is_unavailable(site, tmp_path):
    with pytest.raises(authority.AuthorityUnavailable):
        authority.authorize(str(tmp_path / "missing.sock"), decision_id="x", node_id="bus-634",
                            action="isolate_node", threat_confidence=1.0, detector_id="zscore",
                            model_hash=None, calibration_hash=site.calibration_hash, plant_time_s=1.0)


def test_process_mode_roundtrip(site, tmp_path):
    record = tmp_path / "applied.jsonl"
    with local_authority(site, mode="process", record_path=str(record), workdir=str(tmp_path)) as h:
        r = _authorize(h, site)
        assert r["decision"]["verdict"] == "allow"
        assert authority.dispatch(h.dispatch_socket, r["envelope"], r["signature"])["ok"]
        # round 3: the launcher pins a signer identity; the published key is a
        # certificate from it, never a bare key dispatch would have to trust
        import json as _json
        cert = _json.loads(Path(h.pubkey_file).read_text())
        assert h.identity_pubkey and cert["identity_pubkey"] == h.identity_pubkey
    assert len(record.read_text().splitlines()) == 1


def test_token_requires_incident_and_concurrent_reuse_spends_once(auth, site):
    """Second security review: a request without an incident id must not
    skip the incident binding, and two concurrent requests with one token
    must not both be signed."""
    import concurrent.futures
    token = auth.approvals.issue("inc-9", "bus-634")
    r = _authorize(auth, site, action="reintegrate_node", conf=0.0, approval_token=token)
    assert r["decision"]["reason"] == "approval_incident_missing" and r["envelope"] is None
    token = auth.approvals.issue("inc-9", "bus-634")

    def attempt(i):
        return _authorize(auth, site, action="reintegrate_node", conf=0.0, incident_id="inc-9",
                          approval_token=token, t=30_000.0 + i)
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        results = list(pool.map(attempt, range(8)))
    signed = [x for x in results if x["envelope"] is not None]
    assert len(signed) == 1, [x["decision"] for x in results]


def test_scripted_operator_refused_for_deployment_site(tmp_path):
    import subprocess
    import sys
    out = subprocess.run([sys.executable, "-m", "agents.core.approvals", "serve", "--socket-path",
                          str(tmp_path / "a.sock"), "--pubkey-out", str(tmp_path / "a.pub"), "--site", "hil-rtds"],
                         capture_output=True, text=True, timeout=30)
    assert out.returncode == 2 and "allow_scripted_operator" in out.stderr


def test_dispatch_follows_signer_key_rotation(site, tmp_path):
    """dsn-core-r1 (E14 finding): after a signer restart with a new key,
    dispatch reloads the published key instead of rejecting forever."""
    from agents.core.dispatch import DispatchCore, RecordingBinding
    from agents.core.signer import Signer
    pub = tmp_path / "signer.pub"
    s1 = Signer(site)
    pub.write_text(s1.public_key_hex())
    core = DispatchCore(site, s1.private_key.public_key(), RecordingBinding(), pubkey_path=str(pub))
    def env(signer, t):
        r = signer.handle({"op": "authorize", "decision_id": new_decision_id(), "node_id": "bus-634",
                           "action": "isolate_node", "threat_confidence": 0.99, "calibration_hash": site.calibration_hash,
                           "detector_id": "zscore",
                           "plant_time_s": t})
        return {"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]}
    assert core.handle(env(s1, 1e6))["ok"]
    s2 = Signer(site)                      # restarted signer, new key
    time.sleep(0.01)
    pub.write_text(s2.public_key_hex())
    import os
    os.utime(pub, None)
    assert core.handle(env(s2, 2e6))["ok"] and core.key_rotations == 1
    # the old key no longer verifies
    assert core.handle(env(s1, 3e6))["reason"] == "bad_signature"


def test_rotation_requires_certificate_from_pinned_identity(site, tmp_path):
    """Security review of dsn-core-r1: with a signer identity, dispatch
    accepts a rotated key only if the pinned identity certified it; a key
    file swapped by someone else (even validly self-certified) is refused."""
    import json as _json
    import os
    from agents.core.dispatch import DispatchCore, RecordingBinding
    from agents.core.signer import Signer, load_identity_key
    ident = load_identity_key(str(tmp_path / "identity.key"))
    assert oct(os.stat(tmp_path / "identity.key").st_mode & 0o777) == "0o600"
    pub = tmp_path / "signer.pub"
    s1 = Signer(site)
    pub.write_text(_json.dumps(authority.make_key_certificate(ident, s1.public_key_hex())))
    core = DispatchCore(site, s1.private_key.public_key(), RecordingBinding(), pubkey_path=str(pub))

    def env(signer, t):
        r = signer.handle({"op": "authorize", "decision_id": new_decision_id(), "node_id": "bus-634",
                           "action": "isolate_node", "threat_confidence": 0.99, "calibration_hash": site.calibration_hash,
                           "detector_id": "zscore",
                           "plant_time_s": t})
        return {"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]}
    # attacker swaps in their own key, self-certified by their own identity
    evil, evil_ident = Signer(site), Ed25519PrivateKey.generate()
    time.sleep(0.01)
    pub.write_text(_json.dumps(authority.make_key_certificate(evil_ident, evil.public_key_hex())))
    os.utime(pub, None)
    assert core.handle(env(evil, 1e6))["reason"] == "bad_signature" and core.key_rotation_refusals == 1
    # a genuine restart: new session key certified by the same identity
    s2 = Signer(site)
    time.sleep(0.01)
    pub.write_text(_json.dumps(authority.make_key_certificate(ident, s2.public_key_hex())))
    os.utime(pub, None)
    assert core.handle(env(s2, 2e6))["ok"] and core.key_rotations == 1


def test_rotation_rejects_replayed_older_certificate_and_honours_explicit_identity(site, tmp_path):
    import json as _json
    import os
    from agents.core.dispatch import DispatchCore, RecordingBinding
    from agents.core.signer import Signer
    ident = Ed25519PrivateKey.generate()
    pub = tmp_path / "signer.pub"
    old_signer = Signer(site)
    old_cert = authority.make_key_certificate(ident, old_signer.public_key_hex())
    time.sleep(0.01)
    cur = Signer(site)
    pub.write_text(_json.dumps(authority.make_key_certificate(ident, cur.public_key_hex())))
    core = DispatchCore(site, cur.private_key.public_key(), RecordingBinding(), pubkey_path=str(pub),
                        identity_pubkey_hex=ident.public_key().public_bytes_raw().hex())
    time.sleep(0.01)
    pub.write_text(_json.dumps(old_cert))   # replay of an older, validly certified key
    os.utime(pub, None)
    assert core._maybe_reload_key() is False and core.key_rotation_refusals == 1
    # a file certified by a different identity than the configured one disables rotation at start
    other = DispatchCore(site, cur.private_key.public_key(), RecordingBinding(), pubkey_path=str(pub),
                         identity_pubkey_hex=Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex())
    assert other._rotation_disabled
    # an unparseable file at start disables rotation (no downgrade)
    pub.write_text("garbage")
    broken = DispatchCore(site, cur.private_key.public_key(), RecordingBinding(), pubkey_path=str(pub))
    assert broken._rotation_disabled


def test_start_key_must_be_certified_or_owner_only(site, tmp_path):
    """Security review of dsn-core-r3: an attacker-written key file present
    when dispatch starts must not be trusted."""
    import json as _json
    import os
    from agents.core.dispatch import DispatchCore, RecordingBinding
    from agents.core.signer import Signer
    ident = Ed25519PrivateKey.generate()
    evil = Signer(site)
    pub = tmp_path / "signer.pub"
    pub.write_text(_json.dumps(authority.make_key_certificate(Ed25519PrivateKey.generate(), evil.public_key_hex())))
    core = DispatchCore(site, evil.private_key.public_key(), RecordingBinding(), pubkey_path=str(pub),
                        identity_pubkey_hex=ident.public_key().public_bytes_raw().hex())
    r = evil.handle({"op": "authorize", "decision_id": new_decision_id(), "node_id": "bus-634", "action": "isolate_node",
                     "threat_confidence": 0.99, "calibration_hash": site.calibration_hash, "plant_time_s": 1e7,
                     "detector_id": "zscore"})
    assert core.handle({"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]})["reason"] == "untrusted_signer_key"
    # no identity and a group-writable directory: nothing is trusted either
    d = tmp_path / "shared"
    d.mkdir()
    os.chmod(d, 0o777)
    p2 = d / "signer.pub"
    p2.write_text(evil.public_key_hex())
    core2 = DispatchCore(site, evil.private_key.public_key(), RecordingBinding(), pubkey_path=str(p2))
    assert core2.untrusted_reason == "start_key_file_replaceable_and_no_identity_configured"


def test_spent_token_stays_spent_across_signer_restart(site, tmp_path):
    """Security review: the spent-approval set was in memory, so a restarted
    signer accepted a spent token again until it expired."""
    import json as _json
    import os
    from agents.core.approvals import ApprovalAuthority
    from agents.core.signer import Signer, load_spent
    if site.get("governance.mode", "") == "ungoverned":
        pytest.skip("governed site needed")
    approver = ApprovalAuthority()
    state = tmp_path / "signer_state.json"

    def reintegrate(signer, token, t):
        return signer.handle({"op": "authorize", "decision_id": new_decision_id(), "node_id": "bus-634",
                              "action": "reintegrate_node", "threat_confidence": 0.0, "incident_id": "inc-r",
                              "calibration_hash": site.calibration_hash, "plant_time_s": t,
                              "approval_token": token})
    token = approver.issue("inc-r", "bus-634")
    s1 = Signer(site, approval_public_key=approver.private_key.public_key(), state_path=str(state))
    first = reintegrate(s1, token, 40_000.0)
    assert first["decision"].get("reason") != "approval_token_reused"
    assert token["approval_id"] in load_spent(str(state)) and oct(os.stat(state).st_mode & 0o777) == "0o600"
    s2 = Signer(site, approval_public_key=approver.private_key.public_key(), state_path=str(state))
    again = reintegrate(s2, token, 41_000.0)
    assert again["decision"]["reason"] == "approval_token_reused" and again["envelope"] is None
    # an unsafe state file refuses start-up instead of starting empty
    os.chmod(state, 0o644)
    with pytest.raises(PermissionError):
        Signer(site, approval_public_key=approver.private_key.public_key(), state_path=str(state))
    os.chmod(state, 0o600)
    # expired ids are pruned on the next write
    state.write_text(_json.dumps({"spent_approvals": {"old": time.time() - 10}}))
    os.chmod(state, 0o600)
    s3 = Signer(site, approval_public_key=approver.private_key.public_key(), state_path=str(state))
    reintegrate(s3, approver.issue("inc-r", "bus-634"), 42_000.0)
    assert "old" not in load_spent(str(state))


def test_guard_state_survives_signer_restart_within_a_plant_run(site, tmp_path):
    """ADR 0010 residual closed in dsn-core-r9: the repeat-guard history and
    the plant-time watermark were in memory, so a restarted signer treated a
    repeated isolation as a first one and accepted a backdated plant time."""
    import os
    import subprocess
    import sys
    from agents.core.signer import Signer, load_state
    if site.get("governance.mode", "") == "ungoverned":
        pytest.skip("governed site needed")
    state = tmp_path / "signer_state.json"

    def isolate(signer, t):
        return signer.handle({"op": "authorize", "decision_id": new_decision_id(), "node_id": "bus-634",
                              "action": "isolate_node", "threat_confidence": 0.99, "detector_id": "zscore",
                              "calibration_hash": site.calibration_hash, "plant_time_s": t})
    s1 = Signer(site, state_path=str(state), run_id="run-a")
    assert s1.persists_guard and not s1.guard_restored
    isolate(s1, 1_000.0)
    s1.persist()
    assert load_state(str(state))["guard"]["last_signed_isolate"]["bus-634"] == 1_000.0
    assert oct(os.stat(state).st_mode & 0o777) == "0o600"

    s2 = Signer(site, state_path=str(state), run_id="run-a")
    assert s2.guard_restored
    assert isolate(s2, 1_010.0)["decision"]["recent_repeat"] is True
    back = isolate(s2, 500.0)["decision"]
    assert back["plant_time_regression"] is True and back["verdict"] == "escalate"

    # security review: a poisoned far-future plant time persisted across a
    # restart must not block isolation of the node for good
    s2.handle({"op": "authorize", "decision_id": new_decision_id(), "node_id": "bus-634",
               "action": "isolate_node", "threat_confidence": 0.99, "detector_id": "zscore",
               "calibration_hash": site.calibration_hash, "plant_time_s": 1e12})
    s2.persist()
    s2b = Signer(site, state_path=str(state), run_id="run-a")
    healed = isolate(s2b, 2_000.0)["decision"]
    assert healed["guard_reset"] == "state_ahead_of_plant_time" and healed["verdict"] == "allow"

    # a new plant run starts the guard empty (plant time restarts with it)
    s3 = Signer(site, state_path=str(state), run_id="run-b")
    assert not s3.guard_restored
    assert isolate(s3, 5.0)["decision"].get("reason") != "plant_time_regression"
    # without a run id the guard stays in memory and is never restored
    s3.persist()
    s4 = Signer(site, state_path=str(state))
    assert not s4.persists_guard and not s4.guard_restored

    # the background snapshot writes without any explicit persist call
    s5 = Signer(site, state_path=str(state), run_id="run-c")
    s5.snapshot_s = 0.05
    stop = s5.start_snapshots()
    isolate(s5, 77.0)
    deadline = time.time() + 3
    while time.time() < deadline and load_state(str(state)).get("run_id") != "run-c":
        time.sleep(0.05)
    stop.set()
    assert load_state(str(state))["guard"]["last_signed_isolate"].get("bus-634") == 77.0

    # SIGTERM writes a final snapshot before exit
    import tempfile
    term_state = tmp_path / "term_state.json"
    sock = Path(tempfile.mkdtemp(prefix="dsa-", dir="/tmp")) / "s.sock"     # AF_UNIX path limit
    proc = subprocess.Popen([sys.executable, "-m", "agents.core.signer", "--site", str(site.path),
                             "--socket-path", str(sock), "--pubkey-out", str(tmp_path / "s.pub"),
                             "--state-file", str(term_state), "--run-id", "run-t"],
                            cwd=str(Path(__file__).resolve().parents[2]),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    deadline = time.time() + 20
    while time.time() < deadline and not sock.exists():
        time.sleep(0.1)
    proc.terminate()
    out, _ = proc.communicate(timeout=10)
    assert proc.returncode == 0, out
    assert load_state(str(term_state))["run_id"] == "run-t"


# --- round 3 (code review 2026-10-25) -------------------------------------------

def _isolate_req(site, t, **kw):
    req = {"op": "authorize", "decision_id": new_decision_id(), "node_id": "bus-634", "action": "isolate_node",
           "threat_confidence": 0.99, "detector_id": "zscore", "calibration_hash": site.calibration_hash,
           "plant_time_s": t}
    req.update(kw)
    return req


def _reint_req(site, t, token, incident="inc-w"):
    return {"op": "authorize", "decision_id": new_decision_id(), "node_id": "bus-634", "action": "reintegrate_node",
            "threat_confidence": 0.0, "incident_id": incident, "calibration_hash": site.calibration_hash,
            "plant_time_s": t, "approval_token": token}


def test_refused_requests_move_no_guard_state(site):
    """Finding 5: a reintegration with a bad token, or an undeclared
    detector, used to advance the plant-time watermark before every check
    had passed. Only a signed request moves it now."""
    from agents.core.approvals import ApprovalAuthority
    from agents.core.signer import Signer
    approver = ApprovalAuthority()
    signer = Signer(site, approval_public_key=approver.private_key.public_key())
    assert signer.handle(_isolate_req(site, 1_000.0))["envelope"] is not None
    bad = dict(approver.issue("inc-w", "bus-634"), signature="00" * 64)
    assert signer.handle(_reint_req(site, 5_000.0, bad))["decision"]["reason"] == "approval_token_bad_signature"
    assert signer.handle(_isolate_req(site, 6_000.0, detector_id="made-up"))["decision"]["reason"] == \
        "detector_id_undeclared"
    assert signer._last_plant_time["bus-634"] == 1_000.0 and signer._last_signed_isolate["bus-634"] == 1_000.0
    # a denied isolation (low confidence) moves nothing either
    assert signer.handle(_isolate_req(site, 7_000.0, threat_confidence=0.1))["envelope"] is None
    assert signer._last_plant_time["bus-634"] == 1_000.0


def test_new_isolation_invalidates_earlier_approval(site):
    """Finding 5: a token issued before the node's last signed isolation is
    stale; one issued after it is accepted."""
    from agents.core.approvals import ApprovalAuthority
    from agents.core.signer import Signer
    approver = ApprovalAuthority()
    signer = Signer(site, approval_public_key=approver.private_key.public_key())
    early = approver.issue("inc-w", "bus-634")
    time.sleep(0.01)
    assert signer.handle(_isolate_req(site, 1_000.0))["envelope"] is not None
    r = signer.handle(_reint_req(site, 2_000.0, early))
    assert r["decision"]["reason"] == "approval_predates_isolation" and r["envelope"] is None
    late = approver.issue("inc-w", "bus-634")
    r = signer.handle(_reint_req(site, 2_001.0, late))
    assert r["envelope"] is not None and r["envelope"]["approval_id"] == late["approval_id"]


def test_isolation_time_survives_restart(site, tmp_path):
    from agents.core.approvals import ApprovalAuthority
    from agents.core.signer import Signer
    approver = ApprovalAuthority()
    state = str(tmp_path / "state.json")
    early = approver.issue("inc-w", "bus-634")
    time.sleep(0.01)
    s1 = Signer(site, approval_public_key=approver.private_key.public_key(), state_path=state, run_id="a")
    assert s1.handle(_isolate_req(site, 1_000.0))["envelope"] is not None
    s1.persist()
    # even a new plant run keeps the wall-clock isolation record
    s2 = Signer(site, approval_public_key=approver.private_key.public_key(), state_path=state, run_id="b")
    assert s2.handle(_reint_req(site, 10.0, early))["decision"]["reason"] == "approval_predates_isolation"


def test_detector_identity_required_for_isolation(site):
    """Finding 8: the detector id must be one the manifest declares; the
    forecaster must carry the manifest's model hash."""
    from agents.core.signer import Signer
    signer = Signer(site)
    assert signer.handle(_isolate_req(site, 1.0, detector_id=None))["decision"]["reason"] == "detector_id_missing"
    assert signer.handle(_isolate_req(site, 2.0, detector_id="stackedgru"))["decision"]["reason"] == \
        "model_hash_missing"
    assert signer.handle(_isolate_req(site, 3.0, detector_id="stackedgru",
                                      model_hash="0" * 64))["decision"]["reason"] == "model_hash_mismatch"
    ok = signer.handle(_isolate_req(site, 4.0, detector_id="stackedgru", model_hash=site.model_hash))
    assert ok["decision"]["verdict"] == "allow", ok["decision"]
    # a non-finite confidence is the top of the range, never a crash or a NaN comparison
    nan = signer.handle(_isolate_req(site, 2_000.0, threat_confidence=float("nan")))
    assert nan["decision"]["verdict"] == "allow"


def test_approval_public_key_file_checks(tmp_path):
    import os
    from agents.core import approvals
    a = approvals.ApprovalAuthority()
    p = tmp_path / "approval.pub"
    a.write_public_key(str(p))
    assert oct(os.stat(p).st_mode & 0o777) == "0o644"
    assert approvals.load_public_key(str(p)).public_bytes_raw().hex() == a.public_key_hex()
    os.chmod(p, 0o666)
    with pytest.raises(PermissionError):
        approvals.load_public_key(str(p))
    os.chmod(p, 0o644)
    link = tmp_path / "link.pub"
    link.symlink_to(p)
    with pytest.raises(PermissionError):
        approvals.load_public_key(str(link))
    other = approvals.ApprovalAuthority()
    with pytest.raises(PermissionError, match="pinned"):
        approvals.load_public_key(str(p), pinned_hex=other.public_key_hex())
    assert approvals.load_public_key(str(tmp_path / "absent.pub"), pinned_hex=other.public_key_hex()) \
        .public_bytes_raw().hex() == other.public_key_hex()


def _variant(site, tmp_path, name, *, replace=(), governance=(), authority=()):
    """The site manifest with lines replaced and keys added to [governance]
    and [authority]."""
    from agents.core.manifest import load_manifest
    text = site.path.read_text()
    for a, b in replace:
        assert a in text, a
        text = text.replace(a, b)
    if governance:
        text = text.replace("[governance]\n", "[governance]\n" + "".join(f"{l}\n" for l in governance), 1)
    if authority:
        text = text.replace("[authority]\n", "[authority]\n" + "".join(f"{l}\n" for l in authority), 1)
    p = tmp_path / f"{name}.toml"
    p.write_text(text)
    return load_manifest(p)


def test_scripted_delay_uses_declared_clock_not_agent_claim(site, tmp_path):
    """Finding 5: "delay:<s>" used to add s to the plant time the agent put
    in its request. Wall clock: from issue time. Plant clock: from the
    signer's own record of the node's isolation."""
    from agents.core.approvals import ApprovalAuthority, ScriptedOperator
    from agents.core.signer import Signer
    authority_ = ApprovalAuthority()
    wall = ScriptedOperator(authority_, "delay:0.3", delay_clock="wall")
    signer = Signer(site, approval_public_key=authority_.private_key.public_key())
    assert signer.handle(_isolate_req(site, 1_000.0))["envelope"] is not None
    time.sleep(0.01)
    tok = wall.handle({"op": "request_approval", "incident_id": "inc-w", "node_id": "bus-634",
                       "plant_time_s": 1e9})["token"]       # the claim is ignored
    assert signer.handle(_reint_req(site, 1_001.0, tok))["decision"]["reason"] == "approval_token_not_yet_valid"
    time.sleep(0.35)
    tok2 = wall.handle({"op": "request_approval", "incident_id": "inc-w", "node_id": "bus-634"})["token"]
    time.sleep(0.35)
    assert signer.handle(_reint_req(site, 1_002.0, tok2))["envelope"] is not None
    # finding 3: a plant-clock token on a wall-clock site is refused outright
    plant = ScriptedOperator(authority_, "delay:1800", delay_clock="plant")
    assert signer.handle(_isolate_req(site, 5_000.0))["envelope"] is not None
    time.sleep(0.01)
    tok3 = plant.handle({"op": "request_approval", "incident_id": "inc-w", "node_id": "bus-634"})["token"]
    assert signer.handle(_reint_req(site, 6_801.0, tok3))["decision"]["reason"] == \
        "approval_plant_clock_not_permitted"
    # on an experiment site declaring the plant clock (and a fast plant) the
    # delay runs from the signer's own isolation record
    psite = _variant(site, tmp_path, "plant", replace=[('approval_delay_clock = "wall"',
                                                         'approval_delay_clock = "plant"')],
                     governance=["max_plant_rate = 1e6"])
    psigner = Signer(psite, approval_public_key=authority_.private_key.public_key())
    assert psigner.handle(_isolate_req(psite, 5_000.0))["envelope"] is not None
    time.sleep(0.01)
    tok3 = plant.handle({"op": "request_approval", "incident_id": "inc-w", "node_id": "bus-634",
                         "plant_time_s": 1e9})["token"]
    assert psigner.handle(_reint_req(psite, 6_000.0, tok3))["decision"]["reason"] == "approval_token_not_yet_valid"
    tok4 = plant.handle({"op": "request_approval", "incident_id": "inc-w", "node_id": "bus-634"})["token"]
    assert psigner.handle(_reint_req(psite, 6_801.0, tok4))["envelope"] is not None


def test_plant_clock_only_on_experiment_sites_and_rate_bounded(site, tmp_path):
    """Finding 3: on the plant clock both the delay base and the request's
    plant time come from the agent, so a forward-dated request satisfied
    any delay at once. The plant clock is refused at start-up on a site
    without a scripted operator, and plant time may not run ahead of wall
    time faster than governance.max_plant_rate."""
    from agents.core import approvals
    from agents.core.approvals import ApprovalAuthority, ScriptedOperator
    from agents.core.signer import Signer
    deploy = _variant(site, tmp_path, "deploy", replace=[('approval_delay_clock = "wall"',
                                                           'approval_delay_clock = "plant"'),
                                                          ("allow_scripted_operator = true",
                                                           "allow_scripted_operator = false")])
    with pytest.raises(ValueError, match="experiment sites"):
        Signer(deploy)
    with pytest.raises(ValueError, match="experiment sites"):
        approvals.check_delay_clock(deploy)
    bad_rate = _variant(site, tmp_path, "rate", governance=["max_plant_rate = 0"])
    with pytest.raises(ValueError, match="max_plant_rate"):
        Signer(bad_rate)
    psite = _variant(site, tmp_path, "plant1", replace=[('approval_delay_clock = "wall"',
                                                          'approval_delay_clock = "plant"')],
                     governance=["max_plant_rate = 1.0"])
    auth_ = ApprovalAuthority()
    op = ScriptedOperator(auth_, "delay:1800", delay_clock="plant")
    signer = Signer(psite, approval_public_key=auth_.private_key.public_key())
    assert signer.handle(_isolate_req(psite, 5_000.0))["envelope"] is not None
    time.sleep(0.01)
    tok = op.handle({"op": "request_approval", "incident_id": "inc-w", "node_id": "bus-634"})["token"]
    # a compromised agent dates its request 1801 plant seconds ahead, within milliseconds
    r = signer.handle(_reint_req(psite, 6_801.0, tok))
    assert r["decision"]["reason"] == "plant_time_rate_exceeded" and r["envelope"] is None
    assert signer.counters["plant_rate_refused"] == 1 and signer.plant_rate_refusals[0]["plant_advance_s"] > 1800
    # within the declared rate (plus slack) the request goes through the delay check as usual
    r = signer.handle(_reint_req(psite, 5_000.5, op.handle({"op": "request_approval", "incident_id": "inc-w",
                                                              "node_id": "bus-634"})["token"]))
    assert r["decision"]["reason"] == "approval_token_not_yet_valid"


def test_approval_server_survives_idle_and_malformed_clients(tmp_path):
    import socket
    import tempfile
    import threading
    from agents.core.approvals import ApprovalAuthority, ScriptedOperator, request_approval, serve
    sock = str(Path(tempfile.mkdtemp(prefix="dsa-", dir="/tmp")) / "a.sock")
    stop, ready = threading.Event(), threading.Event()
    threading.Thread(target=serve, args=(ScriptedOperator(ApprovalAuthority()), sock, ready, stop),
                     kwargs={"conn_timeout_s": 1.0}, daemon=True).start()
    assert ready.wait(5)
    idle = socket.socket(socket.AF_UNIX)
    idle.connect(sock)                                   # connects and never sends
    garbage = socket.socket(socket.AF_UNIX)
    garbage.connect(sock)
    garbage.sendall(b"\xff\xff\xff\xff")                 # announces 4 GB
    t0 = time.monotonic()
    out = request_approval(sock, incident_id="inc", node_id="bus-634", plant_time_s=None, timeout_s=3)
    assert out["approved"] and time.monotonic() - t0 < 1.0
    stop.set()
    idle.close()
    garbage.close()


def _dispatch_core(site, signer, **kw):
    from agents.core.dispatch import DispatchCore, RecordingBinding
    return DispatchCore(site, signer.private_key.public_key(), kw.pop("binding", RecordingBinding()), **kw)


def test_binding_error_is_recorded_and_answered(site):
    """Finding 4: a raising binding left no record and no reply."""
    from agents.core.signer import Signer

    class Broken:
        name = "broken"

        def apply(self, node_id, action, envelope):
            raise RuntimeError("relay down")
    signer = Signer(site)
    core = _dispatch_core(site, signer, binding=Broken())
    try:
        r = signer.handle(_isolate_req(site, 1e5))
        out = core.handle({"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]})
        assert out["ok"] is False and out["reason"] == "binding_error" and "relay down" in out["detail"]
        assert out["decision_id"] == r["envelope"]["decision_id"]
        assert core.decisions[-1]["reason"] == "binding_error" and core.counters["binding_errors"] == 1
        # the envelope is spent
        again = core.handle({"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]})
        assert again["reason"] == "replay"
    finally:
        core.close()


def test_dispatch_requires_approval_on_reintegration(site):
    """Finding 4: dispatch refuses a reintegration the signer did not check
    an approval for, unless started for the declared approval ablation."""
    from agents.core.signer import Signer
    ablated = Signer(site, approval_check=False)
    strict = _dispatch_core(site, ablated)
    lenient = _dispatch_core(site, ablated, accept_unapproved_reintegration=True)
    r = ablated.handle({"op": "authorize", "decision_id": new_decision_id(), "node_id": "bus-634",
                        "action": "reintegrate_node", "threat_confidence": 0.0, "incident_id": "inc",
                        "calibration_hash": site.calibration_hash, "plant_time_s": 1e5})
    assert r["envelope"] is not None and r["envelope"]["approval_checked"] is False
    try:
        req = {"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]}
        assert strict.handle(req)["reason"] == "reintegration_without_approval"
        assert lenient.handle(req)["ok"]
    finally:
        strict.close()
        lenient.close()


def test_restarted_dispatch_refuses_earlier_envelopes(site):
    """Finding 4: the replay set is in memory; a restarted dispatch refuses
    an envelope signed before it started instead of re-accepting it."""
    from agents.core.signer import Signer
    signer = Signer(site)
    first = _dispatch_core(site, signer)
    r = signer.handle(_isolate_req(site, 1e5))
    req = {"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]}
    try:
        assert first.handle(req)["ok"]
    finally:
        first.close()
    time.sleep(0.01)
    restarted = _dispatch_core(site, signer)
    try:
        assert restarted.handle(req)["reason"] == "signed_before_dispatch_start"
    finally:
        restarted.close()


def test_replay_margin_and_timeouts_validated_at_start(site, tmp_path):
    from agents.core.manifest import load_manifest
    from agents.core.signer import Signer
    text = site.path.read_text()
    bad = tmp_path / "skew.toml"
    bad.write_text(text.replace("max_clock_skew_s = 1.0", "max_clock_skew_s = 20.0"))
    with pytest.raises(ValueError, match="replay margin"):
        _dispatch_core(load_manifest(bad), Signer(site))
    slow = tmp_path / "timeout.toml"
    assert re.search(r"(?m)^client_timeout_s = ", text)
    slow.write_text(re.sub(r"(?m)^client_timeout_s = .*$", "client_timeout_s = 1.5", text))
    with pytest.raises(ValueError, match="client_timeout_s"):
        Signer(load_manifest(slow))


def test_published_key_written_atomically_and_parse_checked(tmp_path):
    from agents.core.dispatch import wait_for_pubkey
    from agents.core.signer import Signer, write_public_file
    from agents.core.manifest import load_manifest
    p = tmp_path / "signer.pub"
    p.write_text("not a key at all, but long enough to pass a size check ...................")
    with pytest.raises(TimeoutError, match="not parsable"):
        wait_for_pubkey(str(p), timeout_s=0.3)
    s = Signer(load_manifest("replay"))
    write_public_file(str(p), s.public_key_hex())
    assert wait_for_pubkey(str(p), timeout_s=1).public_bytes_raw().hex() == s.public_key_hex()
    import os
    assert oct(os.stat(p).st_mode & 0o777) == "0o644"


# --- hand-offs from the integration workstream -----------------------------------

def test_binding_not_applied_is_not_reported_ok(site):
    """A binding that returns applied:false (command-guard veto, failed
    state write) is answered as not executed, with its reason."""
    from agents.core.signer import Signer

    class Vetoing:
        name = "vetoing"

        def apply(self, node_id, action, envelope):
            return {"binding": self.name, "applied": False, "reason": "guard_veto: power flow"}
    signer = Signer(site)
    core = _dispatch_core(site, signer, binding=Vetoing())
    try:
        r = signer.handle(_isolate_req(site, 1e5))
        out = core.handle({"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]})
        assert out["ok"] is False and out["reason"] == "binding_not_applied"
        assert out["detail"] == "guard_veto: power flow" and core.counters["accepted"] == 0
        assert core.decisions[-1]["reason"] == "binding_not_applied"
    finally:
        core.close()


def test_opa_token_file_env_and_secret_volume_symlinks(tmp_path, monkeypatch):
    """DAAISA_OPA_TOKEN_FILE (the Kubernetes pods' name) is the read token;
    a secret-volume symlink inside its directory is accepted, one that
    leaves the directory is not."""
    import os
    from agents.core.governance import opa_session, opa_token
    monkeypatch.delenv("DAAISA_OPA_READ_TOKEN_FILE", raising=False)
    d = tmp_path / "opatoken"
    (d / "..data").mkdir(parents=True)
    real = d / "..data" / "query.token"
    real.write_text("tok-123\n")
    os.chmod(real, 0o400)
    (d / "query.token").symlink_to(Path("..data") / "query.token")
    monkeypatch.setenv("DAAISA_OPA_TOKEN_FILE", str(d / "query.token"))
    assert opa_token(None, "read") == "tok-123"
    assert opa_session(None, "read").headers["Authorization"] == "Bearer tok-123"
    outside = tmp_path / "elsewhere.token"
    outside.write_text("x")
    os.chmod(outside, 0o600)
    (d / "evil.token").symlink_to(outside)
    monkeypatch.setenv("DAAISA_OPA_TOKEN_FILE", str(d / "evil.token"))
    with pytest.raises(PermissionError, match="out of its directory"):
        opa_token(None, "read")
    os.chmod(real, 0o644)
    monkeypatch.setenv("DAAISA_OPA_TOKEN_FILE", str(d / "query.token"))
    with pytest.raises(PermissionError):
        opa_token(None, "read")


def test_approval_socket_is_owner_only_and_human_policy_answers_pending(tmp_path):
    import os
    import stat
    import tempfile
    import threading
    from agents.core.approvals import ApprovalAuthority, ScriptedOperator, request_approval, serve
    sock = str(Path(tempfile.mkdtemp(prefix="dsa-", dir="/tmp")) / "a.sock")
    stop, ready = threading.Event(), threading.Event()
    threading.Thread(target=serve, args=(ScriptedOperator(ApprovalAuthority()), sock, ready, stop),
                     daemon=True).start()
    assert ready.wait(5)
    assert stat.S_IMODE(os.stat(sock).st_mode) == 0o600
    out = request_approval(sock, incident_id="i", node_id="bus-634", plant_time_s=None)
    assert out["approved"] and out["pending"] is False
    stop.set()
    # the human authority behind the same serve(): pending until a person decides
    from agents.healing.operator import HumanOperator
    human = HumanOperator(ApprovalAuthority(), token_ttl_s=60)
    sock2 = str(Path(tempfile.mkdtemp(prefix="dsa-", dir="/tmp")) / "h.sock")
    stop2, ready2 = threading.Event(), threading.Event()
    threading.Thread(target=serve, args=(human, sock2, ready2, stop2), daemon=True).start()
    assert ready2.wait(5)
    first = request_approval(sock2, incident_id="i2", node_id="bus-634", plant_time_s=None)
    assert first["pending"] is True and first["approved"] is False and first["reason"] == "awaiting_operator"
    stop2.set()


# --- round 3: signer race, dispatch outcome reports, key reload, peers -----------

def test_concurrent_isolations_of_one_node_see_each_other(site):
    """Finding 4: guard state was read before the policy query and written
    after signing without a lock held across both, so concurrent requests
    for one node decided on the same snapshot (both non-repeats)."""
    import threading
    from agents.core.signer import Signer
    signer = Signer(site)
    barrier = threading.Barrier(6)
    out = []

    def go():
        barrier.wait()
        out.append(signer.handle(_isolate_req(site, 10_000.0)))
    threads = [threading.Thread(target=go) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    first = [r for r in out if r["decision"].get("recent_repeat") is False]
    assert len(first) == 1 and first[0]["envelope"] is not None
    assert all(r["decision"].get("recent_repeat") is True for r in out if r is not first[0])


def test_failed_dispatch_rolls_guard_back_and_keeps_approvals(site):
    """Finding 4: a binding that did not apply used to leave the signer's
    guard as if the isolation happened: the next attempt was a repeat and
    approvals given before it were invalidated. Dispatch now reports the
    outcome and the signer restores the node's previous values."""
    from agents.core.approvals import ApprovalAuthority
    from agents.core.signer import Signer

    class Vetoing:
        name = "vetoing"

        def apply(self, node_id, action, envelope):
            return {"binding": self.name, "applied": False, "reason": "guard_veto"}
    approver = ApprovalAuthority()
    signer = Signer(site, approval_public_key=approver.private_key.public_key())
    core = _dispatch_core(site, signer, binding=Vetoing(), report_fn=signer.handle)
    signer.report_keys = __import__("agents.core.approvals", fromlist=["x"]).ApprovalKeyWatcher(
        None, key=core.report_key.public_key())
    try:
        early = approver.issue("inc-w", "bus-634")
        time.sleep(0.01)
        r = signer.handle(_isolate_req(site, 2_000.0))
        assert r["decision"]["recent_repeat"] is False
        out = core.handle({"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]})
        assert out["reason"] == "binding_not_applied"
        assert signer.counters["rolled_back"] == 1
        assert "bus-634" not in signer._last_signed_isolate and "bus-634" not in signer._last_isolation_wall
        # the approval given before the isolation that never happened still stands
        ok = signer.handle(_reint_req(site, 2_000.0, early))
        assert ok["envelope"] is not None, ok["decision"]
        # and the retry is not a repeat
        assert signer.handle(_isolate_req(site, 2_001.0))["decision"]["recent_repeat"] is False
    finally:
        core.close()
    # an executed envelope settles; a rejected fresh one is reported and spent
    signer2 = Signer(site, approval_public_key=approver.private_key.public_key())
    good = _dispatch_core(site, signer2, report_fn=signer2.handle)
    signer2.report_keys = __import__("agents.core.approvals", fromlist=["x"]).ApprovalKeyWatcher(
        None, key=good.report_key.public_key())
    try:
        r = signer2.handle(_isolate_req(site, 50_000.0))
        assert good.handle({"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]})["ok"]
        deadline = time.time() + 3
        while time.time() < deadline and signer2.counters["executed_reported"] == 0:
            time.sleep(0.02)
        assert signer2.counters["executed_reported"] == 1 and not signer2._provisional
        token = approver.issue("inc-w", "bus-634")
        r = signer2.handle(_reint_req(site, 50_001.0, token))
        assert r["envelope"] is not None
        bad = dict(r["envelope"])
        env, sig = r["envelope"], r["signature"]
        # dispatch for a different policy version: build one signed by signer2
        mism = authority.build_envelope(decision_id=new_decision_id(), node_id="bus-634", action="isolate_node",
                                        verdict="allow", policy_version="f" * 64, manifest_hash=site.manifest_hash,
                                        approval_id=None, plant_time_s=1.0)
        msig = authority.sign(signer2.private_key, mism)
        assert good.handle({"op": "dispatch", "envelope": mism, "signature": msig})["reason"] == \
            "policy_version_mismatch"
        assert signer2.counters["not_executed_reported"] == 1
        # spent: a resend is rejected again but not reported a second time
        assert not good.handle({"op": "dispatch", "envelope": mism, "signature": msig})["ok"]
        assert signer2.counters["not_executed_reported"] == 1
        assert good.handle({"op": "dispatch", "envelope": env, "signature": sig})["ok"]
        del bad
    finally:
        good.close()


def test_report_must_be_signed_by_dispatch_and_name_this_signers_envelope(site):
    """Security review of finding 4: an unauthenticated "not executed"
    report could roll guard state back. Reports are signed with dispatch's
    report key; anything else is refused and moves nothing."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from agents.core.signer import Signer
    dispatch_key, forger_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    signer = Signer(site, dispatch_report_key=dispatch_key.public_key())
    r = signer.handle(_isolate_req(site, 1_000.0))
    env, sig = r["envelope"], r["signature"]
    # unsigned and forged reports: refused, guard unchanged
    unsigned = {"op": "dispatch_report", "envelope": env, "signature": sig, "executed": False, "reason": "x"}
    assert signer.handle(unsigned)["reason"] == "report_unauthenticated"
    forged = authority.make_report(forger_key, env, sig, executed=False, reason="binding_error")
    assert signer.handle(forged)["reason"] == "report_unauthenticated"
    tampered = dict(authority.make_report(dispatch_key, env, sig, executed=True, reason="executed"), executed=False)
    assert signer.handle(tampered)["reason"] == "report_unauthenticated"
    assert signer._last_signed_isolate["bus-634"] == 1_000.0 and signer.counters["rolled_back"] == 0
    # an envelope another signer signed
    other = Signer(site).handle(_isolate_req(site, 1_000.0))
    assert signer.handle(authority.make_report(dispatch_key, other["envelope"], other["signature"],
                                               executed=False, reason="x"))["reason"] == "report_not_for_this_signer"
    # a signer with no dispatch report key accepts no report at all
    lone = Signer(site)
    r0 = lone.handle(_isolate_req(site, 1_000.0))
    assert lone.handle(authority.make_report(dispatch_key, r0["envelope"], r0["signature"], executed=False,
                                             reason="x"))["reason"] == "report_unauthenticated"
    # a valid report rolls back only its own decision
    r2 = signer.handle(_isolate_req(site, 1_000.0, node_id="load-671"))
    valid = authority.make_report(dispatch_key, r2["envelope"], r2["signature"], executed=False,
                                  reason="binding_error")
    assert signer.handle(valid)["restored"]
    assert "load-671" not in signer._last_signed_isolate and signer._last_signed_isolate["bus-634"] == 1_000.0
    assert signer.handle(valid)["settled"] is False                 # once only


def test_ungoverned_reintegration_needs_approval_at_dispatch(site):
    """Finding 8: the approval check applied only to an "allow" verdict."""
    from agents.core.signer import Signer
    ungoverned = Signer(site, ungoverned=True)
    strict = _dispatch_core(site, ungoverned, accept_ungoverned=True)
    lenient = _dispatch_core(site, ungoverned, accept_ungoverned=True, accept_unapproved_reintegration=True)
    r = ungoverned.handle({"op": "authorize", "decision_id": new_decision_id(), "node_id": "bus-634",
                           "action": "reintegrate_node", "threat_confidence": 0.0, "incident_id": "inc",
                           "calibration_hash": site.calibration_hash, "plant_time_s": 1e5})
    assert r["envelope"]["verdict"] == "ungoverned" and r["envelope"]["approval_checked"] is False
    try:
        req = {"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]}
        assert strict.handle(req)["reason"] == "reintegration_without_approval"
        assert lenient.handle(req)["ok"]
    finally:
        strict.close()
        lenient.close()


def test_approval_key_reloads_on_change_with_the_same_checks(site, tmp_path):
    """Finding 10: the signer read the approval key once at start."""
    import os
    from agents.core import approvals
    from agents.core.signer import Signer
    p = tmp_path / "approval.pub"
    watcher = approvals.ApprovalKeyWatcher(str(p))
    assert watcher.current() is None and "absent" in watcher.problem
    signer = Signer(site, approval_public_key=watcher)
    first = approvals.ApprovalAuthority()
    first.write_public_key(str(p))
    assert signer.approval_public_key.public_bytes_raw().hex() == first.public_key_hex()
    assert signer.handle(_isolate_req(site, 1_000.0))["envelope"] is not None
    time.sleep(0.01)
    second = approvals.ApprovalAuthority()          # the authority restarted with a new key
    second.write_public_key(str(p))
    r = signer.handle(_reint_req(site, 1_001.0, second.issue("inc-w", "bus-634")))
    assert r["envelope"] is not None, r["decision"]
    assert watcher.reloads == 1
    # an unsafe replacement leaves no key: reintegration refused, not the old key kept
    os.chmod(p, 0o666)
    os.utime(p, None)
    r = signer.handle(_reint_req(site, 1_002.0, second.issue("inc-w", "bus-634")))
    assert r["decision"]["reason"] == "approval_key_unusable"
    os.chmod(p, 0o644)
    p.unlink()
    p.symlink_to(tmp_path / "elsewhere.pub")
    (tmp_path / "elsewhere.pub").write_text(second.public_key_hex())
    assert watcher.current() is None and "symlink" in watcher.problem


def test_approval_public_key_refuses_symlink_without_following(tmp_path):
    from agents.core import approvals
    a = approvals.ApprovalAuthority()
    target = tmp_path / "real.pub"
    a.write_public_key(str(target))
    link = tmp_path / "link.pub"
    link.symlink_to(target)
    with pytest.raises(PermissionError, match="symlink"):
        approvals.load_public_key(str(link))


def test_peer_uid_and_policy(site, tmp_path):
    """Finding 9: only declared uids may connect to the signer and dispatch
    sockets, and only dispatch uids may report outcomes."""
    import os
    import socket as _socket
    import tempfile
    import threading
    from agents.core.signer import Signer, serve
    a, b = _socket.socketpair(_socket.AF_UNIX, _socket.SOCK_STREAM)
    got = authority.peer_uid(a)
    assert got in (os.getuid(), None)
    if got is None:
        pytest.skip("peer uid not available on this platform")
    a.close()
    b.close()
    me = os.getuid()
    agent_only = _variant(site, tmp_path, "peers", authority=[f"agent_uids = [{me}]", f"dispatch_uids = [{me + 1}]"])
    pol = authority.PeerPolicy(agent_only, "signer")
    assert pol.enforced and pol.op_allowed(me, "authorize") and not pol.op_allowed(me, "dispatch_report")
    assert not pol.connection_allowed(me + 2)
    assert authority.PeerPolicy(site, "signer").warning                    # undeclared: no check, said so
    # over a real socket: an undeclared peer uid is cut off, a forbidden op refused
    signer = Signer(agent_only)
    sock = str(Path(tempfile.mkdtemp(prefix="dsa-", dir="/tmp")) / "s.sock")
    stop, ready = threading.Event(), threading.Event()
    threading.Thread(target=serve, args=(signer, sock, ready, stop), daemon=True).start()
    assert ready.wait(5)
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        r = authority.report_outcome(sock, authority.make_report(Ed25519PrivateKey.generate(), {"cycle_id": "x"},
                                                                 "00", executed=False, reason="forged"))
        assert r["decision"]["reason"] == "peer_not_permitted"
        stranger = _variant(site, tmp_path, "strangers", authority=[f"agent_uids = [{me + 1}]"])
        s2 = Signer(stranger)
        sock2 = str(Path(tempfile.mkdtemp(prefix="dsa-", dir="/tmp")) / "s.sock")
        r2 = threading.Event()
        threading.Thread(target=serve, args=(s2, sock2, r2, stop), daemon=True).start()
        assert r2.wait(5)
        with pytest.raises(authority.AuthorityUnavailable):
            _authorize(type("H", (), {"signer_socket": sock2}), site, timeout_s=2.0)
    finally:
        stop.set()


# --- round-4 review: fail-closed authorization ----------------------------------

def test_unreadable_peer_uid_is_refused_when_uids_are_declared(site, tmp_path):
    """A peer whose uid cannot be read used to pass the uid check on a site
    that declares uids. Now it is refused; undeclared sites are unchanged."""
    import os
    me = os.getuid()
    declared = _variant(site, tmp_path, "peers-none", authority=[f"agent_uids = [{me}]"])
    pol = authority.PeerPolicy(declared, "signer")
    assert pol.enforced
    assert not pol.connection_allowed(None) and not pol.op_allowed(None, "authorize")
    assert pol.op_allowed(me, "authorize")
    open_pol = authority.PeerPolicy(site, "signer")
    assert not open_pol.enforced and open_pol.connection_allowed(None) and open_pol.op_allowed(None, "authorize")


def test_malformed_replies_never_read_as_success():
    """dispatch(): only "ok": true is success; a reply that is not a dispatch
    answer is an unknown outcome. authorize(): a reply that is not a decision
    is "signer unavailable" (escalate), and an envelope rides only with a
    signed verdict it carries itself."""
    chk = authority._checked_dispatch_reply
    assert chk({"ok": True, "reason": "executed"})["ok"] is True
    for bad in ([1], "ok", None, {"ok": "true"}, {"ok": 1}, {"reason": "executed"}):
        out = chk(bad)
        assert out["ok"] is False and out["outcome_unknown"] is True, bad
    assert chk({"ok": False, "reason": "bad_signature"}) == {"ok": False, "reason": "bad_signature"}
    dec = authority._checked_decision
    for bad in (None, [], {"decision": "allow"}, {"decision": {}}, {"decision": {"verdict": 1}}):
        with pytest.raises(authority.AuthorityUnavailable):
            dec(bad)
    env = {"verdict": "allow", "node_id": "n"}
    assert dec({"decision": {"verdict": "allow"}, "envelope": env, "signature": "ab"})["envelope"] == env
    for reply in ({"decision": {"verdict": "escalate"}, "envelope": env, "signature": "ab"},
                  {"decision": {"verdict": "maybe"}, "envelope": dict(env, verdict="maybe"), "signature": "ab"},
                  {"decision": {"verdict": "allow"}, "envelope": dict(env, verdict="deny"), "signature": "ab"},
                  {"decision": {"verdict": "allow"}, "envelope": env, "signature": None}):
        out = dec(reply)
        assert out["envelope"] is None and out["signature"] is None


def test_dispatch_race_restoration_signed_before_isolation_is_refused(auth, site):
    """The dispatcher race (open on dsn-core-r15, closed by dispatch check 9):
    a restoration the signer authorized before a later isolation reached the
    dispatcher after that isolation had executed and reopened the actuator.
    Now the dispatcher refuses it, says so to the signer, and the node stays
    isolated."""
    token = auth.approvals.issue("inc-r", "bus-634")
    rint = _authorize(auth, site, action="reintegrate_node", conf=0.0, incident_id="inc-r",
                      approval_token=token, t=10_000.0)
    assert rint["envelope"] is not None and rint["envelope"]["action"] == "reintegrate_node"
    # a later isolation of the same node executes at the dispatcher
    iso = _authorize(auth, site, action="isolate_node", conf=0.99, t=10_001.0)
    assert authority.dispatch(auth.dispatch_socket, iso["envelope"], iso["signature"])["ok"]
    assert auth.dispatch.binding.applied[-1]["action"] == "isolate_node"
    # the restoration signed before the isolation arrives within the 5 s
    # envelope-age window and is refused
    out = authority.dispatch(auth.dispatch_socket, rint["envelope"], rint["signature"])
    assert out == {"ok": False, "reason": "superseded_by_isolation"}, out
    assert auth.dispatch.binding.applied[-1]["action"] == "isolate_node"
    assert auth.dispatch.rejections.get("superseded_by_isolation") == 1
    # spent: a resend is a replay
    assert authority.dispatch(auth.dispatch_socket, rint["envelope"], rint["signature"])["reason"] == "replay"


def test_restoration_signed_after_isolation_executes(auth, site):
    """Check 9 compares signing times: a restoration authorized after the
    isolation it undoes executes as before."""
    iso = _authorize(auth, site, action="isolate_node", conf=0.99, t=10_000.0)
    assert authority.dispatch(auth.dispatch_socket, iso["envelope"], iso["signature"])["ok"]
    token = auth.approvals.issue("inc-a", "bus-634")
    rint = _authorize(auth, site, action="reintegrate_node", conf=0.0, incident_id="inc-a",
                      approval_token=token, t=10_900.0)
    assert rint["envelope"] is not None, rint["decision"]
    assert authority.dispatch(auth.dispatch_socket, rint["envelope"], rint["signature"])["ok"]
    assert auth.dispatch.binding.applied[-1]["action"] == "reintegrate_node"


def _ungoverned_pair(site, binding):
    from agents.core.signer import Signer
    signer = Signer(site, ungoverned=True, approval_check=False)
    core = _dispatch_core(site, signer, binding=binding, accept_ungoverned=True,
                          accept_unapproved_reintegration=True, report_fn=lambda m: {"ok": True})

    def sign(action, node="bus-634"):
        return signer.handle({"op": "authorize", "decision_id": new_decision_id(), "node_id": node,
                              "action": action, "threat_confidence": 0.99 if action == "isolate_node" else 0.0,
                              "plant_time_s": None, "detector_id": "zscore", "model_hash": None,
                              "calibration_hash": site.calibration_hash})

    def send(r):
        return core.handle({"op": "dispatch", "envelope": r["envelope"], "signature": r["signature"]})
    return core, sign, send


class _SlowGuardBinding:
    """A binding whose reintegration spends 0.3 s before its write lock (as
    the relay's command guard does) and runs dispatch's precheck under it."""
    name = "slow-guard"

    def __init__(self):
        import threading as th
        self.applied, self.entered, self._lock = [], th.Event(), th.Lock()

    def apply(self, node_id, action, envelope, precheck=None):
        if action == "reintegrate_node":
            self.entered.set()
            time.sleep(0.3)
        with self._lock:
            if precheck is not None and not precheck():
                return {"binding": self.name, "applied": False, "reason": "superseded_by_isolation"}
            self.applied.append(action)
        return {"binding": self.name, "applied": True}


def test_isolation_during_restoration_binding_call_wins_without_waiting(site):
    """Check 9 never makes an isolation wait for a reintegration: an
    isolation that arrives during the reintegration's binding call executes
    at once, and the binding's final check under its write lock then refuses
    the reintegration, so the target is never restored."""
    import threading as th
    binding = _SlowGuardBinding()
    core, sign, send = _ungoverned_pair(site, binding)
    try:
        rint, iso = sign("reintegrate_node"), sign("isolate_node")
        assert rint["envelope"] and iso["envelope"]
        res = {}
        t1 = th.Thread(target=lambda: res.setdefault("r", send(rint)))
        t1.start()
        assert binding.entered.wait(2.0)
        t0 = time.monotonic()
        res["i"] = send(iso)
        assert time.monotonic() - t0 < 0.15          # did not wait for the 0.3 s guard step
        t1.join(2.0)
        assert res["i"]["ok"]
        assert res["r"]["ok"] is False and res["r"]["reason"] == "superseded_by_isolation"
        assert binding.applied == ["isolate_node"]
    finally:
        core.close()


def test_binding_without_precheck_serializes_per_target(site):
    """A binding whose apply takes no precheck: both actions take a
    per-target lock, so an isolation arriving during a reintegration's
    binding call executes after it and the target ends isolated."""
    import threading as th

    class Plain:
        name = "plain"

        def __init__(self):
            self.applied, self.entered = [], th.Event()

        def apply(self, node_id, action, envelope):
            if action == "reintegrate_node":
                self.entered.set()
                time.sleep(0.3)
            self.applied.append(action)
            return {"binding": self.name, "applied": True}

    binding = Plain()
    core, sign, send = _ungoverned_pair(site, binding)
    try:
        rint, iso = sign("reintegrate_node"), sign("isolate_node")
        res = {}
        t1 = th.Thread(target=lambda: res.setdefault("r", send(rint)))
        t1.start()
        assert binding.entered.wait(2.0)
        res["i"] = send(iso)
        t1.join(2.0)
        assert res["r"]["ok"] and res["i"]["ok"]
        assert binding.applied == ["reintegrate_node", "isolate_node"]
    finally:
        core.close()


def test_isolation_supersedes_by_actuation_target(site):
    """Check 9 keys on the binding's actuation target: an isolation sent
    under one node id refuses a reintegration signed earlier under another
    node id that drives the same switch."""
    class Shared:
        name = "shared"

        def __init__(self):
            self.applied = []

        def target_key(self, node_id):
            return "switch-1" if node_id in ("bus-634", "bus-633") else node_id

        def apply(self, node_id, action, envelope):
            self.applied.append((node_id, action))
            return {"binding": self.name, "applied": True}

    binding = Shared()
    core, sign, send = _ungoverned_pair(site, binding)
    try:
        rint = sign("reintegrate_node", "bus-634")
        iso = sign("isolate_node", "bus-633")
        assert rint["envelope"] and iso["envelope"]
        assert send(iso)["ok"]
        assert send(rint) == {"ok": False, "reason": "superseded_by_isolation"}
        assert binding.applied == [("bus-633", "isolate_node")]
    finally:
        core.close()
