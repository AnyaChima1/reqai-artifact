"""Kubernetes site (PLAN.md WS14, round 3 review fixes).

The pod spec keeps secrets to the containers that need them and gives each
writer its own volume; the dispatch binding's commanded state survives a
restart; the plant simulator never reads a missing acknowledgement as a
release once a command was seen; the agent entrypoint refuses a different
manifest and resumes every non-terminal incident.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

kopf = pytest.importorskip("kopf")

from deploy.k8s import ack_binding, agent_entry, plant_sim, site_operator  # noqa: E402

NAME = "t1"


@pytest.fixture
def pod():
    return site_operator.pod_spec(NAME, {"site": "cosim-ieee13", "scenario": {}}, "hash", "00" * 32, "ab" * 32)


def _containers(pod):
    return {c["name"]: c for c in pod["spec"]["containers"]}


def _mounts(c):
    return {m["mountPath"]: m for m in c.get("volumeMounts", [])}


def test_no_secret_literal_in_any_env(pod):
    secrets, _, _ = site_operator.site_secrets(NAME)
    values = [v for s in secrets for v in s["stringData"].values()]
    blob = json.dumps(pod)
    assert "daaisa-k8s" not in blob
    for v in values:
        if v.startswith("{"):
            continue
        assert v not in blob
    for c in pod["spec"]["containers"] + pod["spec"]["initContainers"]:
        for e in c.get("env", []):
            if e["name"] == "POSTGRES_PASSWORD":
                assert "value" not in e and e["valueFrom"]["secretKeyRef"]["name"] == f"{NAME}-postgres"


def test_postgres_password_only_in_agent_and_postgres(pod):
    have = {n for n, c in _containers(pod).items()
            if any(e["name"] == "POSTGRES_PASSWORD" for e in c.get("env", []))}
    assert have == {"agent", "postgres"}


def test_tokens_mounted_only_where_needed(pod):
    by_volume = {}
    for n, c in _containers(pod).items():
        for m in c.get("volumeMounts", []):
            by_volume.setdefault(m["name"], set()).add(n)
    assert by_volume["opawriter"] == {"policy-sync"}          # the writer token: the policy installer only
    assert by_volume["opatokens"] == {"opa"}
    assert by_volume["opareader"] == {"agent", "signer", "dispatch"}
    assert by_volume["signerkey"] == {"signer"}
    assert by_volume["signerstate"] == {"signer"}
    assert by_volume["ledgerpolicy"] == {"dispatch"}
    assert by_volume["policyauthority"] == {"dispatch"}
    for n in ("agent", "signer", "dispatch"):
        c = _containers(pod)[n]
        env = {e["name"]: e.get("value") for e in c["env"]}
        # a private 0600 copy under the container's own HOME, never the group-readable Secret file
        assert env["DAAISA_OPA_TOKEN_FILE"] == "/home/svc/.daaisa-opa/reader.token"
        assert "install -m 600 /opatoken/reader.token /home/svc/.daaisa-opa/reader.token" in c["command"][-1]
        assert "DAAISA_OPA_WRITE_TOKEN_FILE" not in env
    sync = _containers(pod)["policy-sync"]
    env = {e["name"]: e.get("value") for e in sync["env"]}
    assert env["DAAISA_OPA_WRITE_TOKEN_FILE"] == "/home/svc/.daaisa-opa/writer.token"
    assert env["DAAISA_POLICY_AUTHORITY_PUBKEY"] == "ab" * 32
    assert "DAAISA_LEDGER_WRITER_KEY_POLICY" not in env and "DAAISA_OPA_TOKEN_FILE" not in env
    assert all(m["readOnly"] for c in _containers(pod).values() for m in c.get("volumeMounts", [])
               if m["name"].startswith("opa") or m["name"] in ("signerkey", "ledgerpolicy", "policyauthority"))


def test_each_writer_has_its_own_volume(pod):
    cs = _containers(pod)
    writers = {"appr": "approvals", "signer": "signer", "dispatch": "dispatch", "ack": "dispatch",
               "plant": "plant", "rundir": "agent"}
    for vol, writer in writers.items():
        for n, c in cs.items():
            for m in c.get("volumeMounts", []):
                if m["name"] == vol and n != writer:
                    assert m.get("readOnly"), f"{n} mounts {vol} writable; only {writer} may write it"
    agent = _mounts(cs["agent"])
    for path in ("/appr", "/signer", "/dispatch", "/ack", "/plant"):
        assert agent[path]["readOnly"], path
    assert "readOnly" not in agent["/rundir"]
    env = {e["name"]: e.get("value") for e in cs["agent"]["env"]}
    assert env["DAAISA_SIGNER_SOCKET"].startswith("/signer/")
    assert env["DAAISA_DISPATCH_SOCKET"].startswith("/dispatch/")
    assert env["DAAISA_APPROVAL_SOCKET"].startswith("/appr/")
    assert "/ack/commands.applied.json" in cs["dispatch"]["command"][-1] or "--ack-dir /ack" in cs["dispatch"]["command"][-1]
    assert "--ack-file /ack/commands.applied.json" in cs["plant"]["command"][-1]
    links = pod["spec"]["initContainers"][0]["command"][-1]
    for target in ("/plant/observer.json", "/plant/observer.complete.json", "/ack/commands.applied.json"):
        assert target in links


def test_opa_runs_authenticated_with_the_system_authz(pod):
    opa = _containers(pod)["opa"]
    assert opa["args"][:2] == ["run", "--server"]
    assert "--authentication=token" in opa["args"] and "--authorization=basic" in opa["args"]
    assert {"/policies/policy.rego", "/policies/authz.rego", "daaisa_opa_tokens:/tokens/tokens.json"} <= set(opa["args"])
    assert site_operator.authz_policy() == (ROOT / "governance/system/authz.rego").read_text()


def test_opa_boots_with_the_images_policy_the_one_dispatch_registers(pod):
    """One policy source: the init container copies the image's
    policy.rego (policy_hub.repo_policy_text, what dispatch signs and
    registers); no ConfigMap carries the operator host's copy."""
    init = pod["spec"]["initContainers"][0]
    assert "install -m 644 /repo/governance/policies/policy.rego /policies/policy.rego" in init["command"][-1]
    assert "install -m 644 /repo/governance/system/authz.rego /policies/authz.rego" in init["command"][-1]
    assert {m["name"] for m in init["volumeMounts"]} >= {"policies"}
    for c in pod["spec"]["containers"]:
        for m in c.get("volumeMounts", []):
            if m["name"] == "policies":
                assert c["name"] == "opa" and m["readOnly"]
    for v in pod["spec"]["volumes"]:
        items = (v.get("configMap") or {}).get("items", [])
        assert not any(i["key"] in ("policy.rego", "authz.rego") for i in items)
    import inspect
    assert "policies/policy.rego\").read_text()" not in inspect.getsource(site_operator.create)


def test_policy_sync_sidecar_is_wired(pod):
    sync = _containers(pod)["policy-sync"]
    cmd = sync["command"][-1]
    assert "-m agents.core.policy_hub serve --site /home/svc/site.toml" in cmd
    assert "policy_bootstrap = false" in cmd                 # verifies bundles, never signs or registers
    assert "install -m 600 /opawriter/writer.token" in cmd
    assert cmd.startswith(site_operator._wait("/dispatch/dispatch.sock"))
    peers = site_operator.pod_spec(NAME, {"policyPeers": ["http://a:8282", "http://b:8282"]}, "h", "00" * 32, "ab" * 32)
    assert "--peers http://a:8282,http://b:8282" in _containers(peers)["policy-sync"]["command"][-1]


def test_every_container_is_non_root_unprivileged_read_only(pod):
    spec = pod["spec"]
    assert spec["securityContext"]["runAsNonRoot"] is True and spec["securityContext"]["fsGroup"] == site_operator.POD_GID
    assert spec["automountServiceAccountToken"] is False
    uids = {}
    for c in spec["containers"] + spec["initContainers"]:
        sc = c["securityContext"]
        assert sc["runAsNonRoot"] is True and sc["runAsUser"] != 0, c["name"]
        assert sc["allowPrivilegeEscalation"] is False and sc["capabilities"] == {"drop": ["ALL"]}, c["name"]
        assert sc["readOnlyRootFilesystem"] is True, c["name"]
        uids[c["name"]] = sc["runAsUser"]
    assert len(set(uids.values())) == len(uids)                # a distinct uid per container
    blob = json.dumps(pod)
    assert "/root/" not in blob


def test_secret_files_are_copied_private_before_use(pod):
    """Secret volumes are group-readable (0440, group fsGroup) so a non-root
    consumer can read them; the readers refuse group bits, so each consumer
    installs a 0600 copy under its own HOME and points the service there."""
    for v in pod["spec"]["volumes"]:
        if "secret" in v and v["name"] != "opatokens":
            assert v["secret"]["defaultMode"] == 0o440, v["name"]
    cs = _containers(pod)
    assert "install -m 600 /signerkey/identity.key /home/svc/.daaisa-signer/identity.key" in cs["signer"]["command"][-1]
    assert "--identity-key /home/svc/.daaisa-signer/identity.key" in cs["signer"]["command"][-1]
    d = cs["dispatch"]["command"][-1]
    assert "install -m 600 /policyauthority/policy_authority.key /home/svc/.daaisa/run/policy_authority.key" in d
    assert "install -m 600 /ledgerkey/policy.key /home/svc/.daaisa-ledger/policy.key" in d


def test_postgres_listens_on_loopback_only(pod):
    pg = _containers(pod)["postgres"]
    assert pg["args"] == ["postgres", "-c", "listen_addresses=127.0.0.1"]
    assert {e["name"]: e.get("value") for e in pg["env"]}["PGDATA"].startswith("/var/lib/postgresql/data/")
    assert pg["securityContext"]["runAsUser"] == 70


def test_pod_runs_an_authorized_ledger_for_dispatch(pod):
    cs = _containers(pod)
    led = cs["ledger"]
    assert led["image"] == site_operator.LEDGER_IMAGE and "--proxy_app=daaisa" in led["command"][-1]
    assert {m["mountPath"] for m in led["volumeMounts"]} == {"/cometbft", "/etc/daaisa"}
    env = {e["name"]: e.get("value") for e in cs["dispatch"]["env"]}
    assert env["DAAISA_POLICY_LEDGER_RPC"] == site_operator.LEDGER_RPC
    assert env["DAAISA_LEDGER_WRITER_KEY_POLICY"] == "/home/svc/.daaisa-ledger/policy.key"
    assert "install -m 600 /ledgerkey/policy.key" in cs["dispatch"]["command"][-1]
    assert "DAAISA_LEDGER_WRITER_KEY_POLICY" not in json.dumps(cs["agent"]) + json.dumps(cs["signer"])


def test_pod_pins_the_ledger_chain_id_everywhere():
    """Smoke on the working tree (post-r10): ledger readers verify against a
    pinned chain id, and the in-pod ledger's `cometbft init` chain id was
    random, so the signer and dispatch accepted no policy version and every
    isolation escalated (policy_version_not_accepted). The operator fixes the
    id in the genesis and gives it to every daaisa container; the signer
    reads the accepted set with the policy authority's key and the in-pod
    ledger, as dispatch does."""
    pod = site_operator.pod_spec(NAME, {"site": "cosim-ieee13", "scenario": {}}, "hash", "00" * 32, "ab" * 32,
                                 "cd" * 32)
    cs = _containers(pod)
    chain = site_operator.ledger_chain_id(NAME)
    cmd = cs["ledger"]["command"][-1]
    assert "cometbft init" in cmd and f"sed -i 's/\"chain_id\": *\"[^\"]*\"/\"chain_id\": \"{chain}\"/'" in cmd
    for n in ("signer", "dispatch", "agent", "policy-sync", "approvals", "plant"):
        env = {e["name"]: e.get("value") for e in cs[n]["env"]}
        assert env["DAAISA_LEDGER_CHAIN_ID"] == chain, n
    signer = {e["name"]: e.get("value") for e in cs["signer"]["env"]}
    assert signer["DAAISA_POLICY_AUTHORITY_PUBKEY"] == "ab" * 32
    assert signer["DAAISA_POLICY_LEDGER_RPC"] == site_operator.LEDGER_RPC
    # the sed expression (a basic regular expression; the same in Python here)
    # rewrites cometbft's generated genesis to valid JSON with the pinned id
    import re
    generated = json.dumps({"genesis_time": "t", "chain_id": "test-chain-AbC123", "initial_height": "1"}, indent=2)
    edited = re.sub(r'"chain_id": *"[^"]*"', f'"chain_id": "{chain}"', generated)
    assert json.loads(edited)["chain_id"] == chain


def test_e14_contract_kept(pod):
    """E14 kills agent/signer/dispatch/opa by name, reads /rundir through the
    approvals container, and relies on restartPolicy OnFailure."""
    cs = _containers(pod)
    assert {"agent", "signer", "dispatch", "opa", "approvals", "postgres", "plant"} <= set(cs)
    assert pod["spec"]["restartPolicy"] == "OnFailure"
    appr = _mounts(cs["approvals"])
    assert {"/rundir", "/plant", "/ack"} <= set(appr)


def test_site_secrets_hold_hashes_for_opa_and_the_ledger_allowlist():
    import hashlib

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    secrets, pub, allowlist = site_operator.site_secrets(NAME)
    by = {s["metadata"]["name"]: s["stringData"] for s in secrets}
    r = by[f"{NAME}-opa-reader"]["reader.token"]
    w = by[f"{NAME}-opa-writer"]["writer.token"]
    hashes = json.loads(by[f"{NAME}-opa-tokens"]["tokens.json"])
    assert hashes == {"reader": hashlib.sha256(r.encode()).hexdigest(), "writer": hashlib.sha256(w.encode()).hexdigest()}
    assert r not in by[f"{NAME}-opa-tokens"]["tokens.json"]
    assert len(pub) == 64 and len(by[f"{NAME}-postgres"]["password"]) >= 32
    # the genesis allowlist names exactly this site's policy writer key
    seed = by[f"{NAME}-ledger-policy"]["policy.key"]
    want = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed)).public_key().public_bytes_raw().hex()
    assert [w_["pubkey"] for w_ in allowlist["writers"]] == [want]
    assert seed not in json.dumps(allowlist)
    authority = by[f"{NAME}-policy-authority"]["policy_authority.key"]
    assert site_operator.policy_authority_pubkey(secrets, NAME) == \
        Ed25519PrivateKey.from_private_bytes(bytes.fromhex(authority)).public_key().public_bytes_raw().hex()
    s2, _, _ = site_operator.site_secrets(NAME)
    assert {x["metadata"]["name"]: x["stringData"] for x in s2}[f"{NAME}-postgres"] != by[f"{NAME}-postgres"]


# --- dispatch binding: commanded state is durable ---------------------------------

def _nodes():
    from agents.response.mechanize import mechanize_isolate
    out = []
    for n in ("regulator-reg1", "load-671", "bus-634"):
        if mechanize_isolate(n).target_topic:
            out.append(n)
    return out


def test_ack_binding_restart_keeps_other_topics(tmp_path):
    nodes = _nodes()
    assert len(nodes) >= 2
    b = ack_binding.AckFileBinding(ack_dir=tmp_path, observer_file=tmp_path / "observer.json")
    assert b.apply(nodes[0], "isolate_node", {"decision_id": "d1"})["applied"]
    assert b.apply(nodes[1], "isolate_node", {"decision_id": "d2"})["applied"]
    # restart: a fresh binding must start from the persisted state, not {}
    b2 = ack_binding.AckFileBinding(ack_dir=tmp_path)
    from agents.response.mechanize import mechanize_isolate
    m0, m1 = mechanize_isolate(nodes[0]), mechanize_isolate(nodes[1])
    assert b2.commands[m0.target_topic]["value"] == m0.isolating_value
    b2.apply(nodes[1], "reintegrate_node", {"decision_id": "d3"})
    doc = json.loads((tmp_path / "commands.applied.json").read_text())
    assert doc["commands"][m0.target_topic]["value"] == m0.isolating_value     # still isolated
    assert doc["commands"][m1.target_topic]["value"] == m1.baseline_value


def test_ack_binding_refuses_corrupt_state(tmp_path):
    (tmp_path / "commands.applied.json").write_text("{not json")
    with pytest.raises(ack_binding.AckStateCorrupt):
        ack_binding.AckFileBinding(ack_dir=tmp_path)
    (tmp_path / "commands.applied.json").write_text(json.dumps({"commands": {"t": 1}}))
    with pytest.raises(ack_binding.AckStateCorrupt):
        ack_binding.AckFileBinding(ack_dir=tmp_path)


def test_ack_binding_reports_failed_write_not_applied(tmp_path):
    b = ack_binding.AckFileBinding(ack_dir=tmp_path / "missing-dir")
    out = b.apply(_nodes()[0], "isolate_node", {"decision_id": "d"})
    assert out["applied"] is False and out["reason"].startswith("ack_persist_failed")
    assert b.commands == {}


# --- plant simulator: never released by default ------------------------------------

def test_plant_sim_keeps_last_command_when_ack_unreadable(tmp_path):
    ack = tmp_path / "commands.applied.json"
    assert plant_sim.commanded(ack, None) is None                     # nothing ever commanded
    ack.write_text(json.dumps({"commands": {plant_sim.REG_TOPIC: {"value": 1.0}}}))
    assert plant_sim.commanded(ack, None) == 1.0
    ack.unlink()
    assert plant_sim.commanded(ack, 1.0) == 1.0                       # missing file: keep isolated
    ack.write_text("{garbage")
    assert plant_sim.commanded(ack, 1.0) == 1.0
    ack.write_text(json.dumps({"commands": {}}))
    assert plant_sim.commanded(ack, 1.0) == 1.0                       # topic absent: keep isolated
    ack.write_text(json.dumps({"commands": {plant_sim.REG_TOPIC: {"value": 0.0}}}))
    assert plant_sim.commanded(ack, 1.0) == 0.0                       # an explicit release


def test_plant_sim_restart_continues_history(tmp_path):
    ack = tmp_path / "ack.json"
    ack.write_text(json.dumps({"commands": {plant_sim.REG_TOPIC: {"value": 1.0}}}))
    args = [sys.executable, str(ROOT / "deploy/k8s/plant_sim.py"), "--run-dir", str(tmp_path), "--ack-file",
            str(ack), "--real-seconds-per-step", "0", "--horizon-s", "2700"]
    subprocess.run(args, check=True, timeout=30)
    rows = json.loads((tmp_path / "observer.json").read_text())
    assert [r["sim_time_s"] for r in rows] == [900.0, 1800.0, 2700.0]
    (tmp_path / "observer.complete.json").unlink()
    ack.unlink()                                                      # restarted with the ack gone
    subprocess.run(args[:-1] + ["4500"], check=True, timeout=30)
    rows = json.loads((tmp_path / "observer.json").read_text())
    assert [r["sim_time_s"] for r in rows] == [900.0, 1800.0, 2700.0, 3600.0, 4500.0]
    assert [r["sequence"] for r in rows] == list(range(5))
    assert rows[-1]["isolation_commanded"] is True


# --- agent entrypoint ---------------------------------------------------------------

@pytest.mark.parametrize("doc,resume", [
    (None, False), ({}, False), ({"status": "restored"}, False), ({"status": "closed"}, False),
    ({"status": "isolated", "terminal": True}, False), ({"status": "isolation_requested"}, True),
    ({"status": "isolation_intent"}, True), ({"status": "isolated"}, True),
    ({"status": "restoration_requested"}, True), ({"status": "escalated"}, True), ("garbage", True)])
def test_agent_entry_resume_decision(tmp_path, doc, resume):
    inc = tmp_path / "incident.json"
    if doc == "garbage":
        inc.write_text("{not json")
    elif doc is not None:
        inc.write_text(json.dumps(doc))
    assert agent_entry.should_resume(inc) is resume


def test_agent_entry_refuses_other_manifest(tmp_path, monkeypatch):
    monkeypatch.setenv("DAAISA_RUN_DIR", str(tmp_path))
    monkeypatch.setenv("DAAISA_SITE", "replay")
    monkeypatch.setenv("DAAISA_MANIFEST_HASH", "not-the-hash")
    monkeypatch.setattr(agent_entry, "_apply_schema", lambda: pytest.fail("schema applied before the hash check"))
    assert agent_entry.main() == 3
    entry = json.loads((tmp_path / "restarts.jsonl").read_text().splitlines()[-1])
    assert entry["refused"] == "manifest_hash_mismatch" and entry["pid"] == os.getpid()


def test_agent_entry_execs_resume_for_open_incident(tmp_path, monkeypatch):
    from agents.core.manifest import load_manifest
    monkeypatch.setenv("DAAISA_RUN_DIR", str(tmp_path))
    monkeypatch.setenv("DAAISA_SITE", "replay")
    monkeypatch.setenv("DAAISA_MANIFEST_HASH", load_manifest("replay").manifest_hash)
    (tmp_path / "incident.json").write_text(json.dumps({"status": "restoration_requested"}))
    monkeypatch.setattr(agent_entry, "_apply_schema", lambda: None)
    called = {}
    monkeypatch.setattr(agent_entry.os, "execv", lambda exe, argv: called.update(argv=argv))
    agent_entry.main()
    assert "--resume" in called["argv"] and "agents.healing.plant_session" in called["argv"]
    assert json.loads((tmp_path / "restarts.jsonl").read_text())["resume"] is True


# --- isolation point: command-path evidence in the pod ------------------------------

def test_isolation_point_logs_attempts_blocked_while_isolated(tmp_path):
    obs = tmp_path / "observer.json"
    b = ack_binding.AckFileBinding(ack_dir=tmp_path, observer_file=obs)
    paths = {"regulator-reg1": {"attempt_topic": plant_sim.ATTEMPT_FIELD, "quiet_steps": 3}}
    ip = ack_binding.IsolationPoint(b, paths, tmp_path / "blocked_attempts.jsonl")
    assert (tmp_path / "blocked_attempts.jsonl").read_text() == ""      # present from the start
    rows = [{"sim_time_s": 900.0, plant_sim.ATTEMPT_FIELD: 0.9}]
    obs.write_text(json.dumps(rows))
    assert ip.poll_once() == 0                                          # not isolated: not blocked here
    assert b.apply("regulator-reg1", "isolate_node", {"decision_id": "d"})["applied"]
    rows += [{"sim_time_s": 1800.0, plant_sim.ATTEMPT_FIELD: 0.9}, {"sim_time_s": 2700.0, plant_sim.ATTEMPT_FIELD: None}]
    obs.write_text(json.dumps(rows))
    assert ip.poll_once() == 1 and ip.poll_once() == 0                  # one attempt; each row once
    logged = [json.loads(l) for l in (tmp_path / "blocked_attempts.jsonl").read_text().splitlines()]
    # one row per isolated plant step (review item 7): the attempt, then a quiet step
    assert [(r["sim_time_s"], r["node_id"], r["observed"]) for r in logged] == [
        (1800.0, "regulator-reg1", "attempt"), (2700.0, "regulator-reg1", "none")]
    ip2 = ack_binding.IsolationPoint(b, paths, tmp_path / "blocked_attempts.jsonl")    # a restarted dispatch
    assert ip2.poll_once() == 0


def test_plant_sim_rows_carry_the_persistent_attempt_channel(tmp_path):
    ack = tmp_path / "ack.json"
    ack.write_text(json.dumps({"commands": {plant_sim.REG_TOPIC: {"value": 1.0}}}))
    subprocess.run([sys.executable, str(ROOT / "deploy/k8s/plant_sim.py"), "--run-dir", str(tmp_path), "--ack-file",
                    str(ack), "--real-seconds-per-step", "0", "--horizon-s", "4500", "--onset-s", "1800",
                    "--attack-end-s", "3600"], check=True, timeout=30)
    rows = json.loads((tmp_path / "observer.json").read_text())
    assert [r[plant_sim.ATTEMPT_FIELD] for r in rows] == [None, 0.9, 0.9, None, None]   # isolated or not
    pod = site_operator.pod_spec(NAME, {}, "h", "00" * 32, "ab" * 32)
    assert "ln -sf /ack/blocked_attempts.jsonl /rundir/blocked_attempts.jsonl" in pod["spec"]["initContainers"][0]["command"][-1]
    assert "--socket-mode 0660" in _containers(pod)["approvals"]["command"][-1]


def test_dispatch_reports_outcomes_to_the_signer_with_its_own_key():
    secrets, _, _ = site_operator.site_secrets(NAME)
    pub = site_operator.dispatch_report_pubkey(secrets, NAME)
    pod = site_operator.pod_spec(NAME, {}, "h", "00" * 32, "ab" * 32, pub)
    cs = _containers(pod)
    d = cs["dispatch"]["command"][-1]
    assert "--signer-socket /signer/signer.sock --report-key-file /home/svc/.daaisa-dispatch/report.key" in d
    assert "install -m 600 /reportkey/report.key" in d
    s = cs["signer"]["command"][-1]
    assert "--dispatch-report-pubkey-file /home/svc/.daaisa-signer/report.pub" in s
    assert {e["name"]: e.get("value") for e in cs["signer"]["env"]}["DAAISA_DISPATCH_REPORT_PUBKEY"] == pub
    users = {n for n, c in cs.items() for m in c.get("volumeMounts", []) if m["name"] == "reportkey"}
    assert users == {"dispatch"}
    seed = {x["metadata"]["name"]: x["stringData"] for x in secrets}[f"{NAME}-dispatch-report"]["report.key"]
    assert seed not in json.dumps(pod)


def test_ack_binding_logs_every_command(tmp_path):
    """Each command the Kubernetes binding applies is one fsynced line in
    commands.applied.jsonl next to the ack (as the HELICS relay logs; E14)."""
    obs = tmp_path / "observer.json"
    obs.write_text(json.dumps([{"sim_time_s": 900.0}]))
    b = ack_binding.AckFileBinding(ack_dir=tmp_path, observer_file=obs)
    assert (tmp_path / "commands.applied.jsonl").read_text() == ""
    b.apply("regulator-reg1", "isolate_node", {"decision_id": "d1"})
    b.apply("regulator-reg1", "reintegrate_node", {"decision_id": "d2"})
    rows = [json.loads(l) for l in (tmp_path / "commands.applied.jsonl").read_text().splitlines()]
    assert [(r["decision_id"], r["action"], r["outcome"], r["applied"], r["sim_time_s"]) for r in rows] == [
        ("d1", "isolate_node", "applied", True, 900.0), ("d2", "reintegrate_node", "applied", True, 900.0)]
    assert {"wall_time_s", "node_id", "value", "topic"} <= set(rows[0])
