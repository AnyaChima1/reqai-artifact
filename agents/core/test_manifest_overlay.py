"""Deployment overlays (round 3, finding 9; agents/core/manifest.py).

A deployment's peer uids and dispatch report key paths live in a hashed
overlay file next to the site, sites/<site>.<deployment>.toml. These check
that it merges only its declared keys, that its hash differs from the
base's (so a process running without it cannot pass for it), that any other
key refuses the load, and that the Kubernetes operator runs every daaisa
container under the overlay and refuses a site without a matching one.
"""
from __future__ import annotations

import shutil

import pytest

from agents.core import authority, manifest
from agents.core.manifest import load_manifest


def test_k8s_overlay_declares_uids_and_keeps_the_base():
    base, ov = load_manifest("cosim-ieee13"), load_manifest("cosim-ieee13.k8s")
    assert ov.name == base.name and ov.plant == base.plant
    assert ov.manifest_hash != base.manifest_hash
    assert ov.get("overlay.base_manifest_hash") == base.manifest_hash
    assert ov.get("authority.agent_uids") == [10005] and ov.get("authority.operator_uids") == [10002]
    # everything else is the base's
    for key in ("authority.signer_socket", "authority.allow_scripted_operator", "governance.endpoints"):
        assert ov.get(key) == base.get(key)
    assert ov.calibration_hash == base.calibration_hash and ov.model_hash == base.model_hash
    # reloading by path gives the same manifest (launchers pass str(manifest.path))
    assert load_manifest(ov.path).manifest_hash == ov.manifest_hash
    assert authority.PeerPolicy(ov, "signer").enforced and not authority.PeerPolicy(base, "signer").enforced


def _overlay(tmp_path, monkeypatch, body: str):
    sites = tmp_path / "sites"
    sites.mkdir()
    shutil.copy(manifest.SITES_DIR / "cosim-ieee13.toml", sites / "cosim-ieee13.toml")
    (sites / "cosim-ieee13.test.toml").write_text('[overlay]\nbase = "cosim-ieee13"\ndeployment = "test"\n' + body)
    monkeypatch.setattr(manifest, "SITES_DIR", sites)
    return lambda: load_manifest("cosim-ieee13.test")


@pytest.mark.parametrize("body", [
    "[authority]\nallow_scripted_operator = true\n",       # a security setting of the base
    "[authority]\nmax_envelope_age_s = 600.0\n",
    "[governance]\nendpoints = [\"http://evil:8181\"]\n",
    "[authority]\nagent_uids = []\n",                      # an empty role
    "[authority]\nagent_uids = [true]\n",
    "[authority]\ndispatch_report_key_file = \"relative/report.key\"\n",
])
def test_overlay_may_set_only_declared_keys(tmp_path, monkeypatch, body):
    load = _overlay(tmp_path, monkeypatch, body)
    with pytest.raises(ValueError):
        load()


def test_overlay_text_is_hashed(tmp_path, monkeypatch):
    load = _overlay(tmp_path, monkeypatch, "[authority]\nagent_uids = [10005]\n")
    first = load().manifest_hash
    (manifest.SITES_DIR / "cosim-ieee13.test.toml").write_text(
        '[overlay]\nbase = "cosim-ieee13"\ndeployment = "test"\n[authority]\nagent_uids = [10006]\n')
    assert load().manifest_hash != first


def test_operator_runs_containers_under_the_overlay():
    pytest.importorskip("kopf")
    import sys
    sys.path.insert(0, str(manifest.REPO_ROOT))
    from deploy.k8s import site_operator
    pod = site_operator.pod_spec("s1", {"site": "cosim-ieee13", "scenario": {}}, "h", "00" * 32, "ab" * 32)
    cs = {c["name"]: c for c in pod["spec"]["containers"]}
    for name in ("approvals", "signer", "dispatch", "agent", "plant"):
        env = {e["name"]: e.get("value") for e in cs[name]["env"]}
        assert env["DAAISA_SITE"] == "cosim-ieee13.k8s", name
    assert "--site cosim-ieee13.k8s" in cs["signer"]["command"][-1]
    assert "--site cosim-ieee13.k8s" in cs["dispatch"]["command"][-1]
    # the declared roles are the uids the containers run under
    ov = load_manifest("cosim-ieee13.k8s")
    for key, cname in site_operator.OVERLAY_ROLES.items():
        assert ov.get(f"authority.{key}") == [cs[cname]["securityContext"]["runAsUser"]]
    with pytest.raises(ValueError, match="no Kubernetes deployment overlay"):
        site_operator.pod_spec("s2", {"site": "replay"}, "h", "00" * 32, "ab" * 32)
