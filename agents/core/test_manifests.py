"""Every site manifest loads and passes the start-up timeout check
(agents/core/authority.check_timeouts), so no launcher or harness finds a
manifest it cannot start under (r10: E3's outage check on the replay site
failed at start, client_timeout_s 3.0 s against a 3.0 s signer worst case)."""
from __future__ import annotations

from pathlib import Path

import pytest

from agents.core import authority
from agents.core.manifest import load_manifest

SITES = sorted(p.name[:-len(".toml")] for p in (Path(__file__).resolve().parents[2] / "sites").glob("*.toml"))


def test_every_site_is_listed():
    assert {"replay", "cosim-ieee13", "cosim-ieee13.k8s", "hil-rtds", "hil-selftest"} <= set(SITES)


@pytest.mark.parametrize("name", SITES)
def test_site_loads_and_passes_check_timeouts(name, monkeypatch):
    monkeypatch.delenv("DAAISA_OPA_ENDPOINTS", raising=False)
    m = load_manifest(name)
    authority.check_timeouts(m)
    assert authority.client_timeout_s(m) > float(m.get("governance.per_attempt_timeout_s", 1.0))


def test_replay_passes_with_e3_outage_endpoints(monkeypatch):
    """E3's outage check runs the replay site with two dead OPA replicas."""
    from agents.evaluation import e3_governance
    import inspect
    assert "DAAISA_OPA_ENDPOINTS\"] = \"http://127.0.0.1:9,http://127.0.0.1:10\"" in inspect.getsource(
        e3_governance.outage)
    monkeypatch.setenv("DAAISA_OPA_ENDPOINTS", "http://127.0.0.1:9,http://127.0.0.1:10")
    m = load_manifest("replay")
    assert len(m.governance_endpoints) == 2
    authority.check_timeouts(m)
