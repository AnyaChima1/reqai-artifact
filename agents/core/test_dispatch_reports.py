"""Dispatch outcome reports through the launchers (round-3 review, finding 4).

agents/core/test_authority.py::test_failed_dispatch_rolls_guard_back_and_keeps_approvals
checks the rollback with in-process objects. These check that every launcher
in agents/core/services.py wires it: in process mode (separate signer and
dispatch processes, report key from the launcher) and thread mode, a
dispatch that did not execute rolls the signer's guard state back, seen
through the signer's own isolation_state op, and an executed one settles.
"""
from __future__ import annotations

import os
import stat
import time

import pytest
import requests

from agents.core import authority
from agents.core.audit import new_decision_id
from agents.core.manifest import load_manifest
from agents.core.services import local_authority


def _opa_up() -> bool:
    try:
        return requests.get("http://127.0.0.1:8181/health", timeout=1).ok
    except requests.RequestException:
        return False


pytestmark = pytest.mark.skipif(not _opa_up(), reason="OPA sidecar not running")


@pytest.fixture
def site():
    return load_manifest("replay")


def _isolate(h, site, t):
    return authority.authorize(h.signer_socket, decision_id=new_decision_id(), node_id="bus-634",
                               action="isolate_node", threat_confidence=0.95, detector_id="zscore",
                               model_hash=None, calibration_hash=site.calibration_hash, plant_time_s=t)


def _last_isolation(h, deadline_s=3.0, want_set=None):
    """isolation_state from the signer; with want_set, waits for it to be
    set (True) or cleared (False), since an executed report is sent after
    dispatch's reply."""
    end = time.monotonic() + deadline_s
    while True:
        reply = authority.isolation_state(h.signer_socket, "bus-634")
        assert reply["ok"], reply
        last = reply["last_isolation_wall"]
        if want_set is None or (last is not None) == want_set or time.monotonic() > end:
            return last
        time.sleep(0.05)


@pytest.mark.parametrize("mode", ["process", "thread"])
def test_dispatch_rejection_rolls_signer_guard_back(site, tmp_path, mode):
    # a directory where the recording binding expects a file: its write
    # raises, dispatch records binding_error, the envelope did not execute
    broken = tmp_path / "applied_is_a_directory"
    broken.mkdir()
    workdir = tmp_path / "w"
    workdir.mkdir()
    with local_authority(site, mode=mode, record_path=str(broken),
                         workdir=str(workdir) if mode == "process" else None) as h:
        if mode == "process":
            # per-run report key, private; its public half handed to the signer
            assert stat.S_IMODE(os.stat(h.report_key_file).st_mode) == 0o600
            assert os.path.exists(h.report_pubkey_file)
            assert h.dispatch_report_args()[:2] == ["--signer-socket", h.signer_socket]
        r = _isolate(h, site, 20_000.0)
        assert r["decision"]["verdict"] == "allow", r["decision"]
        assert r["decision"]["recent_repeat"] is False
        out = authority.dispatch(h.dispatch_socket, r["envelope"], r["signature"])
        assert out["reason"] == "binding_error", out
        # the isolation never happened: the signer forgot it
        assert _last_isolation(h, want_set=False) is None
        # so the retry is not a repeat
        r2 = _isolate(h, site, 20_001.0)
        assert r2["decision"]["recent_repeat"] is False, r2["decision"]


@pytest.mark.parametrize("mode", ["process", "thread"])
def test_executed_dispatch_settles_signer_guard(site, tmp_path, mode):
    record = tmp_path / "applied.jsonl"
    workdir = tmp_path / "w"
    workdir.mkdir()
    with local_authority(site, mode=mode, record_path=str(record),
                         workdir=str(workdir) if mode == "process" else None) as h:
        r = _isolate(h, site, 30_000.0)
        assert authority.dispatch(h.dispatch_socket, r["envelope"], r["signature"])["ok"]
        assert _last_isolation(h, want_set=True) is not None
        # an executed isolation stays: the next one is a repeat
        assert _isolate(h, site, 30_001.0)["decision"]["recent_repeat"] is True
