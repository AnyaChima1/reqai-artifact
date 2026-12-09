"""Background threads leave the reflex's real-time pin (agents/core/realtime.py).

E1 on dsn-core-r11 (isolated core, back-to-back decisions): the policy-state
watcher inherited the reflex's SCHED_FIFO pin on the isolated core, starved,
and every decision failed closed as policy_state_stale."""
import os
import threading

import pytest

from agents.core import realtime


def test_cpu_list_parses_ranges():
    assert realtime._cpu_list("0-3,6,8-9\n") == {0, 1, 2, 3, 6, 8, 9}
    assert realtime._cpu_list("\n") == set()


def test_housekeeping_cpus_excludes_isolated(tmp_path, monkeypatch):
    files = {"/sys/devices/system/cpu/online": "0-3\n", "/sys/devices/system/cpu/isolated": "3\n"}
    real = realtime.Path

    class FakePath(type(real())):
        def read_text(self, *a, **k):
            return files[str(self)]
    monkeypatch.setattr(realtime, "Path", FakePath)
    assert realtime.housekeeping_cpus() == {0, 1, 2}


def test_to_housekeeping_moves_a_fifo_thread_off_the_isolated_core(monkeypatch):
    calls = {}
    monkeypatch.setattr(realtime.os, "SCHED_FIFO", 1, raising=False)
    monkeypatch.setattr(realtime.os, "SCHED_RR", 2, raising=False)
    monkeypatch.setattr(realtime.os, "SCHED_OTHER", 0, raising=False)
    monkeypatch.setattr(realtime.os, "sched_param", lambda p: p, raising=False)
    monkeypatch.setattr(realtime.os, "sched_getscheduler", lambda pid: 1, raising=False)
    monkeypatch.setattr(realtime.os, "sched_setscheduler", lambda pid, pol, prm: calls.setdefault("sched", pol),
                        raising=False)
    monkeypatch.setattr(realtime.os, "sched_getaffinity", lambda pid: {3}, raising=False)
    monkeypatch.setattr(realtime.os, "sched_setaffinity", lambda pid, cpus: calls.setdefault("cpus", set(cpus)),
                        raising=False)
    monkeypatch.setattr(realtime, "housekeeping_cpus", lambda: {0, 1, 2})
    out = realtime.to_housekeeping()
    assert out["moved"] and calls == {"sched": 0, "cpus": {0, 1, 2}}


def test_to_housekeeping_leaves_an_unpinned_thread(monkeypatch):
    if not hasattr(os, "sched_setaffinity"):
        assert realtime.to_housekeeping() == {"moved": False, "why": "no sched_setaffinity on this platform"}
        return
    monkeypatch.setattr(realtime.os, "sched_getscheduler", lambda pid: os.SCHED_OTHER)
    monkeypatch.setattr(realtime, "housekeeping_cpus", lambda: set(os.sched_getaffinity(0)))
    assert realtime.to_housekeeping() == {"moved": False}


@pytest.mark.parametrize("module, starter", [
    ("governance", "watcher"), ("events", "events"),
])
def test_background_threads_call_to_housekeeping(monkeypatch, tmp_path, module, starter):
    seen = threading.Event()
    monkeypatch.setattr(realtime, "to_housekeeping", lambda: seen.set() or {"moved": False})
    if starter == "watcher":
        from agents.core.governance import PolicyStateWatcher
        w = PolicyStateWatcher(["http://127.0.0.1:9"], interval_s=0.01, max_age_s=0.5, timeout_s=0.05)
        w._states["http://127.0.0.1:9"] = object()     # skip the first synchronous read
        w.start()
        try:
            assert seen.wait(2.0)
            assert w._thread.name == "policy-state-watcher"
        finally:
            w.stop()
    else:
        from agents.core.events import JsonlSink
        JsonlSink(tmp_path / "e.jsonl")
        assert seen.wait(2.0)


def test_signer_serves_reports_off_the_isolated_core(monkeypatch):
    """Decision requests at SCHED_FIFO on the isolated core, outcome reports
    off it, switching per request on one connection (E1 isolated back-to-back
    on dsn-core-r11: reports served at FIFO starved OPA on the shared core)."""
    import tempfile
    from pathlib import Path

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from agents.core import authority, signer as signer_mod
    from agents.core.manifest import load_manifest
    site = load_manifest("replay")
    calls = []
    monkeypatch.setattr(realtime, "pin_sched_fifo", lambda core, priority=79: calls.append(("fifo", core)) or {})
    # the signer's own background threads also leave the core; count the handler's moves only
    monkeypatch.setattr(realtime, "to_housekeeping", lambda: (calls.append(("house",))
                        if threading.current_thread().name.endswith("(_handle)") else None) or {})
    s = signer_mod.Signer(site)
    sock = str(Path(tempfile.mkdtemp(prefix="dsa-", dir="/tmp")) / "s.sock")
    stop, ready = threading.Event(), threading.Event()
    threading.Thread(target=signer_mod.serve, args=(s, sock, ready, stop), kwargs={"isolated_core": 1},
                     daemon=True).start()
    assert ready.wait(5)
    try:
        import socket as _socket
        from agents.response.dispatch import transport
        c = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        c.connect(sock)
        report = authority.make_report(Ed25519PrivateKey.generate(), {"cycle_id": "x"}, "00", executed=False,
                                       reason="t")
        for req in ({"op": "isolation_state", "node_id": "n"}, {"op": "authorize"},
                    {**report, "op": "dispatch_report"}, {"op": "authorize"}):
            transport.send_json(c, req)
            assert transport.recv_json(c) is not None
        c.close()
    finally:
        stop.set()
    assert calls == [("fifo", 1), ("house",), ("fifo", 1)], calls
