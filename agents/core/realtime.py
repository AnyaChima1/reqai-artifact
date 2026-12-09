"""Real-time hardening helper shared by the signer and dispatch services
(PLAN.md WS1; replaces the two copies of pin_isolated_sched_fifo that lived
in agents/response/dispatch/signer_service.py and dispatch_service.py).

Signer and dispatch work sits inside the measured decision-to-actuation
span, so on the real-time apparatus they run on the reflex's isolated core
at SCHED_FIFO one below the reflex's priority (80). On Linux a thread
inherits its creator's affinity and scheduling policy, so threaded services
call this from each worker thread that serves a decision.

Background threads (policy-state watcher, event writer, report and
snapshot loops, accepted-version refresh) must not run there: pinned with the reflex at SCHED_FIFO
on one core, a back-to-back reflex loop starved the policy-state watcher and
every decision failed closed as policy_state_stale (E1 on dsn-core-r11,
isolated_backtoback_ledgeron, 3 of 3 instances). They start through
background_thread(), which moves the thread to SCHED_OTHER on the
housekeeping cores (online cores not in isolcpus) before it runs. The audit
workers are the exception (agents/core/audit.py says why). The signer serves
decision requests at SCHED_FIFO and outcome reports off the core
(agents/core/signer.py OFF_PATH_OPS)."""
from __future__ import annotations

import os
import threading
from pathlib import Path


def pin_sched_fifo(core: int, priority: int = 79) -> dict:
    if not hasattr(os, "sched_setaffinity"):
        return {"ok": False, "core": core, "err": "sched_setaffinity unavailable on this platform"}
    os.sched_setaffinity(0, {core})
    try:
        os.sched_setscheduler(0, os.SCHED_FIFO, os.sched_param(priority))
        return {"ok": True, "core": core, "policy": os.sched_getscheduler(0),
                "prio": os.sched_getparam(0).sched_priority}
    except PermissionError as e:
        return {"ok": False, "core": core, "err": str(e)}


def _cpu_list(text: str) -> set[int]:
    out: set[int] = set()
    for part in text.strip().split(","):
        if not part:
            continue
        lo, _, hi = part.partition("-")
        out.update(range(int(lo), int(hi or lo) + 1))
    return out


def housekeeping_cpus() -> set[int]:
    """Online cores outside isolcpus (empty when they cannot be read)."""
    try:
        online = _cpu_list(Path("/sys/devices/system/cpu/online").read_text())
    except (OSError, ValueError):
        return set()
    try:
        isolated = _cpu_list(Path("/sys/devices/system/cpu/isolated").read_text())
    except (OSError, ValueError):
        isolated = set()
    return online - isolated


def to_housekeeping() -> dict:
    """Move the calling thread off a real-time pin: SCHED_OTHER (lowering
    needs no privilege) and the housekeeping cores. A thread that is not on
    a real-time policy and not confined to isolated cores is left as is."""
    if not hasattr(os, "sched_setaffinity"):
        return {"moved": False, "why": "no sched_setaffinity on this platform"}
    out: dict = {"moved": False}
    try:
        if os.sched_getscheduler(0) in (os.SCHED_FIFO, os.SCHED_RR):
            os.sched_setscheduler(0, os.SCHED_OTHER, os.sched_param(0))
            out["moved"] = out["sched_other"] = True
    except OSError as e:
        out["sched_err"] = str(e)
    house = housekeeping_cpus()
    current = os.sched_getaffinity(0)
    if house and not current & house:
        try:
            os.sched_setaffinity(0, house)
            out["moved"], out["cpus"] = True, sorted(house)
        except OSError as e:
            out["affinity_err"] = str(e)
    return out


def background_thread(target, *, name: str, args: tuple = (), daemon: bool = True) -> threading.Thread:
    """A (not started) thread that leaves any real-time pin before running
    target; for work outside the decision path."""
    def run():
        to_housekeeping()
        target(*args)
    return threading.Thread(target=run, name=name, daemon=daemon)
