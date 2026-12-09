"""The last time the measurement detector flagged each node, in this process
(PLAN.md WS4; bench finding on dsn-core-r14, ADR 0014 amendment 2026-10-26).

The reflex loop of a runner (agents/stack.py run_stack) records every
observation its measurement detector classifies as an anomaly, also while
the node is held isolated (the isolation_repeated and already_isolated
paths). Recovery verification (agents/core/verify.py) reads it and refuses a
clean result while the node was flagged within recovery.detector_quiet_s
(reason "detector_still_flagging"). The recovery graph of run_stack runs on a
thread of the runner's process, as the held-isolation record
(agents/stack.py HeldIsolation) does, so an in-process table is what both
read. Times are time.monotonic() seconds.

A process that has not run a reflex loop for the node (a restart resuming an
open incident before detection starts, a campaign verifier in its own
process) has no record, and the veto has nothing to act on there; the
time-based clean run and the stream-integrity check still apply.
"""
from __future__ import annotations

import threading
import time

_lock = threading.Lock()
_last_flag: dict[str, float] = {}
_flags: dict[str, int] = {}


def record_flag(node_id: str, t_monotonic: float | None = None) -> None:
    """The measurement detector classified an observation of node_id as an
    anomaly at t_monotonic (default now)."""
    t = time.monotonic() if t_monotonic is None else float(t_monotonic)
    with _lock:
        if t >= _last_flag.get(node_id, float("-inf")):
            _last_flag[node_id] = t
        _flags[node_id] = _flags.get(node_id, 0) + 1


def last_flag(node_id: str) -> float | None:
    with _lock:
        return _last_flag.get(node_id)


def flag_count(node_id: str) -> int:
    with _lock:
        return _flags.get(node_id, 0)


def flagged_within(node_id: str, quiet_s: float, now: float | None = None) -> bool:
    """True when the node was flagged less than quiet_s seconds before now.
    quiet_s <= 0 disables the check."""
    if quiet_s <= 0:
        return False
    t = last_flag(node_id)
    if t is None:
        return False
    return ((time.monotonic() if now is None else now) - t) < quiet_s


def reset() -> None:
    with _lock:
        _last_flag.clear()
        _flags.clear()
