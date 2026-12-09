"""Lifecycle event stream emitted by the core (PLAN.md WS7).

The vocabulary is defined in agents/evaluation/metrics.py, which computes
every reported recovery metric from this stream (observed, never assigned
by arm). The core emits; a runner installs a sink (plant_session writes
events.jsonl, live runners keep a list). With no sink installed, emit() is
a no-op, so library code can always call it.

Order matters: metrics read the stream in emission order, so a gate event
(commit_gate, policy_verdict) is emitted before the command it guards.
"""
from __future__ import annotations

import json
import queue
import threading
import time
from pathlib import Path
from typing import Callable

from agents.core.realtime import background_thread

_sink: Callable[[dict], None] | None = None
_lock = threading.Lock()


def set_event_sink(sink: Callable[[dict], None] | None) -> None:
    global _sink
    with _lock:
        _sink = sink


def emit(stage: str, **fields) -> None:
    with _lock:
        sink = _sink
    if sink is None:
        return
    event = {"stage": stage, "wall_time_s": time.time(), **fields}
    sink(event)


class JsonlSink:
    """Appends events to a JSON-lines file without blocking the emitter
    (the reflex graph emits on its decision path, Invariant 1): emit puts
    the event on a queue and a writer thread does the file I/O. `clock`
    stamps sim_time_s on events that carry none (the run's plant time).
    close() drains the queue and joins the writer."""

    _STOP = object()

    def __init__(self, path: str | Path, clock: Callable[[], float] | None = None):
        self.path = Path(path)
        self.clock = clock
        self._q: queue.SimpleQueue = queue.SimpleQueue()
        self._writer = background_thread(self._run, name="events-jsonl")
        self._writer.start()

    def __call__(self, event: dict) -> None:
        if self.clock is not None and event.get("sim_time_s") is None:
            event["sim_time_s"] = self.clock()
        self._q.put(event)

    def _run(self) -> None:
        with self.path.open("a") as out:
            while True:
                event = self._q.get()
                if event is self._STOP:
                    return
                out.write(json.dumps(event, default=str) + "\n")
                out.flush()

    def close(self, timeout_s: float = 5.0) -> None:
        self._q.put(self._STOP)
        self._writer.join(timeout_s)
