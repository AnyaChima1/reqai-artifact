"""Absence monitor for the Perception Agent's score-emission cadence.

Real cadence derived directly from the network harness's own trace
files (simulation/network_harness/traces/sweep/fdi/*.json): every
trace in that sweep samples at a fixed 900s interval -- confirmed by
inspection, the full set of unique inter-sample deltas across a trace
is {0.01, 900.0}, the 0.01 being a single float artifact at t=0.
900s is therefore the real expected PA score-emission interval for
this harness, not an invented number.

Flag threshold: 2x the expected interval (1800s), i.e. at least one
full sampling tick missed outright, not just float/scheduling jitter
around a single expected tick.

What this catches: PA going dark -- no invocation at all across one
or more expected sampling ticks (a killed, hung, or network-
partitioned PA process).

What this does NOT catch: a live, invoked PA that suppresses its own
output value (e.g. always reporting anomaly_score=0.0) while
continuing to be invoked and writing a row every tick. That pattern
is present-but-lying, not absent, and is invisible to a cadence-based
monitor by construction -- there is no gap in invocation cadence for
it to see. See byzantine_agent_eval.py's S3 (score-zeroing, still
invoked every tick -- monitor correctly reports no findings) versus
S3b (not invoked at all during the attack window -- monitor correctly
flags the gap) for a direct, real demonstration of this boundary.
"""
from __future__ import annotations

EXPECTED_INTERVAL_S = 900.0
GAP_TOLERANCE_MULTIPLE = 2.0


class AbsenceMonitor:
    def __init__(self, node_id: str, expected_interval_s: float = EXPECTED_INTERVAL_S,
                 tolerance_multiple: float = GAP_TOLERANCE_MULTIPLE):
        self.node_id = node_id
        self.expected_interval_s = expected_interval_s
        self.max_gap_s = expected_interval_s * tolerance_multiple
        self._last_seen_s: float | None = None
        self.findings: list[dict] = []

    def observe(self, sim_time_s: float) -> dict | None:
        """Call once per real PA invocation, with that invocation's own
        sim_time_s. Returns a finding dict (and records it in
        self.findings) if this observation closes a gap larger than
        max_gap_s since the last observed invocation; otherwise None.
        A gap can only be measured relative to a prior observation on
        the same monotonically-increasing timeline -- callers must
        reset with a fresh AbsenceMonitor per trace/timeline rather
        than feeding it discontinuous timelines."""
        finding = None
        if self._last_seen_s is not None:
            gap = sim_time_s - self._last_seen_s
            if gap > self.max_gap_s:
                finding = {
                    "node_id": self.node_id,
                    "gap_start_s": self._last_seen_s,
                    "gap_end_s": sim_time_s,
                    "gap_s": gap,
                    "expected_interval_s": self.expected_interval_s,
                    "max_gap_s": self.max_gap_s,
                }
                self.findings.append(finding)
        self._last_seen_s = sim_time_s
        return finding

    def summary(self) -> dict:
        return {
            "expected_interval_s": self.expected_interval_s,
            "max_gap_s": self.max_gap_s,
            "absence_flags": len(self.findings),
            "detected": len(self.findings) > 0,
            "findings": self.findings[:10],
        }
