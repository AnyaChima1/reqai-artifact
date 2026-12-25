"""
Response-action ground truth, kept structurally separate from
simulation/network_harness/harness.py's attack-injection ground truth.
This is a defensive action, not an attack -- the two need to stay clearly
distinguishable for any later evaluation (e.g. time-from-attack-to-response
measurement), not commingled in one file/schema.

Same treatment as the attack traces: gitignored, regenerated on demand,
not committed (see .gitignore and the attack-trace determinism check
earlier in this project's history).
"""
import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ResponseActionLogger:
    path: Path
    records: list = field(default_factory=list)

    def log(
        self,
        sim_time_s: float,
        node_id: str,
        action: str,
        mechanization: str,
        mechanism_detail: str,
        anomaly_score: float | None,
        policy_verdict: str | None,
        published_live: bool,
    ) -> None:
        self.records.append(
            {
                "event_type": "response_action",  # distinct from harness.py's attack-injection records
                "sim_time_s": sim_time_s,
                "node_id": node_id,
                "action": action,
                "mechanization": mechanization,  # "real_switch" | "approximation" | "unmechanized"
                "mechanism_detail": mechanism_detail,
                "anomaly_score": anomaly_score,
                "policy_verdict": policy_verdict,
                "published_live": published_live,
            }
        )

    def flush(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "w") as f:
            json.dump(self.records, f, indent=2)
