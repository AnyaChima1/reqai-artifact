"""One calibration function and one calibration format (PLAN.md WS3).

Replaces the two calibration implementations the harmonization audit
found (co-simulation: mean + 3 std of z^2, ddof 0, floor 1e-9;
bench: max(worst baseline z^2 x margin, 9.0), ddof 1, relative floor) and
their shared single file, where the co-simulation writer deleted the
bench's keys.

Format of one entry (one JSON file per site, keyed by calibration key):
    {"mean": [...], "std": [...], "threshold": float,
     "rule": {...the threshold rule and its parameters...},
     "n_windows": int, "std_ddof": 1, "std_floor": {...},
     "provenance": {...free-form: scenario, runs, split...}}

Std convention: sample std (ddof=1), floored per channel at
max(s, rel * |mean|, abs) so a dead-quiet channel cannot divide by zero.

Threshold rules (declared per site in the manifest, recorded in the entry):
- "max_margin": max(margin * worst baseline max-z^2, min_threshold);
  the bench's rule, sized so every baseline window scores below the cutoff;
- "mean_k_std": mean + k * std of the baseline max-z^2 values, floored at
  min_threshold; the co-simulation rule.

Writes are atomic (temp file + os.replace) and read-modify-write keeps
every other key in the file.
"""
from __future__ import annotations

import json
import math
import os
from pathlib import Path


REL_STD_FLOOR = 1e-3


def _floor(std: list[float], mean: list[float], rel: float, abs_floor: float) -> list[float]:
    return [max(s, rel * abs(m), abs_floor) for s, m in zip(std, mean)]


def floor_std(std, mean, rel: float = REL_STD_FLOOR, abs_floor: float = 1e-9) -> list[float]:
    """The calibration std floor, max(s, rel * |mean|, abs) per channel, for
    any other normalization of the same features (hil/train_forecaster.py
    normalizes the forecaster's inputs with it, so a near-noise-free channel
    is not scaled up to sub-noise detail)."""
    return _floor([float(s) for s in std], [float(m) for m in mean], float(rel), float(abs_floor))


def calibrate(windows: list[list[float]], rule: dict, provenance: dict | None = None,
              rel_floor: float = REL_STD_FLOOR, abs_floor: float = 1e-9) -> dict:
    if not windows:
        raise ValueError("no baseline windows to calibrate from")
    n = len(windows[0])
    if any(len(w) != n for w in windows):
        raise ValueError("baseline windows have inconsistent channel counts")
    cols = list(zip(*windows))
    mean = [sum(c) / len(c) for c in cols]
    var = [sum((x - mean[i]) ** 2 for x in cols[i]) / max(1, len(cols[i]) - 1) for i in range(n)]
    std = _floor([math.sqrt(v) for v in var], mean, rel_floor, abs_floor)
    z2 = [max(((w[i] - mean[i]) / std[i]) ** 2 for i in range(n)) for w in windows]
    name = rule.get("name")
    min_threshold = float(rule.get("min_threshold", 0.0))
    if name == "max_margin":
        threshold = max(float(rule.get("margin", 1.5)) * max(z2), min_threshold)
    elif name == "mean_k_std":
        mu = sum(z2) / len(z2)
        sd = math.sqrt(sum((x - mu) ** 2 for x in z2) / max(1, len(z2) - 1))
        threshold = max(mu + float(rule.get("k", 3.0)) * sd, min_threshold)
    else:
        raise ValueError(f"unknown calibration rule {name!r}")
    return {"mean": mean, "std": std, "threshold": threshold, "rule": dict(rule),
            "n_windows": len(windows), "std_ddof": 1,
            "std_floor": {"rel": rel_floor, "abs": abs_floor},
            "baseline_max_z2": max(z2), "provenance": provenance or {}}


def write_entry(path: Path, key: str, entry: dict) -> None:
    path = Path(path)
    data = {}
    if path.exists():
        try:
            data = json.loads(path.read_text())
        except json.JSONDecodeError as e:
            raise RuntimeError(f"refusing to overwrite unreadable calibration file {path}: {e}")
    data[key] = entry
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp{os.getpid()}")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True))
    os.replace(tmp, path)


def load(path: Path) -> dict:
    return json.loads(Path(path).read_text())
