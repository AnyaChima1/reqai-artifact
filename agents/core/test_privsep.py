"""Runs the separate-user privilege-separation check in a container
(agents/core/privsep/run_privsep_check.sh). Skipped without Docker."""
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker not available")
def test_separate_users_hold_separate_capabilities():
    out = subprocess.run(["sh", "agents/core/privsep/run_privsep_check.sh"], cwd=ROOT, capture_output=True,
                         text=True, timeout=600)
    assert out.returncode == 0, out.stdout[-3000:] + out.stderr[-2000:]
    assert '"passed": true' in out.stdout
