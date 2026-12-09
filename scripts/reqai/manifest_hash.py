"""Prints a site manifest's hash (the hash every signer, engine and dispatch
service compares; PLAN.md WS18). Usage: python scripts/reqai/manifest_hash.py <site>"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from agents.core.manifest import load_manifest  # noqa: E402

print(load_manifest(sys.argv[1] if len(sys.argv) > 1 else "reqai-substation").manifest_hash)
