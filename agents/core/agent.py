"""daaisa-agent: one runtime entry point per site (PLAN.md WS6).

  python -m agents.core.agent --site cosim-ieee13 -- <live_federate args>
  python -m agents.core.agent --site cosim-ieee13 --adapter file_observer -- --run-dir <dir>
  python -m agents.core.agent --site hil-rtds -- <run_full_stack_hil args>

Selects the plant adapter from the registry (agents/core/plant.py, ADR 0014)
by the manifest's plant type, or the named --adapter for that plant, and runs
that adapter's runner. Exports DAAISA_SITE so every core module loads the
same manifest, and hands the remaining arguments to the runner. The signer,
dispatch service and approval authority are started by the runner or the
site's deployment, never by the agent process itself (ADR 0010).
"""
from __future__ import annotations

import argparse
import os
import runpy
import sys

from agents.core.manifest import load_manifest, set_active_manifest
from agents.core.plant import ADAPTERS, adapter_entry


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--site", required=True)
    ap.add_argument("--adapter", default=None, choices=sorted(ADAPTERS),
                    help="plant adapter (default: the plant type's default adapter)")
    ap.add_argument("rest", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    manifest = load_manifest(args.site)
    set_active_manifest(manifest)
    try:
        entry = adapter_entry(manifest.plant, args.adapter)
    except (KeyError, ValueError) as e:
        print(f"site {manifest.name}: {e}", file=sys.stderr)
        return 2
    if entry.runner is None:
        print(f"site {manifest.name}: plant {manifest.plant!r} adapter {entry.name!r} has no live runner "
              f"({entry.note})", file=sys.stderr)
        return 2
    os.environ["DAAISA_SITE"] = str(manifest.path)
    rest = args.rest[1:] if args.rest[:1] == ["--"] else args.rest
    sys.argv = [entry.runner] + rest
    print(f"daaisa-agent site={manifest.name} manifest={manifest.manifest_hash[:12]} adapter={entry.name} "
          f"runner={entry.runner}", flush=True)
    runpy.run_module(entry.runner, run_name="__main__")
    return 0


if __name__ == "__main__":
    sys.exit(main())
