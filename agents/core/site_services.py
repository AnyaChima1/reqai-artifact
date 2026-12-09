"""Site service runner: the slow-loop services of one site (PLAN.md WS9,
WS10, WS12, WS15; round 3).

Starts, per the manifest's [services] flags (all default false):

  gossip           the libp2p gossip node (agents.core.gossip.start_from_manifest)
  orchestrator     the cross-substation correlator, fed by the gossip node
                   (agents.orchestrator.orchestrator.from_manifest)
  supervisor       the LLM supervisor hook (agents.supervisor.supervisor.SupervisorHook);
                   the orchestrator's findings go through it, so a proposal is
                   routed (agents/supervisor/proposals.py) and audited; it can
                   only propose. Needs an API key in the variable named by
                   supervisor.api_key_env (default ANTHROPIC_API_KEY) or a client.
  decoys           the decoy fleet (agents.deception.decoys.DecoyFleet)
  policy_hub_sync  `python -m agents.core.policy_hub sync --site <manifest>`
                   as a child process, restarted with backoff when it exits

None of this is on the reflex path: the reflex graph and the response
modules never import this module (agents/core/test_site_services.py checks
it), every service runs on its own threads or processes, and a service that
fails to start is reported and skipped, never fatal to the others.

Every `tick()` (the runner loop, services.tick_s, default 5 s) expires old
findings, closes a finding once the incident its proposal was routed to is
no longer open, and restarts the policy sync child if it exited.

  agents/.venv/bin/python -m agents.core.site_services --site cosim-ieee13 [--run-dir DIR]
"""
from __future__ import annotations

import argparse
import logging
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agents.core.manifest import SiteManifest, load_manifest, private_runtime_dir, set_active_manifest  # noqa: E402

logger = logging.getLogger(__name__)
SERVICES = ("gossip", "orchestrator", "supervisor", "decoys", "policy_hub_sync")


def _default_open_incidents(manifest: SiteManifest):
    """{node_id: incident_id} of this site's open incidents, from the
    incident store when Postgres is configured; {} otherwise."""
    def read() -> dict:
        from agents.core.audit import postgres_dsn
        dsn = postgres_dsn()
        if not dsn:
            return {}
        from agents.healing import incident_store
        return {r["node_id"]: r["incident_id"]
                for r in incident_store.recover_open_incidents(dsn, site=manifest.name, scoped=True)}
    return read


class _Child:
    """A child process restarted with capped exponential backoff."""

    def __init__(self, name: str, argv: list[str], log_path: Path, popen=subprocess.Popen,
                 backoff_base_s: float = 1.0, backoff_max_s: float = 60.0, env: dict | None = None):
        self.name, self.argv, self.log_path, self.popen, self.env = name, argv, log_path, popen, env
        self.base, self.cap = backoff_base_s, backoff_max_s
        self.proc = None
        self.log = None
        self.restarts = 0
        self._next_start = 0.0
        self._delay = backoff_base_s

    def start(self) -> None:
        self._close_log()
        self.log = open(self.log_path, "ab")
        self.proc = self.popen(self.argv, cwd=str(ROOT), stdout=self.log, stderr=subprocess.STDOUT, env=self.env)

    def check(self, now: float) -> None:
        if self.proc is None or self.proc.poll() is None:
            return
        if self._next_start == 0.0:
            self._next_start = now + self._delay
            self._delay = min(self._delay * 2, self.cap)
            return
        if now >= self._next_start:
            self.restarts += 1
            self._next_start = 0.0
            self.start()

    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def _close_log(self) -> None:
        if self.log is not None:
            self.log.close()
            self.log = None

    def stop(self, timeout_s: float = 10.0) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout_s)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self._close_log()


class SiteServices:
    def __init__(self, manifest: SiteManifest, *, run_dir: Path | None = None, open_incidents=None,
                 supervisor_client=None, audit=None, popen=subprocess.Popen, flags: dict | None = None):
        self.manifest = manifest
        cfg = manifest.section("services")
        self.flags = {s: bool((flags or {}).get(s, cfg.get(s, False))) for s in SERVICES}
        self.tick_s = float(cfg.get("tick_s", 5.0))
        self.run_dir = Path(run_dir) if run_dir else private_runtime_dir(manifest) / "services"
        self.run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.open_incidents = open_incidents or _default_open_incidents(manifest)
        self.supervisor_client = supervisor_client
        self._audit = audit
        self.popen = popen
        self.started: dict[str, bool] = {}
        self.skipped: dict[str, str] = {}
        self.gossip = self.orchestrator = self.supervisor_hook = self.decoys = None
        self.policy_sync: _Child | None = None
        self.counters = {"alerts": 0, "findings_closed_incident": 0, "tick_errors": 0}
        self._stop = threading.Event()

    @property
    def audit(self):
        if self._audit is None:
            from agents.core.audit import audit_sink
            self._audit = audit_sink(self.manifest)
        return self._audit

    # --- start ---------------------------------------------------------------
    def _try(self, name: str, fn) -> None:
        if not self.flags.get(name):
            return
        try:
            fn()
            self.started[name] = True
        except Exception as e:     # a service that cannot start is reported, the others still run
            logger.exception("site service %s did not start", name)
            self.skipped[name] = f"{type(e).__name__}: {e}"

    def start(self) -> dict:
        self._try("supervisor", self._start_supervisor)
        self._try("orchestrator", self._start_orchestrator)
        self._try("gossip", self._start_gossip)
        self._try("decoys", self._start_decoys)
        self._try("policy_hub_sync", self._start_policy_sync)
        return {"started": sorted(self.started), "skipped": dict(self.skipped)}

    def _start_supervisor(self) -> None:
        from agents.supervisor.supervisor import Supervisor, SupervisorHook
        client = self.supervisor_client
        if client is None:
            key_env = str(self.manifest.get("supervisor.api_key_env", "ANTHROPIC_API_KEY"))
            key = os.environ.get(key_env)
            if not key:
                raise RuntimeError(f"no LLM key in {key_env}")
            import anthropic
            client = anthropic.Anthropic(api_key=key)
        model = self.manifest.get("supervisor.model")
        sup = Supervisor(**({"model": model} if model else {}), client=client, audit=self.audit, manifest=self.manifest)
        self.supervisor_hook = SupervisorHook(sup, open_incidents=self.open_incidents, audit=self.audit,
                                              manifest=self.manifest, audit_kind="orchestrator_proposal")

    def _start_orchestrator(self) -> None:
        from agents.orchestrator.orchestrator import from_manifest
        self.orchestrator = from_manifest(self.manifest, supervisor_hook=self.supervisor_hook, audit=self.audit)

    def _on_alert(self, msg: dict) -> None:
        self.counters["alerts"] += 1
        if self.orchestrator is not None:
            self.orchestrator.on_alert(msg)

    def _start_gossip(self) -> None:
        from agents.core.gossip import start_from_manifest
        self.gossip = start_from_manifest(self.manifest, self._on_alert)

    def _start_decoys(self) -> None:
        from agents.deception.decoys import DecoyFleet
        self.decoys = DecoyFleet(self.manifest, self.run_dir / "decoys")
        self.decoys.start()

    def _start_policy_sync(self) -> None:
        import agents.core.policy_hub as hub
        if not hasattr(hub, "_cli"):
            raise RuntimeError("agents.core.policy_hub has no sync entry point")
        argv = [sys.executable, "-m", "agents.core.policy_hub", "sync", "--site", str(self.manifest.path)]
        peers = self.manifest.get("governance.policy_peers") or []
        if peers:
            argv += ["--peers", ",".join(str(p) for p in peers)]
        self.policy_sync = _Child("policy_hub_sync", argv, self.run_dir / "policy_hub_sync.log", popen=self.popen)
        self.policy_sync.start()

    # --- periodic --------------------------------------------------------------
    def tick(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        try:
            if self.orchestrator is not None:
                self.orchestrator.expire(now)
                self._close_findings_of_closed_incidents()
            if self.policy_sync is not None:
                self.policy_sync.check(now)
        except Exception:
            self.counters["tick_errors"] += 1
            logger.exception("site services tick failed")

    def _close_findings_of_closed_incidents(self) -> None:
        open_findings = self.orchestrator.open_findings
        if not open_findings:
            return
        routed = {}
        for r in list(self.orchestrator.results):
            inc = (r.get("routed") or {}).get("incident")
            if inc and r.get("indicator") in open_findings:
                routed[r["indicator"]] = inc
        if not routed:
            return
        still_open = set((self.open_incidents() or {}).values())
        for ind, inc in routed.items():
            if inc not in still_open and self.orchestrator.close_finding(ind, "incident_closed"):
                self.counters["findings_closed_incident"] += 1

    def status(self) -> dict:
        out = {"site": self.manifest.name, "started": sorted(self.started), "skipped": dict(self.skipped),
               "counters": dict(self.counters)}
        if self.gossip is not None:
            out["gossip"] = self.gossip.status()
        if self.orchestrator is not None:
            out["orchestrator"] = dict(self.orchestrator.counters)
        if self.decoys is not None:
            out["decoys"] = self.decoys.status()
        if self.policy_sync is not None:
            out["policy_hub_sync"] = {"running": self.policy_sync.running(), "restarts": self.policy_sync.restarts}
        return out

    # --- stop ------------------------------------------------------------------
    def stop(self) -> None:
        self._stop.set()
        for name, fn in (("policy_hub_sync", lambda: self.policy_sync.stop()),
                         ("decoys", lambda: self.decoys.stop()),
                         ("gossip", lambda: self.gossip.close()),
                         ("orchestrator", lambda: self.orchestrator.stop())):
            if self.started.get(name):
                try:
                    fn()
                except Exception:
                    logger.exception("stopping %s failed", name)

    def run_forever(self) -> None:
        while not self._stop.wait(self.tick_s):
            self.tick()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--site", required=True)
    ap.add_argument("--run-dir", type=Path, default=None)
    ap.add_argument("--enable", default="", help=f"comma-separated services to enable over the manifest, of {SERVICES}")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    m = load_manifest(args.site)
    set_active_manifest(m)
    flags = {s: True for s in args.enable.split(",") if s}
    unknown = set(flags) - set(SERVICES)
    if unknown:
        ap.error(f"unknown services {sorted(unknown)}")
    svc = SiteServices(m, run_dir=args.run_dir, flags={**{s: bool(m.get(f"services.{s}", False)) for s in SERVICES},
                                                      **flags})
    signal.signal(signal.SIGTERM, lambda *_: svc._stop.set())
    print(svc.start(), flush=True)
    try:
        svc.run_forever()
    except KeyboardInterrupt:
        pass
    finally:
        svc.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
