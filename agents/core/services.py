"""Start the signer and dispatch services for a site (PLAN.md WS2, WS6).

Two modes:
- `local_authority(..., mode="process")`: separate OS processes, the
  deployment shape and the one every reported experiment uses;
- `local_authority(..., mode="thread")`: in-process threads, for unit tests
  only. Thread mode gives no privilege separation and is never used for a
  reported number.

Both yield an `AuthorityHandles` with the socket paths; the agent side only
ever talks to the sockets.

Signer identity (round-3 review). Every process-mode launcher creates a
persistent signer identity key (0600, in the run's work directory), starts
the signer with --identity-key and hands the identity's public key to
dispatch (--signer-identity-pubkey, or DAAISA_SIGNER_IDENTITY_PUBKEY in the
environment it returns for the HELICS relay), so dispatch trusts only a
session key that identity certified, never whatever key file it finds.

Dispatch outcome reports (round 3, finding 4). Every launcher creates a
fresh dispatch report key per run (0600, in the run's work directory) and
publishes its public half before the signer starts. Dispatch gets
--signer-socket, --report-key-file and --report-pubkey-out; the signer
gets --dispatch-report-pubkey-file. A dispatch the plant runner starts (the
HELICS relay, the bench GOOSE dispatcher) gets the same three arguments
from `AuthorityHandles.dispatch_report_args()` or `CosimAuthority.relay_args`.
Without them a rejected or unapplied envelope still moves the signer's
guard state as if it had executed.

Policy bootstrap. Development and test sites (governance.policy_bootstrap)
have their repository policy signed and registered by the local policy
authority before the services start (agents.core.policy_hub, ADR 0017).

Users. These launchers start every service as the calling user: process
separation, not user separation. Separate uids need root and are exercised
by agents/core/privsep; a reported run is single-uid unless it is started
through that layout, and its run record says which.
"""
from __future__ import annotations

import contextlib
import os
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from agents.core.manifest import REPO_ROOT, SiteManifest

PYTHON = sys.executable


@dataclass
class AuthorityHandles:
    signer_socket: str
    dispatch_socket: str
    pubkey_file: str
    mode: str
    signer: object | None = None        # Signer (thread mode only)
    dispatch: object | None = None      # DispatchCore (thread mode only)
    approvals: object | None = None     # ApprovalAuthority (thread mode only)
    processes: list = field(default_factory=list)
    identity_pubkey: str | None = None  # process mode: the pinned signer identity
    report_key_file: str | None = None  # dispatch's outcome report key (0600, per run)
    report_pubkey_file: str | None = None

    def dispatch_report_args(self) -> list[str]:
        """What a separately launched dispatch service needs to report each
        envelope's outcome to this signer (finding 4)."""
        if not self.report_key_file:
            return []
        return ["--signer-socket", self.signer_socket, "--report-key-file", self.report_key_file,
                "--report-pubkey-out", self.report_pubkey_file]


def _wait_socket(path: str, timeout_s: float = 30.0, procs: list | None = None) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        for p in procs or []:
            if p.poll() is not None:
                raise RuntimeError(f"service exited early with code {p.returncode}: {p.args}")
        time.sleep(0.02)
    raise TimeoutError(f"socket {path} not created within {timeout_s}s")


def make_signer_identity(directory: str) -> tuple[str, str]:
    """(identity key path, identity public key hex) for one launch."""
    from agents.core.signer import load_identity_key
    path = os.path.join(directory, "signer_identity.key")
    key = load_identity_key(path)
    return path, key.public_key().public_bytes_raw().hex()


def make_dispatch_report_key(directory: str) -> tuple[str, str, str]:
    """(report key path, report public key path, public key hex) for one run.
    The key is created fresh (0600) and its public half published (0644)
    before the signer starts, so the signer has it from its first request;
    dispatch republishes the same key with --report-pubkey-out."""
    from agents.core.signer import load_identity_key, write_public_file
    path = os.path.join(directory, "dispatch_report.key")
    pub_path = os.path.join(directory, "dispatch_report.pub")
    for stale in (path, pub_path):
        if os.path.lexists(stale):
            os.unlink(stale)
    key = load_identity_key(path)
    pub = key.public_key().public_bytes_raw().hex()
    write_public_file(pub_path, pub)
    return path, pub_path, pub


def _bootstrap(manifest: SiteManifest) -> None:
    from agents.core.policy_hub import bootstrap_policy
    bootstrap_policy(manifest)


def configure_environment(manifest: SiteManifest, handles: AuthorityHandles) -> None:
    """Points this process's core at the started services."""
    os.environ["DAAISA_SIGNER_SOCKET"] = handles.signer_socket
    os.environ["DAAISA_DISPATCH_SOCKET"] = handles.dispatch_socket


@contextlib.contextmanager
def local_authority(manifest: SiteManifest, *, mode: str = "process", binding=None,
                    record_path: str | None = None, ungoverned: bool = False,
                    workdir: str | None = None, start_dispatch: bool = True,
                    isolated_core: int | None = None, no_approval_check: bool = False):
    """start_dispatch=False starts only the signer, for sites whose dispatch
    service is a plant-side process (the HELICS actuator relay, the bench
    GOOSE dispatcher) launched by the plant runner with the same pubkey and
    `handles.dispatch_report_args()`.

    Reintegration without a checked approval (finding 8) is accepted by
    dispatch only for a declared baseline: ungoverned (its envelopes never
    carry a checked approval) or the approval ablation (no_approval_check:
    signer --no-approval-check, dispatch --accept-unapproved-reintegration)."""
    accept_unapproved = ungoverned or no_approval_check
    tmp = workdir or tempfile.mkdtemp(prefix="daaisa-auth-")
    # AF_UNIX paths are limited to ~104 bytes on macOS, so sockets always live
    # in a short directory under /tmp, whatever the caller's workdir is.
    sock_dir = tempfile.mkdtemp(prefix="dsa-", dir="/tmp")
    signer_socket = os.path.join(sock_dir, "signer.sock")
    dispatch_socket = os.path.join(sock_dir, "dispatch.sock")
    pubkey_file = os.path.join(tmp, "signer.pub")
    handles = AuthorityHandles(signer_socket, dispatch_socket, pubkey_file, mode)
    _bootstrap(manifest)
    if mode == "thread":
        from agents.core.dispatch import DispatchCore, RecordingBinding, serve as serve_dispatch
        from agents.core.signer import Signer, serve as serve_signer
        from agents.core.approvals import ApprovalAuthority
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        approval_authority = ApprovalAuthority()
        report_key = Ed25519PrivateKey.generate()   # dispatch's outcome report key (finding 4)
        signer = Signer(manifest, ungoverned=ungoverned,
                        approval_public_key=approval_authority.private_key.public_key(),
                        dispatch_report_key=report_key.public_key(), approval_check=not no_approval_check)
        handles.approvals = approval_authority
        Path(pubkey_file).write_text(signer.public_key_hex())
        stop = threading.Event()
        r1 = threading.Event()
        threading.Thread(target=serve_signer, args=(signer, signer_socket, r1, stop), daemon=True).start()
        r1.wait(5)
        handles.signer = signer
        if start_dispatch:
            core = DispatchCore(manifest, signer.private_key.public_key(), binding or RecordingBinding(record_path),
                                accept_ungoverned=ungoverned, signer_socket=signer_socket, report_key=report_key,
                                accept_unapproved_reintegration=accept_unapproved)
            r2 = threading.Event()
            threading.Thread(target=serve_dispatch, args=(core, dispatch_socket, r2, stop), daemon=True).start()
            r2.wait(5)
            handles.dispatch = core
        configure_environment(manifest, handles)
        try:
            yield handles
        finally:
            stop.set()
            if handles.dispatch is not None:
                handles.dispatch.close()
            time.sleep(0.3)
        return
    if mode != "process":
        raise ValueError(mode)
    identity_key, identity_pub = make_signer_identity(tmp)
    handles.identity_pubkey = identity_pub
    handles.report_key_file, handles.report_pubkey_file, _ = make_dispatch_report_key(tmp)
    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT), DAAISA_SIGNER_IDENTITY_PUBKEY=identity_pub)
    # one state file and run id per launch: guard state is scoped to this plant run
    signer_cmd = [PYTHON, "-m", "agents.core.signer", "--site", str(manifest.path),
                  "--socket-path", signer_socket, "--pubkey-out", pubkey_file,
                  "--state-file", os.path.join(tmp, "signer_state.json"), "--run-id", os.path.basename(tmp),
                  "--identity-key", identity_key, "--dispatch-report-pubkey-file", handles.report_pubkey_file]
    if ungoverned:
        signer_cmd.append("--ungoverned")
    if no_approval_check:
        signer_cmd.append("--no-approval-check")
    if isolated_core is not None:
        signer_cmd += ["--isolated-core", str(isolated_core)]
    procs = [subprocess.Popen(signer_cmd, cwd=REPO_ROOT, env=env)]
    handles.processes = procs
    try:
        _wait_socket(signer_socket, procs=procs)
        if start_dispatch:
            cmd = [PYTHON, "-m", "agents.core.dispatch", "--site", str(manifest.path),
                   "--socket-path", dispatch_socket, "--pubkey-file", pubkey_file,
                   "--signer-identity-pubkey", identity_pub, *handles.dispatch_report_args()]
            if record_path:
                cmd += ["--record", record_path]
            if ungoverned:
                cmd.append("--accept-ungoverned")
            if accept_unapproved:
                cmd.append("--accept-unapproved-reintegration")
            if isolated_core is not None:
                cmd += ["--isolated-core", str(isolated_core)]
            procs.append(subprocess.Popen(cmd, cwd=REPO_ROOT, env=env))
            _wait_socket(dispatch_socket, procs=procs)
        configure_environment(manifest, handles)
        yield handles
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()


def signer_socket(manifest: SiteManifest) -> str:
    return os.environ.get("DAAISA_SIGNER_SOCKET") or manifest.runtime_path("authority.signer_socket")


def dispatch_socket(manifest: SiteManifest) -> str:
    return os.environ.get("DAAISA_DISPATCH_SOCKET") or manifest.runtime_path("authority.dispatch_socket")


@dataclass
class CosimAuthority:
    """What a co-simulation harness needs to wire the signer and the
    dispatch relay: start the signer process, pass `relay_args` to
    simulation/network_harness/actuator_relay.py, and merge `env` into the
    agent's environment."""
    signer: subprocess.Popen
    operator: subprocess.Popen
    signer_socket: str
    dispatch_socket: str
    pubkey_file: str
    relay_args: list
    env: dict
    identity_pubkey: str = ""
    report_key_file: str = ""
    report_pubkey_file: str = ""

    def stop(self) -> None:
        for proc in (self.signer, self.operator):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


def start_cosim_authority(folder, *, site: str = "cosim-ieee13", ungoverned: bool = False,
                          log_path=None, env: dict | None = None, operator_policy: str = "approve",
                          no_approval_check: bool = False) -> CosimAuthority:
    """no_approval_check: the declared approval ablation (signer
    --no-approval-check, relay --accept-unapproved-reintegration)."""
    sock_dir = tempfile.mkdtemp(prefix="dsa-", dir="/tmp")
    signer_sock = os.path.join(sock_dir, "signer.sock")
    dispatch_sock = os.path.join(sock_dir, "dispatch.sock")
    pubkey = str(Path(folder) / "signer.pub")
    approval_sock = os.path.join(sock_dir, "approvals.sock")
    approval_pub = str(Path(folder) / "approval.pub")
    from agents.core.manifest import load_manifest
    _bootstrap(load_manifest(site))
    identity_key, identity_pub = make_signer_identity(str(folder))
    report_key, report_pub, _ = make_dispatch_report_key(str(folder))
    penv = dict(env or os.environ, PYTHONPATH=str(REPO_ROOT), DAAISA_SIGNER_IDENTITY_PUBKEY=identity_pub)
    out = open(log_path, "w") if log_path else subprocess.DEVNULL
    operator = subprocess.Popen([PYTHON, "-m", "agents.core.approvals", "serve", "--socket-path", approval_sock,
                                 "--pubkey-out", approval_pub, "--policy", operator_policy, "--site", site],
                                cwd=REPO_ROOT, env=penv, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
    _wait_socket(approval_sock, procs=[operator])
    cmd = [PYTHON, "-m", "agents.core.signer", "--site", site, "--socket-path", signer_sock, "--pubkey-out", pubkey,
           "--approval-pubkey-file", approval_pub, "--state-file", str(Path(folder) / "signer_state.json"),
           "--run-id", Path(folder).resolve().name, "--identity-key", identity_key,
           "--dispatch-report-pubkey-file", report_pub]
    if ungoverned:
        cmd.append("--ungoverned")
    if no_approval_check:
        cmd.append("--no-approval-check")
    proc = subprocess.Popen(cmd, cwd=REPO_ROOT, env=penv, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
    _wait_socket(signer_sock, procs=[proc])
    relay_args = ["--site", site, "--dispatch-socket", dispatch_sock, "--pubkey-file", pubkey,
                  # finding 4: the relay's dispatch core reports each envelope's outcome
                  "--signer-socket", signer_sock, "--report-key-file", report_key, "--report-pubkey-out", report_pub]
    if ungoverned:
        relay_args.append("--accept-ungoverned")
    if ungoverned or no_approval_check:
        # finding 8: an ungoverned baseline's restorations, and the approval
        # ablation's, carry no checked approval; declared on both sides
        relay_args.append("--accept-unapproved-reintegration")
    # the relay reads the pinned identity from DAAISA_SIGNER_IDENTITY_PUBKEY
    return CosimAuthority(proc, operator, signer_sock, dispatch_sock, pubkey, relay_args,
                          {"DAAISA_SITE": site, "DAAISA_SIGNER_SOCKET": signer_sock,
                           "DAAISA_DISPATCH_SOCKET": dispatch_sock, "DAAISA_APPROVAL_SOCKET": approval_sock,
                           "DAAISA_SIGNER_IDENTITY_PUBKEY": identity_pub}, identity_pub, report_key, report_pub)


def wait_for_dispatch(socket_path: str, timeout_s: float = 60.0) -> None:
    deadline = time.monotonic() + timeout_s
    while not os.path.exists(socket_path):
        if time.monotonic() > deadline:
            raise TimeoutError(f"dispatch socket {socket_path} not created")
        time.sleep(0.02)
