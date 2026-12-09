"""Native Linux dev stack without Docker (PLAN.md WS18): the OPA sidecar with
token authorization and a single-node DAAISA ledger, the same two services
docker-compose.yml runs, for hosts where Docker is not available.

    python scripts/reqai/linux_stack.py run [--policy-file F] -- <command ...>

starts both services, waits until they answer, runs the command with
DAAISA_LEDGER_RPC and the OPA endpoint set, and stops both when the command
ends (the services never outlive the command). State is kept under
--home (default ~/.daaisa/linux-stack): the chain, the allowlist and the
writer keys made by scripts/dev_ledger_keys.py, so a second run reuses the
chain and the pinned chain id.

    python scripts/reqai/linux_stack.py init

creates the writer keys (dev_ledger_keys.py for the dev sites plus
reqai-substation), the allowlist and a fresh chain, and pins the chain id.
Run it again with --reset after changing writers.

The single-node ledger serves the tests that need a ledger (policy
versions, audit records). The WS18 tests that decide on the ledger start
their own validators (agents/evaluation/reqai_stack.py), since the decision
configuration is part of a chain's genesis file.

Binaries: OPA from $DAAISA_OPA_BIN (default `opa` on PATH), CometBFT from
build/cometbft-0.38.12-daaisa-<os>-<arch>.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

DEV_SITES = "replay,cosim-ieee13,hil-selftest,reqai-substation,site-0,site-1,site-2,site-3,site-4,site-5"


def arch() -> str:
    return {"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64"}.get(platform.machine(), platform.machine())


def cometbft_bin() -> str:
    return os.environ.get("DAAISA_COMETBFT_BIN") or str(
        ROOT / "build" / f"cometbft-0.38.12-daaisa-{platform.system().lower()}-{arch()}")


def opa_bin() -> str:
    return os.environ.get("DAAISA_OPA_BIN") or shutil.which("opa") or "opa"


def init(args) -> int:
    home = Path(os.path.expanduser(args.home))
    home.mkdir(parents=True, exist_ok=True)
    cmt = home / "cometbft"
    if args.reset and cmt.exists():
        shutil.rmtree(cmt)
    allowlist = home / "allowlist.json"
    py = sys.executable
    subprocess.run([py, str(ROOT / "scripts" / "dev_ledger_keys.py"), "--site", "replay", "--sites", DEV_SITES,
                    "--allowlist", str(allowlist), "--chain-id", "pending"] + (["--repin"] if args.reset else []),
                   check=True, cwd=ROOT)
    al = json.loads(allowlist.read_text())
    if not (cmt / "config" / "genesis.json").exists():
        subprocess.run([cometbft_bin(), "init", "--home", str(cmt)], check=True, stdout=subprocess.DEVNULL)
    chain = json.loads((cmt / "config" / "genesis.json").read_text())["chain_id"]
    subprocess.run([py, str(ROOT / "scripts" / "dev_ledger_keys.py"), "--site", "replay", "--sites", DEV_SITES,
                    "--allowlist", str(home / "allowlist.dev.json"), "--chain-id", chain, "--repin"],
                   check=True, cwd=ROOT, stdout=subprocess.DEVNULL)
    print(f"stack home {home}: chain {chain}, {len(al['writers'])} writers")
    return 0


def wait_http(url: str, timeout_s: float, headers=None) -> bool:
    import requests
    end = time.time() + timeout_s
    while time.time() < end:
        try:
            if requests.get(url, timeout=1.0, headers=headers).status_code < 500:
                return True
        except Exception:
            pass
        time.sleep(0.2)
    return False


def start(home: Path, policy_file: Path, opa_port: int, rpc_port: int, log_dir: Path) -> list[subprocess.Popen]:
    from agents.core.governance import ensure_opa_tokens
    log_dir.mkdir(parents=True, exist_ok=True)
    tokens = ensure_opa_tokens("~/.daaisa/opa")
    pol_dir = home / "policies"
    if pol_dir.exists():
        shutil.rmtree(pol_dir)
    pol_dir.mkdir()
    # the module id OPA reports is its path; keep the DSN id policies/policy.rego
    shutil.copy(policy_file, pol_dir / "policy.rego")
    opa = subprocess.Popen(
        [opa_bin(), "run", "--server", "--addr", f"127.0.0.1:{opa_port}", "--authentication=token",
         "--authorization=basic", str(pol_dir / "policy.rego"), str(ROOT / "governance" / "system" / "authz.rego"),
         f"daaisa_opa_tokens:{tokens['hashes']}"],
        stdout=open(log_dir / "opa.log", "w"), stderr=subprocess.STDOUT, cwd=home)
    env = dict(os.environ, DAAISA_LEDGER_ALLOWLIST=str(home / "allowlist.json"))
    cmt = subprocess.Popen(
        [cometbft_bin(), "start", "--home", str(home / "cometbft"), "--proxy_app=daaisa",
         f"--rpc.laddr=tcp://127.0.0.1:{rpc_port}", f"--p2p.laddr=tcp://127.0.0.1:{rpc_port + 1}",
         "--consensus.create_empty_blocks=true"],
        stdout=open(log_dir / "cometbft.log", "w"), stderr=subprocess.STDOUT, env=env)
    procs = [opa, cmt]
    if not wait_http(f"http://127.0.0.1:{opa_port}/health", 15):
        stop(procs)
        raise RuntimeError(f"OPA did not start; see {log_dir / 'opa.log'}")
    if not wait_http(f"http://127.0.0.1:{rpc_port}/status", 30):
        stop(procs)
        raise RuntimeError(f"CometBFT did not start; see {log_dir / 'cometbft.log'}")
    # wait for the first block
    import requests
    end = time.time() + 20
    while time.time() < end:
        try:
            h = int(requests.get(f"http://127.0.0.1:{rpc_port}/status", timeout=1).json()["result"]["sync_info"]
                    ["latest_block_height"])
            if h >= 1:
                break
        except Exception:
            pass
        time.sleep(0.2)
    return procs


def stop(procs) -> None:
    for p in procs:
        if p.poll() is None:
            p.send_signal(signal.SIGTERM)
    for p in procs:
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()


def run(args) -> int:
    home = Path(os.path.expanduser(args.home))
    policy = Path(args.policy_file) if args.policy_file else ROOT / "governance" / "policies" / "policy.rego"
    if not policy.is_absolute():
        policy = ROOT / policy
    procs = start(home, policy, args.opa_port, args.rpc_port, home / "logs")
    env = dict(os.environ, DAAISA_LEDGER_RPC=f"http://127.0.0.1:{args.rpc_port}",
               DAAISA_POLICY_LEDGER_RPC=f"http://127.0.0.1:{args.rpc_port}",
               DAAISA_LEDGER_KEY_DIR=os.environ.get("DAAISA_LEDGER_KEY_DIR", ""))
    if not env["DAAISA_LEDGER_KEY_DIR"]:
        env.pop("DAAISA_LEDGER_KEY_DIR")
    try:
        cmd = args.command[1:] if args.command and args.command[0] == "--" else args.command
        return subprocess.run(cmd, env=env, cwd=ROOT).returncode
    finally:
        stop(procs)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--home", default="~/.daaisa/linux-stack")
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init")
    i.add_argument("--reset", action="store_true")
    r = sub.add_parser("run")
    r.add_argument("--policy-file", default=None)
    r.add_argument("--opa-port", type=int, default=8181)
    r.add_argument("--rpc-port", type=int, default=26657)
    r.add_argument("command", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    return init(args) if args.cmd == "init" else run(args)


if __name__ == "__main__":
    sys.exit(main())
