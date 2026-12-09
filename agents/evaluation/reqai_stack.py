"""WS18: a local REQAI stack for tests and E16 (PLAN.md WS18, ADR 0019).

One stack is a fresh chain of n validators on 127.0.0.1 running the DAAISA
ledger app with the site's decision configuration in the genesis file, the
site's own OPA sidecar serving governance/reqai/reqai.rego, and a fresh set
of writer keys (the signer's `decide` key among them). k of the validators
may run the fault build (coordination/cometbft_byzantine/
daaisa_decide_faults.go) in one verdict fault mode.

    with reqai_stack.stack(n=4, faults={0: "wrong_allow"}) as st:
        with local_authority(st.manifest, mode="thread") as h: ...

    python -m agents.evaluation.reqai_stack prepare --strategy bft_decision \\
        --rpcs http://10.0.0.1:7000,... --work DIR [--testnet DIR]

The site manifest of a stack is sites/reqai-substation.toml with three
[reqai] values replaced (strategy, validators_rpc, fault_tolerance_f), so
the strategy and the validator set are part of the manifest hash the
ledger app is configured with.

Binaries: build/cometbft-0.38.12-daaisa[-faults]-<os>-<arch> from
coordination/cometbft_daaisa/build.sh (DAAISA_COMETBFT_BIN,
DAAISA_COMETBFT_FAULTS_BIN override), OPA from DAAISA_OPA_BIN, PATH, or
build/tools/opa_<os>_<arch>_static.
"""
from __future__ import annotations

import contextlib
import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

SITE = "reqai-substation"
POLICY = ROOT / "governance" / "reqai" / "reqai.rego"
FAULT_MODES = ("wrong_allow", "wrong_deny", "silent", "slow")
FAULT_ENV, FAULT_SLOW_ENV = "DAAISA_VERDICT_FAULT", "DAAISA_VERDICT_FAULT_SLOW_MS"
OPA_TOKEN_ENV = ("DAAISA_OPA_READ_TOKEN_FILE", "DAAISA_OPA_WRITE_TOKEN_FILE")
# consensus/state.go, defaultDoPrevote: the line a validator logs when ProcessProposal rejects
REJECTED_PROPOSAL = "state machine rejected a proposed block"


def arch() -> str:
    return {"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64"}.get(platform.machine(), platform.machine())


def cometbft_bin(faults: bool = False) -> str:
    env = os.environ.get("DAAISA_COMETBFT_FAULTS_BIN" if faults else "DAAISA_COMETBFT_BIN")
    name = f"cometbft-0.38.12-daaisa{'-faults' if faults else ''}-{platform.system().lower()}-{arch()}"
    return env or str(ROOT / "build" / name)


def opa_bin() -> str:
    local = ROOT / "build" / "tools" / f"opa_{platform.system().lower()}_{arch()}_static"
    return os.environ.get("DAAISA_OPA_BIN") or shutil.which("opa") or str(local)


def missing() -> list[str]:
    """What a stack needs and this host lacks (empty when it can run)."""
    return [p for p in (cometbft_bin(), cometbft_bin(True), opa_bin()) if not os.access(p, os.X_OK)]


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_http(url: str, timeout_s: float) -> bool:
    end = time.time() + timeout_s
    while time.time() < end:
        try:
            if requests.get(url, timeout=1).status_code < 500:
                return True
        except requests.RequestException:
            pass
        time.sleep(0.1)
    return False


class Procs:
    def __init__(self, log_dir: Path):
        self.procs: list[subprocess.Popen] = []
        self.log_dir = log_dir
        log_dir.mkdir(parents=True, exist_ok=True)

    def start(self, name: str, args: list[str], env=None, cwd=None) -> subprocess.Popen:
        p = subprocess.Popen(args, stdout=open(self.log_dir / f"{name}.log", "w"), stderr=subprocess.STDOUT,
                             env=env, cwd=cwd, start_new_session=True)
        self.procs.append(p)
        return p

    def stop(self) -> None:
        for p in self.procs:
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
        for p in self.procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)


# --- the site manifest of one stack ---------------------------------------------

def manifest_text(strategy: str, rpcs: list[str], f: int, edit=None) -> str:
    """sites/reqai-substation.toml with reqai.strategy, reqai.validators_rpc
    and reqai.fault_tolerance_f replaced, and nothing else. edit: a declared
    further change, text -> text, applied first (agents/evaluation/e16_cosim.py
    points the manifest at the run's own calibration)."""
    text = (ROOT / "sites" / f"{SITE}.toml").read_text()
    if edit is not None:
        text = edit(text)
    for pattern, line in ((r'^strategy = "[a-z_]+"$', f'strategy = "{strategy}"'),
                          (r"^validators_rpc = \[.*\]$", "validators_rpc = " + json.dumps(list(rpcs))),
                          (r"^fault_tolerance_f = \d+$", f"fault_tolerance_f = {f}")):
        text, count = re.subn(pattern, line, text, flags=re.MULTILINE)
        if count != 1:
            raise RuntimeError(f"sites/{SITE}.toml: expected one line matching {pattern!r}, found {count}")
    return text


def write_manifest(work: Path, strategy: str, rpcs: list[str], f: int, edit=None):
    from agents.core.manifest import load_manifest
    d = work / "site"
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{SITE}.toml"
    p.write_text(manifest_text(strategy, rpcs, f, edit))
    return load_manifest(p)


def make_keys(key_dir: Path, chain: str | None = None) -> dict:
    """Writer keys of the site (audit, decide, fl, decoy, and the shared
    model, policy and bench writers) and their allowlist."""
    from agents.core import ledger
    from scripts.dev_ledger_keys import build
    allowlist, _ = build(SITE, [SITE], key_dir)
    if chain:
        ledger.write_chain_pin(chain, key_dir / ledger.CHAIN_PIN_FILE)
    return allowlist


def genesis_app_state(manifest) -> dict | None:
    """app_state for the chain's genesis file: the decision configuration,
    when the manifest's strategy enforces a class on the ledger."""
    from agents.core import decisions
    cfg = decisions.genesis_config([manifest])
    return {"daaisa_decisions": cfg} if cfg["sites"] else None


def set_app_state(genesis: Path, app_state: dict | None) -> None:
    if app_state is None:
        return
    g = json.loads(genesis.read_text())
    g["app_state"] = app_state
    genesis.write_text(json.dumps(g, indent=1))


# --- processes --------------------------------------------------------------------

def make_testnet(n: int, work: Path) -> dict:
    """`cometbft testnet` for n validators on 127.0.0.1 with free ports.
    Returns {"home": [...], "rpcs": [...], "chain_id"}; nothing is started."""
    out = work / "testnet"
    subprocess.run([cometbft_bin(), "testnet", "--v", str(n), "--o", str(out), "--starting-ip-address",
                    "127.0.0.1"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ports = [(free_port(), free_port()) for _ in range(n)]
    ids = [subprocess.run([cometbft_bin(), "show-node-id", "--home", str(out / f"node{i}")], check=True,
                          capture_output=True, text=True).stdout.strip() for i in range(n)]
    for i in range(n):
        cfg = out / f"node{i}" / "config" / "config.toml"
        peers = ",".join(f"{ids[j]}@127.0.0.1:{ports[j][0]}" for j in range(n) if j != i)
        rep = {"persistent_peers": f'"{peers}"', "allow_duplicate_ip": "true", "addr_book_strict": "false"}
        lines, section = [], ""
        for line in cfg.read_text().splitlines():
            s = line.strip()
            if s.startswith("["):
                section = s
            key = s.split("=", 1)[0].strip() if "=" in s and not s.startswith("#") else None
            if key in rep:
                line = f"{key} = {rep[key]}"
            elif key == "laddr" and section == "[p2p]":
                line = f'laddr = "tcp://127.0.0.1:{ports[i][0]}"'
            elif key == "laddr" and section == "[rpc]":
                line = f'laddr = "tcp://127.0.0.1:{ports[i][1]}"'
            lines.append(line)
        cfg.write_text("\n".join(lines) + "\n")
    return {"home": [out / f"node{i}" for i in range(n)], "rpcs": [f"http://127.0.0.1:{p[1]}" for p in ports],
            "chain_id": json.loads((out / "node0" / "config" / "genesis.json").read_text())["chain_id"]}


def validator_env(allowlist: Path, fault: str | None, slow_ms: int) -> dict:
    env = dict(os.environ, DAAISA_LEDGER_ALLOWLIST=str(allowlist))
    env.pop(FAULT_ENV, None)
    if fault:
        env[FAULT_ENV], env[FAULT_SLOW_ENV] = fault, str(slow_ms)
    return env


def start_validators(procs: Procs, net: dict, allowlist: Path, faults: dict[int, str], slow_ms: int) -> None:
    """Starts every validator; a validator with a fault runs the fault build."""
    for i, home in enumerate(net["home"]):
        fault = faults.get(i)
        if fault is not None and fault not in FAULT_MODES:
            raise ValueError(f"fault mode {fault!r}")
        procs.start(f"cometbft{i}", [cometbft_bin(bool(fault)), "start", "--home", str(home), "--proxy_app=daaisa"],
                    env=validator_env(allowlist, fault, slow_ms))
    end = time.time() + 60
    while time.time() < end:
        try:
            heights = [int(requests.get(f"{r}/status", timeout=1).json()["result"]["sync_info"]
                           ["latest_block_height"]) for r in net["rpcs"]]
            if min(heights) >= 2:
                return
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"local cluster produced no block; logs in {procs.log_dir}")


def start_opa(procs: Procs, name: str, policy: Path, tokens_json: str, work: Path) -> str:
    d = work / f"pol-{name}"
    d.mkdir(parents=True, exist_ok=True)
    # the module id OPA reports is its path; keep the DSN id policy.rego
    shutil.copy(policy, d / "policy.rego")
    port = free_port()
    procs.start(f"opa-{name}", [opa_bin(), "run", "--server", "--addr", f"127.0.0.1:{port}",
                                "--authentication=token", "--authorization=basic", str(d / "policy.rego"),
                                str(ROOT / "governance" / "system" / "authz.rego"),
                                f"daaisa_opa_tokens:{tokens_json}"], cwd=d)
    url = f"http://127.0.0.1:{port}"
    if not wait_http(f"{url}/health", 15):
        raise RuntimeError(f"OPA {name} did not start; see {procs.log_dir}")
    return url


class Stack:
    def __init__(self, work: Path, procs: Procs):
        self.work, self.procs = work, procs
        self.manifest = None
        self.rpcs: list[str] = []
        self.chain_id = self.site_opa = self.signer_opa = None
        self.n = self.f = 0
        self.faults: dict[int, str] = {}
        self.env: dict[str, str] = {}

    def log(self, name: str) -> str:
        p = self.procs.log_dir / f"{name}.log"
        return p.read_text() if p.exists() else ""

    def rejected_proposals(self) -> dict[int, int]:
        """Per validator without a fault, how many proposed blocks its
        application rejected (CometBFT logs each and prevotes nil)."""
        return {i: self.log(f"cometbft{i}").count(REJECTED_PROPOSAL) for i in range(self.n)
                if i not in self.faults}

    def height(self, i: int = 0) -> int:
        r = requests.get(f"{self.rpcs[i]}/status", timeout=2).json()
        return int(r["result"]["sync_info"]["latest_block_height"])


@contextlib.contextmanager
def session(st: Stack, key_dir: Path, *, liar: str | None = None, liar_slow_s: float = 2.0):
    """The site's side of a stack whose validators already run: the site's
    OPA sidecar, the liar proxy when asked, and the environment the signer
    and dispatch read (key dir, pinned chain id, policy ledger, OPA
    endpoint), set for the duration and put back afterwards. `liar`: a fault
    mode of the site's one policy engine as the signer sees it (the
    single_engine baseline of E16, agents/evaluation/faults/opa_liar.py);
    dispatch keeps the honest one."""
    from agents.core import ledger
    from agents.core import manifest as manifest_mod
    from agents.core.governance import ensure_opa_tokens
    saved, saved_manifest = dict(os.environ), manifest_mod._active
    try:
        tokens = ensure_opa_tokens("~/.daaisa/opa")
        st.site_opa = st.signer_opa = start_opa(st.procs, "site", POLICY, tokens["hashes"], st.work)
        if liar:
            port = free_port()
            st.procs.start("liar", [sys.executable, "-m", "agents.evaluation.faults.opa_liar", "--upstream",
                                    st.site_opa, "--listen", f"127.0.0.1:{port}", "--mode", liar, "--slow-s",
                                    str(liar_slow_s)], cwd=ROOT)
            st.signer_opa = f"http://127.0.0.1:{port}"
            if not wait_http(f"{st.signer_opa}/health", 10):
                raise RuntimeError("liar proxy did not start")
        st.env = {"DAAISA_LEDGER_KEY_DIR": str(key_dir), "DAAISA_LEDGER_CHAIN_ID": st.chain_id,
                  "DAAISA_POLICY_LEDGER_RPC": ",".join(st.rpcs), "DAAISA_LEDGER_RPC": ",".join(st.rpcs),
                  "DAAISA_OPA_ENDPOINTS": st.signer_opa}
        # every writer key and OPA token is this stack's own: an override left
        # in the environment (the core conftest's policy writer) names a key
        # this chain's allowlist does not hold
        for k in [k for k in os.environ if k.startswith("DAAISA_LEDGER_WRITER_KEY") or k in OPA_TOKEN_ENV]:
            del os.environ[k]
        os.environ.update(st.env)
        ledger.reset_writers()
        ledger.invalidate_chain_id(st.rpcs)
        manifest_mod.set_active_manifest(st.manifest)
        yield st
    finally:
        st.procs.stop()
        for k in set(os.environ) - set(saved):
            del os.environ[k]
        os.environ.update(saved)
        manifest_mod._active = saved_manifest
        ledger.reset_writers()
        ledger.invalidate_chain_id(st.rpcs)


@contextlib.contextmanager
def stack(*, n: int = 4, strategy: str = "bft_decision", faults: dict[int, str] | None = None,
          slow_ms: int = 2000, liar: str | None = None, liar_slow_s: float = 2.0, keep: bool = False,
          edit=None):
    """A fresh local stack: n validators (those in `faults` on the fault
    build), then session(). edit: as manifest_text()."""
    gaps = missing()
    if gaps:
        raise RuntimeError("REQAI stack needs " + ", ".join(gaps))
    faults = dict(faults or {})
    f = (n - 1) // 3
    work = Path(tempfile.mkdtemp(prefix="reqai-"))
    st = Stack(work, Procs(work / "logs"))
    try:
        net = make_testnet(n, work)
        st.rpcs, st.chain_id, st.n, st.f, st.faults = net["rpcs"], net["chain_id"], n, f, faults
        st.manifest = write_manifest(work, strategy, st.rpcs, f, edit)
        allowlist = work / "allowlist.json"
        allowlist.write_text(json.dumps(make_keys(work / "keys", st.chain_id), indent=1))
        app_state = genesis_app_state(st.manifest)
        for home in net["home"]:
            set_app_state(home / "config" / "genesis.json", app_state)
        start_validators(st.procs, net, allowlist, faults, slow_ms)
        with session(st, work / "keys", liar=liar, liar_slow_s=liar_slow_s):
            yield st
    finally:
        st.procs.stop()
        if not keep:
            shutil.rmtree(work, ignore_errors=True)


@contextlib.contextmanager
def attached(spec: dict, *, liar: str | None = None, liar_slow_s: float = 2.0, keep: bool = False):
    """session() on validators a launcher runs on their own hosts
    (agents/evaluation/e16_cluster.py). spec: {"manifest": path of the site
    manifest `prepare` wrote, "chain_id", "rpcs", "key_dir", "faults"}."""
    from agents.core.manifest import load_manifest
    work = Path(tempfile.mkdtemp(prefix="reqai-"))
    st = Stack(work, Procs(work / "logs"))
    st.manifest = load_manifest(Path(os.path.expanduser(spec["manifest"])))
    st.rpcs, st.chain_id, st.n = list(spec["rpcs"]), spec["chain_id"], len(spec["rpcs"])
    st.f, st.faults = (st.n - 1) // 3, {int(k): v for k, v in (spec.get("faults") or {}).items()}
    try:
        with session(st, Path(os.path.expanduser(spec["key_dir"])), liar=liar, liar_slow_s=liar_slow_s):
            yield st
    finally:
        st.procs.stop()
        if not keep:
            shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    """prepare: the site manifest of one chain and, in every genesis file of
    a `cometbft testnet` directory, the decision configuration for it."""
    import argparse
    ap = argparse.ArgumentParser(description=main.__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    pr = sub.add_parser("prepare")
    pr.add_argument("--strategy", required=True)
    pr.add_argument("--rpcs", required=True, help="comma-separated, one RPC endpoint per validator")
    pr.add_argument("--work", required=True, help="directory for site/reqai-substation.toml")
    pr.add_argument("--testnet", default=None, help="cometbft testnet output; its genesis files get the app_state")
    a = ap.parse_args()
    rpcs = [r for r in a.rpcs.split(",") if r]
    m = write_manifest(Path(a.work), a.strategy, rpcs, (len(rpcs) - 1) // 3)
    app_state = genesis_app_state(m)
    patched = 0
    if a.testnet:
        for g in sorted(Path(a.testnet).glob("node*/config/genesis.json")):
            set_app_state(g, app_state)
            patched += 1
    print(json.dumps({"manifest": str(m.path), "manifest_hash": m.manifest_hash, "strategy": a.strategy,
                      "ledger_actions": sorted((app_state or {}).get("daaisa_decisions", {}).get("sites", {})
                                               .get(SITE, {}).get("actions", [])), "genesis_files": patched}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
