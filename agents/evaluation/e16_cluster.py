"""E16 on separate hardware (PLAN.md WS18, ADR 0019).

Runs under scripts/oracle/cluster.sh, which launches the instances and
terminates them afterwards (rule R8):

  scripts/oracle/e16_cluster.sh            # = cluster.sh 7 results/ws18/e16/oracle-<commit> <this module>

Every node is its own Oracle Ampere A1 instance with the substation-WAN
delay of E6 on its interface (netem 30 ms +/- 20 ms normal). Each node runs
one validator: CometBFT v0.38.12 with the DAAISA ledger app, which computes
the verdict of a ledger-placed decision itself (the builds in build/; a
faulty validator of a cell runs the fault build). The validators' RPC
listens on port 7000, which the cluster's NSG opens between members, so the
site reads every validator. Node 0 also runs the E16 driver: the
reqai-substation signer and dispatch, the site's OPA sidecar, and the
workload (agents/evaluation/e16_bft_authority.py run --attach).

Every run has its own chain, on the first n nodes: node 0 writes the run's
site manifest (strategy, the validators' RPC endpoints, f) and puts the
decision configuration for it into the genesis file
(agents/evaluation/reqai_stack.py prepare); the faulty validators of the
cell are the first k. single_engine cells run on an n = 4 chain, which only
hosts the site's ledger.

Supplementary runs (PLAN.md change log 2026-12-10): --jobs names a JSON
list of {"cell": [strategy, n, k, mode], "workload", "runs", "decisions",
"pace_ms", "site_host", "first_run", "sample_host"}. first_run numbers the
runs from there (a repeat on new instances); sample_host records the site
host's CPU use beside each run (host_sampler.py). With site_host the validators run on nodes
1..n and node 0 runs only the site (signer, dispatch, OPA, driver), so
launch n+1 instances.

Results: CLUSTER_OUT/e16/<cell>/run_<i>.json (copied from node 0) with
chain_<i>.json beside it (chain id, manifest hash, faults, and per node the
proposals its application rejected), setup.json, and logs. Summarize with
  agents/.venv/bin/python -m agents.evaluation.e16_bft_authority summarize --out CLUSTER_OUT/e16
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from agents.evaluation.e6_cluster import Cluster, NETEM  # noqa: E402
from agents.evaluation.e16_bft_authority import grid_cells, cell_name, SITE_MODES  # noqa: E402
from agents.evaluation import reqai_stack  # noqa: E402
from agents.core.manifest import load_manifest  # noqa: E402

BINARY = ROOT / "build" / "cometbft-0.38.12-daaisa-linux-arm64"
FAULTS_BINARY = ROOT / "build" / "cometbft-0.38.12-daaisa-faults-linux-arm64"
TOOLS = ROOT / "build" / "tools"
RPC_PORT = 7000
PY = "$HOME/py/bin/python3"
PIP_PINS = ["requests==2.34.2", "cryptography==49.0.0"]


def assemble_tools(out: Path) -> dict:
    """OPA (arm64) and Python 3.11 (python-build-standalone) for the nodes,
    reassembled from build/tools and checked against build/tools/SHA256SUMS."""
    want = dict(reversed(line.split()) for line in (TOOLS / "SHA256SUMS").read_text().splitlines() if line.strip())
    d = out / "tools"
    d.mkdir(parents=True, exist_ok=True)
    paths = {}
    for name, prefix in (("opa_linux_arm64_static", "opa.part."), ("py311.tgz", "py.part.")):
        dst = d / name
        with dst.open("wb") as f:
            for part in sorted(TOOLS.glob(prefix + "*")):
                f.write(part.read_bytes())
        got = hashlib.sha256(dst.read_bytes()).hexdigest()
        if got != want[name]:
            raise SystemExit(f"{name}: sha256 {got} != {want[name]}")
        paths[name] = dst
    return paths


def setup(c: Cluster, tools: dict) -> dict:
    for b in (BINARY, FAULTS_BINARY):
        if not b.exists():
            raise SystemExit(f"{b} missing: sh coordination/cometbft_daaisa/build.sh arm64")
    allowlist = c.out / "allowlist.json"
    allowlist.write_text(json.dumps(reqai_stack.make_keys(c.out / "keys"), indent=1))
    ssh_cmd = " ".join(shlex.quote(a) for a in c.ssh_base)
    excl = ["--exclude", ".git", "--exclude", "*.venv", "--exclude", "results", "--exclude", "legacy",
            "--exclude", "__pycache__", "--exclude", "*artifacts*", "--exclude", "traces"]

    def node(i):
        for _ in range(60):
            try:
                c.ssh(i, "true", timeout=30)
                break
            except Exception:
                time.sleep(5)
        c.scp_to(i, str(BINARY), "cometbft")
        c.scp_to(i, str(FAULTS_BINARY), "cometbft-faults")
        c.ssh(i, "chmod +x ~/cometbft ~/cometbft-faults && mkdir -p ~/e16keys ~/logs && chmod 700 ~/e16keys")
        c.scp_to(i, str(allowlist), "e16keys/allowlist.json")
        c.ssh(i, f"sudo iptables -I INPUT -p tcp --dport 26656 -j ACCEPT && "
                 f"sudo iptables -I INPUT -p tcp --dport {RPC_PORT} -j ACCEPT")
        c.ssh(i, f"IF=$(ip route show default | awk '{{print $5; exit}}') && sudo tc qdisc replace dev $IF root netem "
                 f"{NETEM} && tc qdisc show dev $IF")
        return c.ssh(i, "~/cometbft version && ~/cometbft-faults version").strip()

    versions = c.par(range(len(c.nodes)), node)
    # node 0 is the site: Python, OPA, the code, and the site's writer keys
    c.scp_to(0, str(tools["opa_linux_arm64_static"]), "opa")
    c.scp_to(0, str(tools["py311.tgz"]), "py311.tgz")
    c.ssh(0, "chmod +x ~/opa && rm -rf ~/py && tar xzf ~/py311.tgz -C ~ && mv ~/python ~/py && "
             f"{PY} -m pip install -q {' '.join(PIP_PINS)}", timeout=900)
    # -R keeps the paths relative to the repository root (daaisa/agents/core/...)
    c.ssh(0, "mkdir -p ~/daaisa")
    m = load_manifest(reqai_stack.SITE)
    # with the code, the files the manifest hash covers (calibration, model,
    # model metadata)
    covered = [str(p.relative_to(ROOT)) for p in (m.resolve_path("detector.calibration_file"),
                                                   m.resolve_path("detector.model_file"),
                                                   m.resolve_path("detector.model_metadata_file")) if p]
    subprocess.run(["rsync", "-azR", "-e", ssh_cmd, *excl, "agents/__init__.py", "agents/core", "agents/response",
                    "agents/evaluation", "governance", "sites", "scripts", *covered,
                    f"ubuntu@{c.nodes[0]['pub']}:daaisa/"], cwd=ROOT, check=True)
    c.ssh(0, "mkdir -p ~/e16keys/dev && chmod 700 ~/e16keys/dev")
    for f in sorted((c.out / "keys").iterdir()):
        if f.is_file():
            c.scp_to(0, str(f), f"e16keys/dev/{f.name}")
    c.ssh(0, "chmod 600 ~/e16keys/dev/*")
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    c.ssh(0, f"echo {commit} > ~/daaisa/COMMIT")
    # the launcher's provenance files (scripts/oracle/sut_guard.sh): a dirty
    # tree marks every row of the run not reportable; HARNESS is the harness
    # tree state the rows record
    for name in ("DIRTY", "HARNESS"):
        if (c.out / name).exists():
            c.scp_to(0, str(c.out / name), f"daaisa/{name}")
    rtt = {j: c.ssh(0, f"ping -c 5 -q {c.nodes[j]['priv']} | tail -1").strip() for j in range(1, len(c.nodes))}
    return {"versions": sorted(set(versions)), "opa": c.ssh(0, "~/opa version | head -1").strip(),
            "commit": commit, "rtt_from_node0": rtt, "netem": NETEM,
            "cometbft_sha256": hashlib.sha256(BINARY.read_bytes()).hexdigest(),
            "cometbft_faults_sha256": hashlib.sha256(FAULTS_BINARY.read_bytes()).hexdigest()}


def stop_chain(c: Cluster, idxs) -> None:
    c.par(idxs, lambda i: c.ssh(i, "pkill -9 -f '[c]ometbft.* start' || true; rm -rf ~/tn", check=False))


def start_chain(c: Cluster, cell: tuple, run: int, slow_s: float, site_host: bool = False) -> dict:
    """A fresh chain for one run on nodes 0..n-1 (private addresses), or on
    nodes 1..n with site_host, with the run's site manifest and decision
    configuration. Returns what the driver attaches to."""
    strategy, n, k, mode = cell
    v0 = 1 if site_host else 0
    if v0 + n > len(c.nodes):
        raise SystemExit(f"need {v0 + n} nodes, have {len(c.nodes)}")
    stop_chain(c, range(len(c.nodes)))
    rpcs = [f"http://{c.nodes[v0 + i]['priv']}:{RPC_PORT}" for i in range(n)]
    faults = {i: mode for i in range(k)} if strategy != "single_engine" and mode not in SITE_MODES else {}
    hosts = " ".join(f"--hostname {c.nodes[v0 + i]['priv']}" for i in range(n))
    prep = json.loads(c.ssh(0, f"rm -rf ~/tn-gen ~/e16run && ~/cometbft testnet --v {n} --o ~/tn-gen {hosts} "
                               f">/dev/null && cd ~/daaisa && {PY} -m agents.evaluation.reqai_stack prepare "
                               f"--strategy {strategy} --rpcs {','.join(rpcs)} --work ~/e16run --testnet ~/tn-gen "
                               f"&& cd ~/tn-gen && tar czf ~/tn.tgz .").strip().splitlines()[-1])
    if prep["genesis_files"] != n:
        raise RuntimeError(f"prepare patched {prep['genesis_files']} genesis files, expected {n}")
    local = c.out / "tn.tgz"
    c.scp_from(0, "tn.tgz", str(local))
    log = f"logs/cmt_{cell_name(*cell)}_r{run}.log"

    def node(i):
        # validator i of the chain runs on host v0 + i
        binary, env = "~/cometbft", "DAAISA_LEDGER_ALLOWLIST=$HOME/e16keys/allowlist.json"
        if i in faults:
            binary = "~/cometbft-faults"
            env += (f" {reqai_stack.FAULT_ENV}={faults[i]} "
                    f"{reqai_stack.FAULT_SLOW_ENV}={int(slow_s * 1000)}")
        c.scp_to(v0 + i, str(local), "tn.tgz")
        c.ssh(v0 + i, "rm -rf ~/tn && mkdir -p ~/tn && tar xzf ~/tn.tgz -C ~/tn")
        # a separate call: "a && b && nohup c &" backgrounds the whole list and ssh waits on it
        c.ssh(v0 + i, f"{env} nohup {binary} start --home ~/tn/node{i} "
                 f"--proxy_app=daaisa --rpc.laddr=tcp://0.0.0.0:{RPC_PORT} --p2p.laddr=tcp://0.0.0.0:26656 "
                 f"> ~/{log} 2>&1 < /dev/null &")
    c.par(range(n), node)
    chain = json.loads(c.ssh(v0, "cat ~/tn/node0/config/genesis.json"))["chain_id"]
    heights = []
    for _ in range(90):
        # node 0 reaches every validator's RPC, as the site will
        out = c.ssh(0, " ; ".join(f"curl -s -m 3 {r}/status | grep -o '\"latest_block_height\": *\"[0-9]*\"' "
                                  f"|| echo none" for r in rpcs), check=False)
        heights = [int("".join(ch for ch in line.split(":")[-1] if ch.isdigit()) or 0)
                   for line in out.splitlines() if line.strip()]
        # no fault mode touches a block without a decision, so every validator gets there
        if len(heights) == n and min(heights) >= 2:
            return {"manifest": prep["manifest"], "manifest_hash": prep["manifest_hash"], "chain_id": chain,
                    "rpcs": rpcs, "key_dir": "~/e16keys/dev", "faults": faults, "log": log,
                    "validator_hosts": list(range(v0, v0 + n))}
        time.sleep(2)
    raise RuntimeError(f"{cell_name(*cell)} run {run}: the chain produced no block (heights {heights})")


def run_cell(c: Cluster, cell: tuple, runs: int, decisions: int, slow_s: float, workload: str = "standard",
             pace_ms: float = 0.0, site_host: bool = False, first_run: int = 0, sample_host: bool = False) -> None:
    strategy, n, k, mode = cell
    name = cell_name(*cell, workload, site_host)
    v0 = 1 if site_host else 0
    extra = f"--workload {workload} --pace-ms {pace_ms}" + (" --site-host" if site_host else "")
    for r in range(first_run, first_run + runs):
        if c.ssh(0, f"test -f ~/e16out/{name}/run_{r}.json && echo yes || true", check=False).strip():
            continue
        attach = start_chain(c, cell, r, slow_s, site_host)
        (c.out / "attach.json").write_text(json.dumps(attach))
        c.scp_to(0, str(c.out / "attach.json"), "attach.json")
        if sample_host:
            c.ssh(0, f"nohup nice -n 19 {PY} ~/daaisa/agents/evaluation/host_sampler.py ~/logs/host_{name}_r{r}.jsonl "
                     f"{decisions * pace_ms / 1000.0 + 60:.0f} > /dev/null 2>&1 < /dev/null &")
        c.ssh(0, f"cd ~/daaisa && PATH=$HOME:$PATH DAAISA_OPA_BIN=$HOME/opa DAAISA_SITE=reqai-substation "
                 f"{PY} -m agents.evaluation.e16_bft_authority run --attach ~/attach.json "
                 f"--strategy {strategy} --n {n} --faulty {k} --mode {mode} --run {r} --decisions {decisions} "
                 f"--slow-s {slow_s} {extra} --deployment oracle --out ~/e16out >> ~/logs/driver.log 2>&1",
                 timeout=7200)
        rejected = c.par(range(n), lambda i: int(c.ssh(
            v0 + i, f"grep -c {shlex.quote(reqai_stack.REJECTED_PROPOSAL)} ~/{attach['log']} || true",
            check=False).strip() or 0))
        d = c.out / "e16" / name
        d.mkdir(parents=True, exist_ok=True)
        (d / f"chain_{r}.json").write_text(json.dumps({**attach, "rejected_proposals": rejected}, indent=1))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sizes", default="4,7")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--decisions", type=int, default=100)
    ap.add_argument("--slow-s", type=float, default=2.0)
    ap.add_argument("--cells", default=None, help="comma-separated cell names; default the whole grid")
    ap.add_argument("--jobs", default=None, help="JSON file of supplementary jobs (see the module docstring)")
    a = ap.parse_args()
    out = Path(os.environ["CLUSTER_OUT"])
    c = Cluster(Path(os.environ["CLUSTER_INSTANCES"]), os.environ["CLUSTER_KEY"], out)
    sizes = [int(x) for x in a.sizes.split(",")]
    if a.jobs:
        jobs = json.loads(Path(a.jobs).read_text())
    else:
        if max(sizes) > len(c.nodes):
            raise SystemExit(f"need {max(sizes)} nodes, have {len(c.nodes)}")
        jobs = [{"cell": list(x), "runs": a.runs, "decisions": a.decisions}
                for x in grid_cells(sizes) if not a.cells or cell_name(*x) in a.cells.split(",")]
    info = setup(c, assemble_tools(out))
    (out / "setup.json").write_text(json.dumps(info, indent=1))
    try:
        for j in jobs:
            cell, wl, sh = tuple(j["cell"]), j.get("workload", "standard"), bool(j.get("site_host"))
            print("cell", cell_name(*cell, wl, sh), flush=True)
            run_cell(c, cell, j["runs"], j["decisions"], a.slow_s, wl, float(j.get("pace_ms", 0.0)), sh,
                     int(j.get("first_run", 0)), bool(j.get("sample_host")))
    finally:
        # results and logs back, whatever happened
        (out / "e16").mkdir(exist_ok=True)
        ssh_cmd = " ".join(shlex.quote(x) for x in c.ssh_base)
        subprocess.run(["rsync", "-az", "-e", ssh_cmd, f"ubuntu@{c.nodes[0]['pub']}:e16out/", str(out / "e16") + "/"],
                       check=False)
        for i in range(len(c.nodes)):
            subprocess.run(["rsync", "-az", "-e", ssh_cmd, f"ubuntu@{c.nodes[i]['pub']}:logs/",
                            str(out / "logs" / f"node{i}") + "/"], check=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
