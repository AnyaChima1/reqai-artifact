"""E6 on separate hardware, and E2 over a WAN ledger (PLAN.md E6, E2).

Runs under scripts/oracle/cluster.sh, which launches the instances and
terminates them afterwards:

  scripts/oracle/cluster.sh 16 results/e6_cluster/<commit> \
      agents/.venv/bin/python -m agents.evaluation.e6_cluster

Every validator is its own Oracle Ampere A1 instance with a substation-WAN
delay on its network interface (netem 30 ms +/- 20 ms normal, the model of
the earlier finality sweeps), running CometBFT v0.38.12 with the DAAISA
ledger app (ADR 0016, --cometbft-binary from coordination/cometbft_daaisa/
build.sh; default build/cometbft-0.38.12-daaisa-linux-arm64), the build the
system under test uses. The harness makes a bench writer key (scope e6.>)
and an audit writer key for site replay (scope audit.{site}.>, for E2 on
node 0) under
CLUSTER_OUT/keys and puts their allowlist into every validator's genesis.
`--proxy-app kvstore` with the upstream binary reproduces the pre-ADR 0016
setup. For each cluster size n in 4, 7, 10, 13, 16 (f = floor((n-1)/3)):

  authz         on the running cluster: a validator transaction, an unsigned
                write, a forged signature, an unlisted writer, an overwrite
                and a write outside the writer's scope are each refused with
                the app's code, a valid write commits, its stored value and
                provenance verify, and the validator set is unchanged
                (agents/core/ledger.py authz_probe); rows only if all pass
  finality      200 sequential commits through the core ledger client
                (agents/core/ledger.py, as the audit sink uses it)
  crash at f    3 trials: f validators SIGKILLed at once; the cluster must
                keep committing (20 commits); the killed nodes restart and
                catch up
  crash at f+1  1 trial: the cluster must stop committing (safety over
                liveness) and resume once the nodes restart
  equivocation  f validators each get a second process with the same key
                and a new node identity on another host; the honest nodes
                must commit evidence naming each one, and safety must hold
  safety        every node's block hash at every height compared across
                nodes, over the whole phase

E2 WAN runs at n = 4 on node 0 (scripts/oracle/e1_remote.sh e2wan): the
consensus-in-loop strategy commits before acting through node 0's own RPC,
so only validator-to-validator traffic crosses the delayed links.

Results: CLUSTER_OUT/e6_cluster.json (+ per-phase raw files), and the E2
WAN result files from node 0 under CLUSTER_OUT/e2wan/. Registry rows:
  agents/.venv/bin/python -m agents.evaluation.e6_cluster --record CLUSTER_OUT
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import os
import random
import re
import shlex
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

SIZES = (4, 7, 10, 13, 16)
CMT_URL = "https://github.com/cometbft/cometbft/releases/download/v0.38.12/cometbft_0.38.12_linux_arm64.tar.gz"
NETEM = "delay 30ms 20ms distribution normal"
FINALITY_N = 200
CRASH_TRIALS = 3
STEPS = ("authz", "finality", "e2", "crash", "halt", "equivocation")   # safety is always checked
OPTS = {"binary": None, "only": set(STEPS), "proxy_app": "daaisa"}
DAAISA_BINARY = ROOT / "build" / "cometbft-0.38.12-daaisa-linux-arm64"


def daaisa() -> bool:
    return OPTS["proxy_app"].startswith("daaisa")


def writer_keys(out: Path) -> dict:
    """Writer keys for this run and their allowlist (ADR 0016): bench and
    audit for E6, and site replay's full dev key set (keys/e2, made as
    scripts/dev_ledger_keys.py makes it) for E2 on node 0, which registers
    policy versions and writes audit like a local E1 run. Without the e2
    set, E2 WAN failed on dsn-core-r11 (no policy writer key)."""
    from agents.core import ledger
    from scripts.dev_ledger_keys import build
    keys = out / "keys"
    entries = []
    for role in ("bench", "audit"):
        path = keys / f"{role}.key"
        pub = ledger.public_key_of(path) if path.exists() else ledger.generate_writer_key(path)
        entries.append(ledger.role_entry(f"e6-{role}", pub, role, "replay"))
    e2, _ = build("replay", ["replay"], keys / "e2")
    entries += [w for w in e2["writers"] if w["pubkey"] not in {e["pubkey"] for e in entries}]
    allowlist = ledger.make_allowlist(entries)
    (out / "allowlist.json").write_text(json.dumps(allowlist, indent=1))
    return allowlist


def want(step: str) -> bool:
    return step in OPTS["only"]


class Cluster:
    def __init__(self, inst_file: Path, key: str, out: Path):
        self.nodes = []
        for line in inst_file.read_text().split("\n"):
            if line.strip():
                idx, iid, pub, priv = line.split()
                self.nodes.append({"idx": int(idx), "iid": iid, "pub": pub, "priv": priv})
        self.key, self.out = key, out
        # a known_hosts file per run: Oracle reuses public IPs, and a stale
        # entry in the user's file makes ssh refuse a fresh instance
        self.kh = ["-o", f"UserKnownHostsFile={out / 'known_hosts'}", "-o", "StrictHostKeyChecking=accept-new"]
        self.ssh_base = ["ssh", "-i", key, *self.kh, "-o", "ConnectTimeout=15",
                         "-o", "ServerAliveInterval=30", "-o", "BatchMode=yes"]

    def ssh(self, i: int, cmd: str, timeout: float = 600, check: bool = True) -> str:
        last = None
        for attempt in range(4):
            p = subprocess.run(self.ssh_base + [f"ubuntu@{self.nodes[i]['pub']}", cmd],
                               capture_output=True, text=True, timeout=timeout)
            if p.returncode != 255:           # 255: ssh itself failed; retry
                if check and p.returncode:
                    raise RuntimeError(f"node {i}: {cmd[:80]!r} exit {p.returncode}: {p.stderr[-400:]}")
                return p.stdout
            last = p.stderr
            time.sleep(5 * (attempt + 1))
        raise RuntimeError(f"node {i}: ssh failed: {last}")

    def scp_to(self, i: int, src: str, dst: str) -> None:
        subprocess.run(["scp", "-q", "-i", self.key, *self.kh, src,
                        f"ubuntu@{self.nodes[i]['pub']}:{dst}"], check=True, timeout=300)

    def scp_from(self, i: int, src: str, dst: str) -> None:
        subprocess.run(["scp", "-q", "-i", self.key, *self.kh,
                        f"ubuntu@{self.nodes[i]['pub']}:{src}", dst], check=True, timeout=300)

    def par(self, idxs, fn):
        with cf.ThreadPoolExecutor(max_workers=16) as ex:
            return list(ex.map(fn, idxs))


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else None


def summarize(lat):
    return {"n": len(lat), "p50_s": pct(lat, 0.5), "p95_s": pct(lat, 0.95), "p99_s": pct(lat, 0.99),
            "max_s": max(lat) if lat else None, "mean_s": statistics.mean(lat) if lat else None}


def setup(c: Cluster) -> dict:
    if daaisa() and not OPTS["binary"]:
        if not DAAISA_BINARY.exists():
            raise SystemExit(f"{DAAISA_BINARY} missing: sh coordination/cometbft_daaisa/build.sh arm64")
        OPTS["binary"] = str(DAAISA_BINARY)
    allowlist = writer_keys(c.out) if daaisa() else None

    def node(i):
        for _ in range(60):
            try:
                c.ssh(i, "true", timeout=30)
                break
            except Exception:
                time.sleep(5)
        if OPTS["binary"]:     # the ADR 0015 build (coordination/cometbft_daaisa/build.sh)
            c.scp_to(i, OPTS["binary"], "cometbft")
            c.ssh(i, "chmod +x ~/cometbft")
        else:
            c.ssh(i, f"[ -x ~/cometbft ] || (curl -sSL -o /tmp/c.tgz {CMT_URL} && tar -xzf /tmp/c.tgz -C ~ cometbft)")
        # Oracle's Ubuntu image rejects all but ssh; open P2P (26656) and the
        # equivocating duplicate's port (7000), both NSG-limited to members
        c.ssh(i, "sudo iptables -I INPUT -p tcp --dport 26656 -j ACCEPT && "
                 "sudo iptables -I INPUT -p tcp --dport 7000 -j ACCEPT")
        c.ssh(i, f"IF=$(ip route show default | awk '{{print $5; exit}}') && sudo tc qdisc replace dev $IF root netem {NETEM}"
                 " && tc qdisc show dev $IF")
        c.scp_to(i, str(ROOT / "scripts/oracle/e6_node.py"), "e6_node.py")
        return c.ssh(i, "~/cometbft version").strip()
    versions = c.par(range(len(c.nodes)), node)
    # node 0 carries the harness (E2 and the core ledger client)
    excl = ["--exclude", ".git", "--exclude", "*.venv", "--exclude", "results", "--exclude", "legacy",
            "--exclude", "node_modules", "--exclude", "simulation/network_harness/traces", "--exclude", "*artifacts*"]
    ssh_cmd = " ".join(shlex.quote(a) for a in c.ssh_base)
    pub0 = c.nodes[0]["pub"]
    subprocess.run(["rsync", "-az", "-e", ssh_cmd, *excl, "agents", "sites", "governance", "scripts", "hil",
                    "pytest.ini", f"ubuntu@{pub0}:daaisa/"], cwd=ROOT, check=True)
    subprocess.run(["rsync", "-az", "-e", ssh_cmd, "agents/perception/eval/artifacts_stackedgru_feeder_retrain",
                    f"ubuntu@{pub0}:daaisa/agents/perception/eval/"], cwd=ROOT, check=True)
    if daaisa():
        c.ssh(0, "mkdir -p ~/e6keys/e2 && chmod 700 ~/e6keys ~/e6keys/e2")
        for f in ("keys/bench.key", "keys/audit.key", "allowlist.json"):
            c.scp_to(0, str(c.out / f), f"e6keys/{Path(f).name}")
        for f in sorted((c.out / "keys" / "e2").iterdir()):
            c.scp_to(0, str(f), f"e6keys/e2/{f.name}")
        c.ssh(0, "chmod 600 ~/e6keys/*.key ~/e6keys/allowlist.json ~/e6keys/e2/*")
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    c.ssh(0, f"cd daaisa && echo {commit} > COMMIT && bash scripts/oracle/e1_remote.sh setup", timeout=3000)
    netem = c.ssh(0, "IF=$(ip route show default | awk '{print $5; exit}') && tc qdisc show dev $IF").strip()
    rtt = {}
    for j in range(1, len(c.nodes)):
        rtt[j] = c.ssh(0, f"ping -c 10 -q {c.nodes[j]['priv']} | tail -1").strip()
    binary = OPTS["binary"]
    return {"cometbft_versions": sorted(set(versions)), "netem": netem, "rtt_from_node0": rtt, "commit": commit,
            "cometbft_binary": ("DAAISA build (ADR 0015, 0016), sha256 " +
                                __import__("hashlib").sha256(open(binary, "rb").read()).hexdigest())
            if binary else "upstream release v0.38.12", "steps": sorted(OPTS["only"]),
            "ledger_app": OPTS["proxy_app"],
            "allowlist_sha256": __import__("hashlib").sha256(json.dumps(allowlist, sort_keys=True).encode()).hexdigest()
            if allowlist else None}


def start(c: Cluster, i: int, n: int) -> None:
    c.ssh(i, f"nohup ~/cometbft start --home tn/node{i} --proxy_app={OPTS['proxy_app']} --rpc.laddr=tcp://127.0.0.1:26657 "
             f"--p2p.laddr=tcp://0.0.0.0:26656 >> cmt_n{n}.log 2>&1 < /dev/null &")


def kill(c: Cluster, i: int, pattern: str = "cometbft start --home tn/") -> None:
    # "[c]ometbft": the remote shell's own command line holds the pattern, and
    # a plain pkill -f would kill that shell (ssh exit 255, no stderr)
    c.ssh(i, f"pkill -9 -f {shlex.quote('[' + pattern[0] + ']' + pattern[1:])} || true")


def height(c: Cluster, i: int) -> int:
    try:
        return int(c.ssh(i, "python3 e6_node.py height", timeout=30).strip())
    except Exception:
        return -1


def wait_height(c: Cluster, i: int, target: int, timeout_s: float) -> int:
    deadline, h = time.time() + timeout_s, -1
    while time.time() < deadline:
        h = height(c, i)
        if h >= target:
            break
        time.sleep(2)
    return h


def commit(c: Cluster, count: int, tag: str, timeout_s: float = 10.0) -> dict:
    out = c.ssh(0, f"cd daaisa && $HOME/venv/bin/python ~/e6_node.py commit {count} {tag} {timeout_s}",
                timeout=count * (timeout_s + 5) + 60)
    return json.loads(out.strip().splitlines()[-1])


def phase(c: Cluster, n: int, rng: random.Random, e2: bool, res: dict) -> dict:
    """Fills res step by step, so a failure keeps what was measured."""
    f = (n - 1) // 3
    res.update({"n": n, "f": f})
    idx = list(range(n))
    c.par(range(len(c.nodes)), lambda i: (kill(c, i, "cometbft start"), c.ssh(i, "rm -rf tn tn.tgz dup*")))
    hosts = " ".join(f"--hostname {c.nodes[i]['priv']}" for i in idx)
    c.ssh(0, f"~/cometbft testnet --v {n} --o tn {hosts} >/dev/null && for i in $(seq 0 {n - 1}); do "
             "sed -i -e 's/^timeout_commit = .*/timeout_commit = \"1s\"/' "
             "-e 's/^addr_book_strict = .*/addr_book_strict = false/' tn/node$i/config/config.toml; done && "
             + (f"python3 e6_node.py set-allowlist tn {n} e6keys/allowlist.json && " if daaisa() else "")
             + "tar -czf tn.tgz tn")
    local = str(c.out / f".tn_n{n}.tgz")
    c.scp_from(0, "tn.tgz", local)
    c.par(idx[1:], lambda i: (c.scp_to(i, local, "tn.tgz"), c.ssh(i, "tar -xzf tn.tgz")))
    c.par(idx, lambda i: start(c, i, n))
    res["start_height"] = wait_height(c, 0, 5, 180)
    res["peers_node0"] = int(c.ssh(0, "curl -sf 127.0.0.1:26657/net_info | python3 -c "
                                      "'import json,sys; print(json.load(sys.stdin)[\"result\"][\"n_peers\"])'").strip())
    h0 = height(c, 0)

    if want("authz") and daaisa():
        out = c.ssh(0, "cd daaisa && $HOME/venv/bin/python ~/e6_node.py authz", timeout=600)
        res["authz"] = json.loads(out.strip().splitlines()[-1])

    if want("finality"):
        fin = commit(c, FINALITY_N, f"fin{n}")
        res["finality"] = {**summarize(fin["latencies_s"]), "failures": len(fin["failures"])}
        (c.out / f"finality_n{n}.json").write_text(json.dumps(fin))

    if e2 and want("e2"):
        c.ssh(0, "cd daaisa && bash scripts/oracle/e1_remote.sh e2wan", timeout=7200)
        (c.out / "e2wan").mkdir(exist_ok=True)
        ssh_cmd = " ".join(shlex.quote(a) for a in c.ssh_base)
        subprocess.run(["rsync", "-az", "-e", ssh_cmd, f"ubuntu@{c.nodes[0]['pub']}:e1_results/",
                        str(c.out / "e2wan") + "/"], check=True)
        res["e2wan"] = "e2wan/"

    trials = []
    for t in range(CRASH_TRIALS if want("crash") else 0):
        victims = sorted(rng.sample(idx[1:], f))
        before = height(c, 0)
        c.par(victims, lambda i: kill(c, i))
        r = commit(c, 20, f"crash{n}-{t}", timeout_s=30.0)
        after = height(c, 0)
        c.par(victims, lambda i: start(c, i, n))
        caught = [wait_height(c, i, after, 240) >= after for i in victims]
        trials.append({"killed": victims, "committed": len(r["latencies_s"]), "of": 20,
                       "latency": summarize(r["latencies_s"]), "height_before": before, "height_after": after,
                       "killed_caught_up": sum(caught)})
    if trials:
        res["crash_at_f"] = trials
    if want("halt"):
        halt_phase(c, n, f, idx, rng, res)
    if want("equivocation"):
        equivocation_phase(c, n, f, res)
    safety_phase(c, n, idx, h0, res)
    return res


def halt_phase(c: Cluster, n: int, f: int, idx: list, rng: random.Random, res: dict) -> None:
    victims = sorted(rng.sample(idx[1:], f + 1))
    c.par(victims, lambda i: kill(c, i))
    time.sleep(10)
    hb = height(c, 0)
    r = commit(c, 3, f"halt{n}", timeout_s=10.0)
    time.sleep(20)
    ha = height(c, 0)
    c.par(victims, lambda i: start(c, i, n))
    resumed = wait_height(c, 0, ha + 3, 240)
    res["crash_at_f_plus_1"] = {"killed": victims, "height_during": [hb, ha], "committed_while_down": len(r["latencies_s"]),
                                "halted": ha - hb <= 1 and not r["latencies_s"], "resumed_height": resumed,
                                "resumed": resumed >= ha + 3}
    c.par(victims, lambda i: wait_height(c, i, resumed, 240))


DUP_CATCHUP_TIMEOUT_S = 900.0


def equivocation_invalid(out: Path, n: int, eq: dict) -> str | None:
    """Why an equivocation phase measured nothing, or None: a duplicate
    that never reached the live height signed nothing conflicting (runs
    before the catch-up wait carry no flag; their duplicate logs show the
    highest height each one committed)."""
    if eq.get("invalid"):
        return eq["invalid"]
    start = (eq.get("heights") or [None])[0]
    for e in eq.get("equivocators", []):
        log = out / f"dup{e['validator_index']}_n{n}.log"
        if start is None or not log.exists():
            continue
        top = max((int(m) for m in re.findall(r"finalizing commit of block +module=consensus height=(\d+)",
                                               log.read_text(errors="replace"))), default=-1)
        if top < start:
            return f"duplicate of validator {e['validator_index']} reached height {top}, window starts at {start}"
    return None


def equivocation_phase(c: Cluster, n: int, f: int, res: dict) -> None:
    # validator v = n-1-j gets a duplicate on host j (j < f <= n/3, so the hosts differ)
    eq = {"equivocators": []}
    if f >= 1:
        e_from = height(c, 0)
        for j in range(f):
            v = n - 1 - j
            addr = json.loads(c.ssh(j, f"cat tn/node{v}/config/priv_validator_key.json"))["address"]
            c.ssh(j, f"rm -rf dup{v} && cp -r tn/node{v} dup{v} && rm -f dup{v}/config/node_key.json && "
                     f"~/cometbft gen-node-key --home dup{v} >/dev/null 2>&1")
            # a separate call: "a && b && nohup c &" backgrounds the whole list,
            # which keeps ssh's stdout open and never returns
            # the duplicate's copied app database may be torn (copied while the
            # node ran): it runs the in-memory app, which rebuilds by replay
            dup_app = "daaisa_memory" if daaisa() else OPTS["proxy_app"]
            c.ssh(j, f"nohup ~/cometbft start --home dup{v} --proxy_app={dup_app} --rpc.laddr=tcp://127.0.0.1:{26667 + j} "
                     f"--p2p.laddr=tcp://0.0.0.0:7000 >> dup{v}.log 2>&1 < /dev/null &")
            eq["equivocators"].append({"validator_index": v, "address": addr, "dup_host": j})
        # each duplicate replays the chain from height 0 before it can sign at
        # the live height; a fixed wait was too short once the chain was long
        # (n = 4 on dsn-core-r12: the duplicate reached height 608 while the
        # window ran at 746 to 861, so it never equivocated). Wait for every
        # duplicate to come within 2 heights of node 0, then open the window.
        t_dup = time.time()
        deadline = t_dup + DUP_CATCHUP_TIMEOUT_S
        caught: dict[int, int] = {}
        while time.time() < deadline and len(caught) < f:
            live = height(c, 0)
            for j in range(f):
                if j in caught:
                    continue
                try:
                    st = json.loads(c.ssh(j, f"curl -s 127.0.0.1:{26667 + j}/status", timeout=30, check=False) or "{}")
                    h = int(st["result"]["sync_info"]["latest_block_height"])
                except (ValueError, KeyError, TypeError):
                    continue
                if live > 0 and h >= live - 2:
                    caught[j] = h
            time.sleep(5)
        eq["dup_catchup_s"] = round(time.time() - t_dup, 1)
        eq["dups_caught_up"] = len(caught)
        if len(caught) < f:
            eq["invalid"] = f"{f - len(caught)} of {f} duplicates did not reach the live height in " \
                            f"{DUP_CATCHUP_TIMEOUT_S:.0f} s"
        time.sleep(30)                       # a few live heights with the duplicates signing
        r = commit(c, 20, f"equiv{n}", timeout_s=30.0)
        for j in range(f):
            kill(c, j, f"cometbft start --home dup{n - 1 - j}")
            try:
                c.scp_from(j, f"dup{n - 1 - j}.log", str(c.out / f"dup{n - 1 - j}_n{n}.log"))
            except Exception:
                pass
        after = commit(c, 5, f"after-equiv{n}", timeout_s=30.0)
        failures = c.par(list(range(n)), lambda i: int(c.ssh(i, f"grep -c 'CONSENSUS FAILURE' cmt_n{n}.log || true",
                                                             check=False).strip() or 0))
        e_to = height(c, 0)
        ev = json.loads(c.ssh(0, f"python3 e6_node.py evidence {e_from} {e_to}", timeout=900))
        (c.out / f"evidence_n{n}.json").write_text(json.dumps(ev))
        named = {e["validator"] for e in ev}
        for e in eq["equivocators"]:
            e["evidence_committed"] = sum(x["validator"] == e["address"] for x in ev)
        eq.update({"heights": [e_from, e_to], "evidence_items": len(ev),
                   "all_named": all(e["address"] in named for e in eq["equivocators"]),
                   "committed_during": len(r["latencies_s"]), "of": 20,
                   "committed_after_stop": len(after["latencies_s"]), "after_of": 5,
                   "nodes_with_consensus_failure": sum(1 for x in failures if x)})
    res["equivocation"] = eq


def safety_phase(c: Cluster, n: int, idx: list, h0: int, res: dict) -> None:
    # every node, every height
    top = min(h for h in c.par(idx, lambda i: height(c, i)) if h > 0)
    maps = c.par(idx, lambda i: json.loads(c.ssh(i, f"python3 e6_node.py hashes 1 {top}", timeout=900)))
    conflicts = [h for h in range(1, top + 1) if len({m.get(str(h)) for m in maps} - {None}) > 1]
    missing = sum(1 for m in maps for h in range(1, top + 1) if str(h) not in m)
    res["safety"] = {"heights": top, "nodes": n, "conflicts": len(conflicts), "conflict_heights": conflicts[:20],
                     "missing_entries": missing, "first_height_this_phase": h0}


def record(out: Path) -> None:
    from agents.core.manifest import load_manifest
    from agents.evaluation import registry
    d = json.loads((out / "e6_cluster.json").read_text())
    st = d["setup"]
    comp = (f"CometBFT {','.join(st['cometbft_versions'])} ({st.get('cometbft_binary', 'upstream release')}), "
            f"{st.get('ledger_app', 'kvstore')} app, one Oracle Ampere A1 per validator, netem {NETEM}")
    pre = "R-E6c-eq" if set(st.get("steps", STEPS)) == {"equivocation"} else "R-E6c"
    rows = []
    for p in d["phases"]:
        n, f = p["n"], p.get("f", (p["n"] - 1) // 3)
        if p.get("error"):
            print(f"n={n}: phase error recorded in the result, steps after it missing: {p['error'][:160]}")
        if "authz" in p:
            a = p["authz"]
            refusals = [k for k, v in a["checks"].items() if v.get("expected") not in (None, 0)]
            if a.get("all_pass") and a.get("validator_set_unchanged"):
                rows.append({"id": f"{pre}-n{n}-authz", "quantity": f"E6 cluster n={n}: unauthorized ledger "
                             "transactions refused with the expected code (validator tx, unsigned, forged signature, "
                             f"unlisted writer, overwrite, out of scope) / attempted ({comp})",
                             "value": f"{len(refusals)}/{len(refusals)}", "n": len(refusals)})
            else:
                failed = [k for k, v in a["checks"].items() if not v["pass"]]
                print(f"n={n}: authz checks failed ({failed}, validator set unchanged: "
                      f"{a.get('validator_set_unchanged')}); no authz row recorded")
        if "finality" in p:
            fin = p["finality"]
            rows += [
                {"id": f"{pre}-n{n}-commit-p50", "quantity": f"E6 cluster n={n}: commit latency p50 ({comp})",
                 "value": fin["p50_s"], "unit": "s", "n": fin["n"]},
                {"id": f"{pre}-n{n}-commit-p99", "quantity": f"E6 cluster n={n}: commit latency p99", "value": fin["p99_s"],
                 "unit": "s", "n": fin["n"]},
                {"id": f"{pre}-n{n}-commit-failures", "quantity": f"E6 cluster n={n}: failed commits / attempted",
                 "value": f"{fin['failures']}/{FINALITY_N}", "n": FINALITY_N}]
        if "crash_at_f" in p:
            tr = p["crash_at_f"]
            rows += [
                {"id": f"{pre}-n{n}-crash-f", "quantity": f"E6 cluster n={n}: client commits within 30 s with f={f} "
                 f"validators killed at once, summed over trials ({comp})",
                 "value": f"{sum(t['committed'] for t in tr)}/{sum(t['of'] for t in tr)}", "n": len(tr)},
                {"id": f"{pre}-n{n}-crash-f-live", "quantity": f"E6 cluster n={n}: trials in which the chain kept "
                 f"advancing with f={f} killed and every killed node caught up after restart",
                 "value": f"{sum(t['height_after'] > t['height_before'] and t['killed_caught_up'] == f for t in tr)}/{len(tr)}",
                 "n": len(tr)}]
        if "crash_at_f_plus_1" in p:
            b = p["crash_at_f_plus_1"]
            rows.append({"id": f"{pre}-n{n}-crash-f1", "quantity": f"E6 cluster n={n}: f+1={f + 1} killed, cluster halts "
                         "and resumes after restart", "value": f"{int(b['halted'] and b['resumed'])}/1", "n": 1})
        eq = p.get("equivocation") or {}
        why = equivocation_invalid(out, n, eq)
        if why:
            print(f"n={n}: equivocation phase invalid ({why}); no equivocation rows recorded")
        elif eq.get("equivocators"):
            k = len(eq["equivocators"])
            rows += [
                {"id": f"{pre}-n{n}-equiv-evidence", "quantity": f"E6 cluster n={n}: equivocating validators with "
                 f"evidence committed on chain / equivocators ({comp})",
                 "value": f"{sum(e['evidence_committed'] > 0 for e in eq['equivocators'])}/{k}", "n": k},
                {"id": f"{pre}-n{n}-equiv-live", "quantity": f"E6 cluster n={n}: client commits during equivocation "
                 "/ attempted", "value": f"{eq['committed_during']}/{eq['of']}", "n": eq["of"]}]
            if "nodes_with_consensus_failure" in eq:
                rows += [
                    {"id": f"{pre}-n{n}-equiv-after", "quantity": f"E6 cluster n={n}: client commits after the "
                     "equivocators stop / attempted", "value": f"{eq['committed_after_stop']}/{eq['after_of']}",
                     "n": eq["after_of"]},
                    {"id": f"{pre}-n{n}-equiv-halted-nodes", "quantity": f"E6 cluster n={n}: nodes that logged "
                     "CONSENSUS FAILURE / nodes", "value": f"{eq['nodes_with_consensus_failure']}/{n}", "n": n}]
        if "safety" in p:
            s = p["safety"]
            rows.append({"id": f"{pre}-n{n}-safety", "quantity": f"E6 cluster n={n}: heights with conflicting block "
                         f"hashes across {s['nodes']} nodes / heights", "value": f"{s['conflicts']}/{s['heights']}",
                         "n": s["heights"]})
    registry.record("E6", rows, artifact=str((out / "e6_cluster.json").relative_to(ROOT)),
                    manifest_hash=load_manifest("replay").manifest_hash, measured_commit=st["commit"])
    print(f"recorded {len(rows)} E6 rows")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--record", type=Path, default=None, help="record registry rows from a finished run directory")
    ap.add_argument("--sizes", default=",".join(map(str, SIZES)))
    ap.add_argument("--seed", type=int, default=6)
    ap.add_argument("--cometbft-binary", default=None,
                    help=f"linux/arm64 cometbft to ship (default for the daaisa app: {DAAISA_BINARY.relative_to(ROOT)})")
    ap.add_argument("--proxy-app", default="daaisa", choices=("daaisa", "kvstore"),
                    help="ledger app; kvstore with no binary reproduces the upstream setup")
    ap.add_argument("--only", default=",".join(STEPS), help=f"steps to run, of {','.join(STEPS)} (safety always)")
    args = ap.parse_args()
    OPTS["binary"] = args.cometbft_binary
    OPTS["only"] = set(args.only.split(","))
    OPTS["proxy_app"] = args.proxy_app
    if args.record:
        record(args.record.resolve())
        return 0
    c = Cluster(Path(os.environ["CLUSTER_INSTANCES"]), os.environ["CLUSTER_KEY"], Path(os.environ["CLUSTER_OUT"]).resolve())
    sizes = [int(s) for s in args.sizes.split(",")]
    assert max(sizes) <= len(c.nodes), "more validators than instances"
    rng = random.Random(args.seed)
    result = {"experiment": "E6-cluster", "sizes": sizes, "seed": args.seed, "started": time.time()}
    result["setup"] = setup(c)
    result["phases"] = []
    for n in sizes:
        t0 = time.time()
        p = {"n": n}
        try:
            phase(c, n, rng, e2=(n == 4), res=p)
        except Exception as e:           # keep the other sizes and this phase's finished steps
            p["error"] = str(e)[:2000]
        p["duration_s"] = time.time() - t0
        result["phases"].append(p)
        (c.out / "e6_cluster.json").write_text(json.dumps(result, indent=1))
        print(json.dumps({k: p.get(k) for k in ("n", "finality", "crash_at_f_plus_1", "safety", "error")}, default=str),
              flush=True)
    result["finished"] = time.time()
    (c.out / "e6_cluster.json").write_text(json.dumps(result, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
