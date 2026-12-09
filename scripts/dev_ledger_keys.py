"""Writer keys and the allowlist for the local dev ledger (ADR 0016).

    agents/.venv/bin/python scripts/dev_ledger_keys.py [--site replay] [--sites a,b]

Creates (once; existing keys are kept) one Ed25519 writer key per role in
the site's private runtime dir, `<authority.runtime_dir>/ledger/<role>.key`
(mode 0600, dir 0700), which is where agents/core/ledger.py looks by
default, and writes the allowlist naming their public keys to
build/dev-ledger/allowlist.json (public data, gitignored with build/). The
docker compose `cometbft` service mounts that file read-only and the DAAISA
ledger app reads it once, at InitChain. A chain keeps the allowlist it was
created with: after adding writers, reset the dev chain
(`docker compose rm -sf cometbft && docker volume rm daaisa-smartgrid_cometbft_daaisa_data`).

Roles and scopes: ledger.default_scopes(role, site), each entry declaring
its site. Per site in --sites: an audit writer (scope `audit.{site}.>`, key
`audit.key` for --site and `audit-<site>.key` for the others, which is
where agents/core/ledger.py looks for a site's audit key; `audit.key.site`
names the --site, so the shared key is never used for another site), an fl
writer and a decoy writer. Shared by the dev host: the model writer
(`model.{authority}.*`), the policy writer (`policy.{authority}.*`,
`policy.revoked.{authority}.*`) and the bench writer. A site with a
[reqai] section also gets the signer's decide writer (`decide.{site}.>`,
ADR 0019). Model and policy
records are written only with their authority's co-signature, so any
authority key works through these writers and none can occupy another's
keys (ADR 0016, ADR 0017).

Chain id pin (post-r10 security review). Readers that verify a write's
signature (ledger.verified_query, verify_provenance) check it against the
chain id they expect, never against the id the queried node reports. This
script records that id next to the keys (`<key dir>/chain_id`, 0600):
from --chain-id, else the chain's genesis file (--genesis, for a host that
runs `cometbft init` before making keys), else the running node
(--chain-rpc, default the site's governance.policy_ledger_rpc). When none
is available (the compose chain is created after the keys) run the script
again once the node is up. A recorded id is not replaced unless --repin is
given (after a dev chain reset).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agents.core import ledger  # noqa: E402
from agents.core.manifest import load_manifest, private_runtime_dir  # noqa: E402

SHARED_ROLES = ("model", "policy", "bench")
PER_SITE_ROLES = ("audit", "fl", "decoy")


def ensure_key(path: Path) -> str:
    if path.exists():
        return ledger.public_key_of(path)
    return ledger.generate_writer_key(path)


def _decides_on_ledger(site: str) -> bool:
    from agents.core import reqai
    try:
        return reqai.enabled(load_manifest(site))
    except (OSError, ValueError):
        return False


def build(site: str, sites: list[str], key_dir: Path | None = None) -> tuple[dict, Path]:
    manifest = load_manifest(site)
    key_dir = key_dir or private_runtime_dir(manifest) / "ledger"
    key_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    entries = []
    for role in SHARED_ROLES:
        pub = ensure_key(key_dir / f"{role}.key")
        entries.append(ledger.role_entry(f"dev-{role}", pub, role, site))
    for s in sites:
        for role in PER_SITE_ROLES:
            # the manifest's own site uses <role>.key (the client's default path)
            name = f"{role}.key" if s == site else f"{role}-{ledger.site_segment(s)}.key"
            pub = ensure_key(key_dir / name)
            if s == site and role in ledger.SITE_KEYED_ROLES:
                # the shared key names its site, so no other manifest is given it
                # (agents/core/ledger.py _site_key_path)
                marker = key_dir / (name + ledger.SHARED_KEY_SITE_SUFFIX)
                if not marker.exists() or marker.read_text().strip() != s:
                    marker.write_text(s + "\n")
            entries.append(ledger.role_entry(f"dev-{role}-{s}", pub, role, s))
        if _decides_on_ledger(s):
            # WS18, ADR 0019: the site signer's key for decision requests
            # (scope decide.{site}.>); only for a site with a [reqai] section
            name = "decide.key" if s == site else f"decide-{ledger.site_segment(s)}.key"
            pub = ensure_key(key_dir / name)
            if s == site:
                (key_dir / (name + ledger.SHARED_KEY_SITE_SUFFIX)).write_text(s + "\n")
            entries.append(ledger.role_entry(f"dev-decide-{s}", pub, "decide", s))
    return ledger.make_allowlist(entries), key_dir


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--site", default="replay", help="manifest whose runtime dir holds the keys")
    ap.add_argument("--sites", default="replay,cosim-ieee13,hil-selftest,site-0,site-1,site-2,site-3,site-4,site-5",
                    help="sites that get their own fl and decoy writer (default: every dev site, the E13 participants included)")
    ap.add_argument("--key-dir", type=Path, default=None)
    ap.add_argument("--allowlist", type=Path, default=ROOT / "build" / "dev-ledger" / "allowlist.json")
    ap.add_argument("--chain-id", default=None, help="the chain id to pin")
    ap.add_argument("--genesis", type=Path, default=None, help="read the chain id to pin from this genesis.json")
    ap.add_argument("--chain-rpc", default=None,
                    help="read the chain id to pin from this node (default: governance.policy_ledger_rpc)")
    ap.add_argument("--repin", action="store_true", help="replace a recorded chain id (after a chain reset)")
    args = ap.parse_args()
    sites = [s for s in args.sites.split(",") if s]
    if args.site not in sites:
        sites.insert(0, args.site)
    allowlist, key_dir = build(args.site, sites, args.key_dir)
    args.allowlist.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(allowlist, indent=1, sort_keys=True) + "\n"
    existed = args.allowlist.exists()
    changed = existed and args.allowlist.read_text() != text
    args.allowlist.write_text(text)
    print(f"writer keys in {key_dir}; allowlist {args.allowlist} ({len(allowlist['writers'])} writers)"
          + ("; CHANGED: reset the dev chain for it to take effect" if changed else "; new" if not existed else "; unchanged"))
    return pin_chain(args, key_dir)


def pin_chain(args, key_dir: Path) -> int:
    pin = key_dir / ledger.CHAIN_PIN_FILE
    chain, source = args.chain_id, "--chain-id"
    if chain is None and args.genesis is not None:
        chain, source = json.loads(args.genesis.read_text())["chain_id"], str(args.genesis)
    if chain is None:
        rpc = args.chain_rpc
        if rpc is None:
            from agents.core.policy_hub import policy_ledger_rpc
            rpc = policy_ledger_rpc(load_manifest(args.site))
        for ep in ledger.endpoints(rpc):
            try:
                chain, source = ledger.node_identity(ep, timeout_s=2.0)[0], ep
                break
            except Exception:
                continue
    current = ledger._read_chain_pin(pin)
    if chain is None:
        print(f"chain id: {current!r} recorded in {pin}" if current else
              f"chain id: none recorded in {pin} and no chain reachable; run again once the node is up "
              f"(verified ledger reads refuse until then)")
        return 0
    if current and current != chain and not args.repin:
        print(f"chain id: {pin} records {current!r}, {source} reports {chain!r}; kept (pass --repin after a "
              f"chain reset)", file=sys.stderr)
        return 1
    if current != chain:
        ledger.write_chain_pin(chain, pin)
    print(f"chain id: {chain!r} ({source}) recorded in {pin}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
