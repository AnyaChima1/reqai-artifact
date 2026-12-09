"""A stub CometBFT RPC server that enforces the DAAISA ledger app's rules
(ADR 0016) in Python, for unit tests that need no running ledger.

Rules mirrored from coordination/cometbft_daaisa/daaisa_app.go: no "val="
transactions, a signed JSON envelope in canonical encoding from an
allowlisted writer inside its scopes (with the {self}, {site} and
{authority} identity tokens and authority co-signatures), write-once keys,
provenance under `_w.<key>`. The Go tests are the
authority for the real app; `test_ledger_app.py` runs the same client
against the compose ledger when it is up.

    with StubLedger(allowlist) as stub:   # stub.url, stub.txs, stub.store
        ...
"""
from __future__ import annotations

import base64
import http.server
import json
import threading

import pytest

from agents.core import ledger

CHAIN_ID = "stub-chain"


def check_tx(tx: bytes, allowlist: dict, store: dict, chain: str = CHAIN_ID) -> tuple[int, str, dict | None]:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if tx.startswith(b"val="):
        return 7, "validator transactions are refused", None
    fields = {"key", "value", "writer_pubkey", "sig"}
    try:
        env = json.loads(tx)
        assert isinstance(env, dict) and set(env) in (fields, fields | {"authority_pubkey", "authority_sig"})
        assert all(isinstance(v, str) and v for v in env.values())
    except Exception:
        return 2, "not a signed write envelope", None
    if tx != json.dumps(env, sort_keys=True, separators=(",", ":")).encode():
        return 2, "envelope not in canonical encoding", None
    key = env["key"]
    if not ledger.KEY_RE.match(key):
        return 2, "bad key", None
    writer = next((w for w in allowlist.get("writers", []) if w["pubkey"].lower() == env["writer_pubkey"].lower()), None)
    if writer is None:
        return 3, "writer not on the allowlist", None
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(env["writer_pubkey"])).verify(
            bytes.fromhex(env["sig"]), ledger.signing_message(chain, key, env["value"]))
    except (InvalidSignature, ValueError):
        return 4, "bad signature", None
    authority = None
    if "authority_pubkey" in env:
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(env["authority_pubkey"])).verify(
                bytes.fromhex(env["authority_sig"]),
                ledger.authority_signing_message(chain, key, env["value"], env["writer_pubkey"]))
        except (InvalidSignature, ValueError):
            return 4, "bad authority signature", None
        authority = env["authority_pubkey"].lower()
    if not any(ledger.scope_matches(s, key, self_pubkey=env["writer_pubkey"], site=writer.get("site"),
                                    authority=authority) for s in writer["scopes"]):
        return 9, "key outside the writer's scopes", None
    if key in store:
        return 6, "key exists (write-once)", None
    return 0, "", {**env, "writer": writer["name"], "site": writer.get("site")}


class StubLedger:
    def __init__(self, allowlist: dict | None = None):
        self.allowlist = allowlist or ledger.make_allowlist([])
        self.chain = CHAIN_ID          # a test may change it (a reset chain)
        self.store: dict[str, str] = {}
        self.provenance: dict[str, dict] = {}
        self.txs: list[tuple[str, object]] = []     # accepted (key, decoded value)
        self.rejected: list[tuple[int, str]] = []
        self.height = 0
        self.lock = threading.Lock()
        stub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                result = stub.handle(body["method"], body.get("params") or {})
                payload = json.dumps({"jsonrpc": "2.0", "id": 0, "result": result}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def handle(self, method: str, params: dict) -> dict:
        with self.lock:
            if method == "status":
                return {"node_info": {"network": self.chain}, "sync_info": {"latest_block_height": str(self.height)}}
            if method == "broadcast_tx_commit":
                tx = base64.b64decode(params["tx"])
                code, log, env = check_tx(tx, self.allowlist, self.store, self.chain)
                if code:
                    self.rejected.append((code, log))
                    return {"check_tx": {"code": code, "log": log}, "tx_result": {}, "height": "0", "hash": ""}
                self.height += 1
                self.store[env["key"]] = env["value"]
                prov = {"writer": env["writer"], "writer_pubkey": env["writer_pubkey"].lower(),
                        "sig": env["sig"], "height": self.height}
                if env.get("site"):
                    prov["site"] = env["site"]
                if env.get("authority_pubkey"):
                    prov["authority_pubkey"] = env["authority_pubkey"].lower()
                    prov["authority_sig"] = env["authority_sig"]
                self.provenance[env["key"]] = prov
                self.txs.append((env["key"], ledger.decode_value(env["value"])))
                return {"check_tx": {"code": 0}, "tx_result": {"code": 0}, "height": str(self.height), "hash": "AB"}
            if method == "abci_query":
                if params.get("path") == "/daaisa/allowlist":
                    raw = json.dumps(self.allowlist)
                else:
                    k = bytes.fromhex(params["data"]).decode()
                    if k.startswith(ledger.PROVENANCE_PREFIX):
                        p = self.provenance.get(k[len(ledger.PROVENANCE_PREFIX):])
                        raw = json.dumps(p) if p else None
                    else:
                        raw = self.store.get(k)
                value = base64.b64encode(raw.encode()).decode() if raw else None
                return {"response": {"value": value, "height": str(self.height)}}
            return {}

    def __enter__(self) -> "StubLedger":
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *a) -> None:
        self.server.shutdown()
        self.server.server_close()


def writer_keys(tmp_path, site: str = "replay", roles=("audit", "model", "policy", "fl", "decoy", "bench")):
    """One key per role under tmp_path/keys and the allowlist naming them."""
    entries = []
    for role in roles:
        pub = ledger.generate_writer_key(tmp_path / "keys" / f"{role}.key")
        entries.append(ledger.role_entry(f"{site}-{role}", pub, role, site))
    return tmp_path / "keys", ledger.make_allowlist(entries)


@pytest.fixture
def signed_ledger(tmp_path, monkeypatch):
    """A StubLedger whose allowlist names fresh per-role keys, with the
    environment pointing the client at both (DAAISA_LEDGER_RPC,
    DAAISA_LEDGER_KEY_DIR)."""
    for var in list(__import__("os").environ):
        if var.startswith("DAAISA_LEDGER_WRITER_KEY"):
            monkeypatch.delenv(var)
    key_dir, allowlist = writer_keys(tmp_path)
    monkeypatch.setenv("DAAISA_LEDGER_KEY_DIR", str(key_dir))
    monkeypatch.delenv("DAAISA_LEDGER_CHAIN_ID", raising=False)
    ledger.write_chain_pin(CHAIN_ID, key_dir / ledger.CHAIN_PIN_FILE)   # what dev_ledger_keys.py records
    ledger.reset_writers()
    with StubLedger(allowlist) as stub:
        monkeypatch.setenv("DAAISA_LEDGER_RPC", stub.url)
        monkeypatch.delenv("COMETBFT_LEDGER_RPC", raising=False)
        stub.key_dir = key_dir
        yield stub
    ledger.reset_writers()
