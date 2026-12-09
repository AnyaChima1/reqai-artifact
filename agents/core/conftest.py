"""Shared fixtures for the core tests.

Policy registry ledger (ADR 0017). Dispatch accepts an "allow" only for a
policy version the policy authority registered on a ledger. The unit tests
must not depend on the state of the standing dev chain (whose writer
allowlist is set when the chain is created, ADR 0016), so for this test
session the policy registry points at an in-process ledger that speaks the
same JSON-RPC (status, broadcast_tx_commit, abci_query) and the DAAISA
write format, is write-once like the DAAISA app, and does not check writer
signatures. Audit and model-registry tests keep using the real node at
127.0.0.1:26657. Set DAAISA_TEST_REAL_POLICY_LEDGER=1 to run against the
real node instead (it then needs a policy writer key, scripts/dev_ledger_keys.py).
"""
from __future__ import annotations

import base64
import http.server
import json
import os
import tempfile
import threading

import pytest


class FakeLedger:
    def __init__(self):
        self.store: dict[str, str] = {}
        self.height = 0
        self.lock = threading.Lock()
        self.down = False
        self.node_id = None              # reported in status when set (a real node's id)
        # None: report the chain this process pins (ledger.expected_chain_id),
        # as a site's own policy ledger does; a test sets a string to model a
        # node on another chain
        self.chain = None
        ledger = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(n))
                if ledger.down:
                    self.send_response(503)
                    self.end_headers()
                    return
                result = ledger.call(req.get("method"), req.get("params") or {})
                body = json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": result}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def call(self, method: str, params: dict) -> dict:
        if method == "status":
            info = {"network": self.chain if self.chain is not None else _pinned_chain()}
            if self.node_id:
                info["id"] = self.node_id
            return {"node_info": info, "sync_info": {"latest_block_height": str(self.height)}}
        if method == "broadcast_tx_commit":
            tx = base64.b64decode(params["tx"]).decode()
            try:
                env = json.loads(tx)
                key, value, writer = env["key"], env["value"], env.get("writer_pubkey")
                authority = env.get("authority_pubkey")
            except (ValueError, KeyError, TypeError):
                key, _, value = tx.partition("=")
                writer = authority = None
            with self.lock:
                if key in self.store:
                    return {"check_tx": {"code": 6, "log": "key exists"}, "tx_result": {"code": 0},
                            "height": str(self.height), "hash": "00"}
                self.height += 1
                self.store[key] = value
                prov = {"writer_pubkey": writer, "height": self.height, "sig": ""}
                if authority:
                    prov["authority_pubkey"] = authority.lower()
                self.store["_w." + key] = json.dumps(prov)
            return {"check_tx": {"code": 0}, "tx_result": {"code": 0}, "height": str(self.height), "hash": "00"}
        if method == "abci_query":
            key = bytes.fromhex(params.get("data", "")).decode()
            with self.lock:
                v = self.store.get(key)
            return {"response": {"value": base64.b64encode(v.encode()).decode() if v is not None else None}}
        return {}

    def close(self):
        self.server.shutdown()


def _pinned_chain() -> str:
    from agents.core import ledger
    try:
        return ledger.expected_chain_id() or "fake-policy-chain"
    except ledger.LedgerAuthError:
        return "fake-policy-chain"


@pytest.fixture(scope="session", autouse=True)
def policy_registry_ledger():
    if os.environ.get("DAAISA_TEST_REAL_POLICY_LEDGER") == "1":
        yield None
        return
    fake = FakeLedger()
    key_dir = tempfile.mkdtemp(prefix="daaisa-policy-writer-")
    from agents.core import ledger
    key_path = os.path.join(key_dir, "policy.key")
    ledger.generate_writer_key(key_path)
    saved = {k: os.environ.get(k) for k in ("DAAISA_POLICY_LEDGER_RPC", "DAAISA_LEDGER_WRITER_KEY_POLICY")}
    os.environ["DAAISA_POLICY_LEDGER_RPC"] = fake.url
    os.environ["DAAISA_LEDGER_WRITER_KEY_POLICY"] = key_path
    ledger.reset_writers()
    try:
        yield fake
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        fake.close()


@pytest.fixture
def fake_ledger(policy_registry_ledger):
    """A fresh in-process ledger for one test (policy registry semantics)."""
    led = FakeLedger()
    yield led
    led.close()


# --- a throwaway OPA sidecar (ADR 0017 tests) -----------------------------------

def _free_port() -> int:
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class OpaSandbox:
    """A private OPA container with the repository policy, the system
    authorization policy and its own tokens, so tests that replace policy
    never touch the shared sidecar on 8181."""

    def __init__(self):
        import subprocess
        import time
        from pathlib import Path

        import requests

        from agents.core.governance import ensure_opa_tokens
        from agents.core.manifest import REPO_ROOT
        self.dir = tempfile.mkdtemp(prefix="daaisa-opa-", dir="/tmp")
        self.tokens = ensure_opa_tokens(self.dir)
        self.port = _free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.name = f"daaisa-opa-test-{self.port}"
        cmd = ["docker", "run", "-d", "--rm", "--name", self.name, "-p", f"127.0.0.1:{self.port}:8181",
               "-v", f"{REPO_ROOT / 'governance/policies'}:/policies:ro",
               "-v", f"{REPO_ROOT / 'governance/system'}:/authz:ro",
               "-v", f"{Path(self.dir) / 'authz-data'}:/tokens:ro",
               "openpolicyagent/opa:1.18.1-static", "run", "--server", "--addr", "0.0.0.0:8181",
               "--authentication=token", "--authorization=basic", "/policies", "/authz",
               "daaisa_opa_tokens:/tokens/tokens.json"]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if out.returncode != 0:
            raise RuntimeError(out.stderr)
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                if requests.get(f"{self.url}/health", timeout=0.5).ok:
                    break
            except requests.RequestException:
                time.sleep(0.2)
        else:
            self.close()
            raise RuntimeError("throwaway OPA did not start")
        self.reader = Path(self.tokens["reader"]).read_text().strip()
        self.writer = Path(self.tokens["writer"]).read_text().strip()

    def session(self, role: str):
        import requests
        s = requests.Session()
        s.headers["Authorization"] = f"Bearer {self.reader if role == 'read' else self.writer}"
        return s

    def close(self):
        import subprocess
        subprocess.run(["docker", "rm", "-f", self.name], capture_output=True, timeout=60)


def _docker_ok() -> bool:
    import shutil
    import subprocess
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "info"], capture_output=True, timeout=30).returncode == 0


@pytest.fixture(scope="module")
def opa_sandbox():
    """Points this module's governance traffic at a throwaway OPA (endpoint
    and token files through the environment) and stops it afterwards."""
    if not _docker_ok():
        pytest.skip("docker not available")
    box = OpaSandbox()
    saved = {k: os.environ.get(k) for k in
             ("DAAISA_OPA_ENDPOINTS", "DAAISA_OPA_READ_TOKEN_FILE", "DAAISA_OPA_WRITE_TOKEN_FILE")}
    os.environ["DAAISA_OPA_ENDPOINTS"] = box.url
    os.environ["DAAISA_OPA_READ_TOKEN_FILE"] = box.tokens["reader"]
    os.environ["DAAISA_OPA_WRITE_TOKEN_FILE"] = box.tokens["writer"]
    try:
        yield box
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        box.close()


# --- prefreeze: a missing service is a failure, not a skip -------------------------

# Skip reasons that stay skips under DAAISA_REQUIRE_SERVICES=1 (a test that
# needs another venv, not a service). scripts/prefreeze_check.sh applies the
# same rule to the whole suite from the JUnit report.
REQUIRE_SERVICES_ALLOWED_SKIPS = ("opendssdirect not installed",)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    if os.environ.get("DAAISA_REQUIRE_SERVICES") != "1":
        return
    rep = outcome.get_result()
    if not rep.skipped or getattr(rep, "wasxfail", None) is not None:
        return
    reason = rep.longrepr[2] if isinstance(rep.longrepr, tuple) and len(rep.longrepr) == 3 else str(rep.longrepr)
    if any(a in reason for a in REQUIRE_SERVICES_ALLOWED_SKIPS):
        return
    rep.outcome = "failed"
    rep.longrepr = f"DAAISA_REQUIRE_SERVICES=1: skipped tests fail here ({reason})"
