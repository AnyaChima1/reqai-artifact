"""Audit sink tests (PLAN.md WS1, WS5).

- submit() never blocks, even when the ledger is unreachable or slow;
- every submitted decision id is accounted for by reconcile(): committed,
  dropped (with a committed drop record) or dead-lettered, never silently
  missing;
- against the local CometBFT node (docker compose up cometbft), committed
  records are queryable by key.
"""
from __future__ import annotations

import http.server
import threading
import time

import pytest
import requests

from agents.core.audit import AuditRecord, AuditSink, new_decision_id
from agents.core.manifest import load_manifest

LEDGER = "http://127.0.0.1:26657"


def _ledger_up() -> bool:
    try:
        return requests.get(f"{LEDGER}/status", timeout=1).ok
    except requests.RequestException:
        return False


def _record(site, i=0):
    return AuditRecord(decision_id=new_decision_id(), kind="reflex", node_id="bus-634", site=site.name,
                       plant=site.plant, manifest_hash=site.manifest_hash, anomaly_score=0.9,
                       policy_verdict="allow", action_taken="isolate_node", extra={"i": i})


class _SlowHandler(http.server.BaseHTTPRequestHandler):
    delay_s = 3.0

    def do_POST(self):
        time.sleep(self.delay_s)
        self.send_response(500)
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.fixture
def slow_ledger():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SlowHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def test_submit_never_blocks_on_slow_ledger(slow_ledger, tmp_path):
    site = load_manifest("replay")
    sink = AuditSink(site, ledger_rpc=slow_ledger, dead_letter_path=tmp_path / "dl.jsonl",
                     ledger_retries=1, ledger_timeout_s=5.0)
    t0 = time.perf_counter()
    for i in range(200):
        sink.submit(_record(site, i))
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.5, f"200 submits took {elapsed:.3f}s against a 3s ledger"
    sink._stop.set()


def test_overflow_drops_are_accounted(tmp_path):
    site = load_manifest("replay")
    # unreachable ledger, tiny queue: most records overflow
    sink = AuditSink(site, ledger_rpc="http://127.0.0.1:9", maxsize=5,
                     dead_letter_path=tmp_path / "dl.jsonl", ledger_retries=1, ledger_timeout_s=0.2)
    ids = []
    for i in range(50):
        r = _record(site, i)
        ids.append(r.decision_id)
        sink.submit(r)
    assert sink.flush(timeout_s=60)
    rep = sink.reconcile(ids, query_ledger=False)
    assert rep["unexplained"] == [], rep
    assert rep["dropped"] + rep["dead_lettered"] == 50
    sink.close(1)


@pytest.mark.skipif(not _ledger_up(), reason="local CometBFT not running")
def test_committed_records_are_queryable(tmp_path):
    site = load_manifest("replay")
    sink = AuditSink(site, ledger_rpc=LEDGER, dead_letter_path=tmp_path / "dl.jsonl")
    ids = []
    for i in range(20):
        r = _record(site, i)
        ids.append(r.decision_id)
        sink.submit(r)
    assert sink.flush(timeout_s=120)
    rep = sink.reconcile(ids, query_ledger=True)
    assert rep["on_ledger"] == 20 and rep["unexplained"] == [], rep
    sink.close(1)


@pytest.mark.skipif(not _ledger_up(), reason="local CometBFT not running")
def test_burst_is_batched_and_fully_committed(tmp_path):
    """dsn-core-r1: a burst of 300 decisions from one sink is committed in
    batches, every record queryable by reconciliation (E1 backlog finding)."""
    site = load_manifest("replay")
    sink = AuditSink(site, ledger_rpc=LEDGER, dead_letter_path=tmp_path / "dl.jsonl")
    ids = []
    t0 = time.time()
    for i in range(300):
        r = _record(site, i)
        ids.append(r.decision_id)
        sink.submit(r)
    assert sink.flush(timeout_s=60)
    elapsed = time.time() - t0
    rep = sink.reconcile(ids, query_ledger=True)
    assert rep["on_ledger"] == 300 and rep["unexplained"] == [], rep
    assert elapsed < 30, elapsed
    sink.close(1)


def test_worker_survives_dead_letter_failures(tmp_path, monkeypatch):
    """Round-3 finding 3: an exception writing the dead-letter file used to
    end the ledger worker for good. Now the record goes to the fallback
    file, and when no file can be written to stderr, counted; the worker
    keeps draining the queue afterwards."""
    site = load_manifest("replay")
    dl = tmp_path / "dl.jsonl"
    sink = AuditSink(site, ledger_rpc="http://127.0.0.1:9", dead_letter_path=dl, ledger_retries=1,
                     ledger_timeout_s=0.2)
    assert sink.dead_letter_writable
    import os
    os.chmod(dl, 0o400)                                  # the primary dead-letter file now fails
    first = _record(site, 1)
    sink.submit(first)
    assert sink.flush(timeout_s=30)
    assert sink.counters["dead_letter_fallback"] == 1 and sink.counters["ledger_dead_lettered"] == 1
    assert first.decision_id in sink.fallback_dead_letter_path.read_text()
    # both files unwritable: stderr, counted as dead_letter_failed, worker alive
    fallback = sink.fallback_dead_letter_path
    monkeypatch.setattr(sink, "fallback_dead_letter_path", tmp_path / "missing-dir" / "x.jsonl")
    second = _record(site, 2)
    sink.submit(second)
    assert sink.flush(timeout_s=30)
    assert sink.counters["dead_letter_failed"] == 1 and sink.counters["ledger_dead_lettered"] == 1
    assert all(t.is_alive() for t in sink._threads)
    # an exception inside the batch path itself is caught and counted too
    def boom(batch):
        raise RuntimeError("unexpected")
    monkeypatch.setattr(sink, "_commit_batch", boom)
    os.chmod(dl, 0o600)
    third = _record(site, 3)
    sink.submit(third)
    assert sink.flush(timeout_s=30)
    assert sink.counters["ledger_loop_errors"] == 1 and all(t.is_alive() for t in sink._threads)
    assert third.decision_id in dl.read_text()
    sink.fallback_dead_letter_path = fallback
    rep = sink.reconcile([first.decision_id, third.decision_id], query_ledger=False)
    assert rep["unexplained"] == [], rep
    sink.close(1)


def test_unwritable_dead_letter_refused_at_construction(tmp_path, monkeypatch):
    site = load_manifest("replay")
    from agents.core import audit as audit_mod
    monkeypatch.setattr(audit_mod.AuditSink, "_check_writable", staticmethod(lambda p: False))
    with pytest.raises(PermissionError, match="not writable"):
        AuditSink(site, ledger_rpc="http://127.0.0.1:9", dead_letter_path=tmp_path / "nope" / "dl.jsonl")


def test_one_postgres_dsn(monkeypatch):
    from agents.core.audit import postgres_dsn
    from agents.graph import get_postgres_dsn
    monkeypatch.delenv("DAAISA_POSTGRES_DSN", raising=False)
    monkeypatch.delenv("POSTGRES_PASSWORD", raising=False)
    assert postgres_dsn() is None
    with pytest.raises(KeyError):
        get_postgres_dsn()
    monkeypatch.setenv("POSTGRES_PASSWORD", "pw")
    assert get_postgres_dsn() == postgres_dsn() == "postgresql://daaisa_agent:pw@127.0.0.1:5432/agent_checkpoints"
    monkeypatch.setenv("DAAISA_POSTGRES_DSN", "postgresql://x@h/db")
    assert get_postgres_dsn() == "postgresql://x@h/db"


# --- round-3 review: site-namespaced keys, squat detection, memory bounds ----------

def test_keys_are_site_namespaced_and_squat_is_reported(tmp_path, monkeypatch):
    """Records go to audit.<site>.<kind>.<id>. On a chain whose allowlist
    does not bind the namespace (the unbound StubLedger entry below), a key
    pre-written by another writer is detected: the commit is not retried,
    the record is dead-lettered as squatted, and reconcile() reports it."""
    from agents.core import ledger
    from agents.core.test_ledger_support import StubLedger
    site = load_manifest("replay")
    pa = ledger.generate_writer_key(tmp_path / "audit.key")
    pb = ledger.generate_writer_key(tmp_path / "rogue.key")
    al = ledger.make_allowlist([ledger.role_entry("replay-audit", pa, "audit", "replay"),
                                ledger.role_entry("rogue", pb, "audit", "other")])
    al["writers"][1]["scopes"] = ["audit.>"]          # an unbound, pre-round-3 scope
    monkeypatch.setenv("DAAISA_LEDGER_WRITER_KEY_AUDIT", str(tmp_path / "audit.key"))
    monkeypatch.setenv("DAAISA_LEDGER_CHAIN_ID", "stub-chain")      # the stub's chain, pinned
    ledger.reset_writers()
    rogue = ledger.LedgerWriter.from_file(tmp_path / "rogue.key", "audit")
    with StubLedger(al) as stub:
        sink = AuditSink(site, ledger_rpc=stub.url, dead_letter_path=tmp_path / "dl.jsonl", ledger_retries=2,
                         ledger_timeout_s=2.0)
        good, victim = _record(site, 1), _record(site, 2)
        assert sink.key_for("reflex", good.decision_id) == f"audit.replay.reflex.{good.decision_id}"
        ledger.commit(stub.url, sink.key_for("reflex", victim.decision_id), {"squat": True}, writer=rogue)
        sink.submit(good)
        assert sink.flush(30)
        sink.submit(victim)
        assert sink.flush(30)
        rep = sink.reconcile([good.decision_id, victim.decision_id])
        assert rep["on_ledger"] == 1 and rep["dead_lettered"] == 1 and rep["unexplained"] == []
        assert sink.counters["ledger_squatted"] == 1
        assert "occupied by another writer" in (tmp_path / "dl.jsonl").read_text()
        # a receipt whose key now holds someone else's record is squatted, not on the ledger
        k = sink.key_for("reflex", "forged")
        ledger.commit(stub.url, k, {"decision_id": "forged"}, writer=rogue)
        sink._record_receipts(["forged"], {"key": k})
        rep = sink.reconcile(["forged"])
        assert rep["squatted"] == ["forged"] and rep["unexplained"] == ["forged"]
        sink.close(1.0)
    ledger.reset_writers()


def test_memory_is_bounded_and_receipts_file_keeps_reconcile(tmp_path, monkeypatch, signed_ledger):
    from agents.core import audit as audit_mod
    monkeypatch.setattr(audit_mod, "COMMITTED_WINDOW", 5)
    monkeypatch.setattr(audit_mod, "DROPPED_IDS_MAX", 4)
    site = load_manifest("replay")
    sink = AuditSink(site, ledger_rpc=signed_ledger.url, dead_letter_path=tmp_path / "dl.jsonl", ledger_retries=1)
    import collections
    sink.submitted_ids = collections.deque(maxlen=5)
    with sink.collect_ids() as run_ids:
        for i in range(30):
            sink.submit(_record(site, i))
            if i % 3 == 0:
                assert sink.flush(30)
        assert sink.flush(30)
    assert len(run_ids) == 30 and len(sink.submitted_ids) == 5
    assert len(sink.committed) <= 5 and sink.receipts_path.exists()
    rep = sink.reconcile(run_ids)
    assert rep["on_ledger"] == 30 and rep["unexplained"] == [], rep
    # dropped ids beyond the cap go to the dead-letter file, and reconcile still explains them
    sink._dropped_ids = []
    lost = [new_decision_id() for _ in range(4)]
    for did in lost:
        sink._dropped_ids.append(did)
    sink._spill_dropped(sink._dropped_ids)
    sink._dropped_ids = []
    rep = sink.reconcile(lost, query_ledger=False)
    assert rep["dropped"] == 4 and rep["unexplained"] == []
    sink.close(1.0)


from agents.core.test_ledger_support import signed_ledger  # noqa: E402,F401


# --- round-4 review: reconcile counts only verified ledger entries ----------------

def test_reconcile_counts_only_verified_entries(tmp_path, monkeypatch, signed_ledger):
    """Finding 2: a receipt used to count as on the ledger when the key held
    any value without provenance, when the writer key could not be loaded
    (any writer's record then counted), or when a drop record at the site's
    drop key was written by someone else. Now the entry must be this
    writer's, its signature must verify locally, and it must hold the id."""
    from agents.core import ledger
    site = load_manifest("replay")
    sink = AuditSink(site, ledger_rpc=signed_ledger.url, dead_letter_path=tmp_path / "dl.jsonl", ledger_retries=1)
    good = _record(site, 1)
    sink.submit(good)
    assert sink.flush(30)
    assert sink.reconcile([good.decision_id])["on_ledger"] == 1
    # a node that alters the stored value, or drops its provenance: not counted
    key = sink.key_for("reflex", good.decision_id)
    stored, prov = signed_ledger.store[key], signed_ledger.provenance[key]
    signed_ledger.store[key] = ledger.encode_value(dict(good.to_dict(), action_taken="none"))
    rep = sink.reconcile([good.decision_id])
    assert rep["on_ledger"] == 0 and rep["unverified"] == [good.decision_id] and rep["unexplained"] == [good.decision_id]
    signed_ledger.store[key] = stored
    del signed_ledger.provenance[key]
    assert sink.reconcile([good.decision_id])["on_ledger"] == 0
    signed_ledger.provenance[key] = prov
    # a receipt pointing at a verified entry of another decision: not counted
    sink._record_receipts(["elsewhere"], {"key": key})
    assert sink.reconcile(["elsewhere"])["unexplained"] == ["elsewhere"]
    # no writer key: nothing can be verified, nothing counts
    monkeypatch.setattr(sink, "writer", lambda: (_ for _ in ()).throw(ledger.LedgerAuthError("no key")))
    rep = sink.reconcile([good.decision_id])
    assert rep["on_ledger"] == 0 and rep["ledger_errors"]
    sink.close(1.0)


def test_unverified_drop_record_explains_nothing(tmp_path, monkeypatch):
    """A drop record at the site's drop key written by another writer (an
    unbound chain) does not explain missing ids."""
    from agents.core import ledger
    from agents.core.test_ledger_support import StubLedger
    site = load_manifest("replay")
    pa = ledger.generate_writer_key(tmp_path / "audit.key")
    pb = ledger.generate_writer_key(tmp_path / "rogue.key")
    al = ledger.make_allowlist([ledger.role_entry("replay-audit", pa, "audit", "replay"),
                                ledger.role_entry("rogue", pb, "audit", "other")])
    al["writers"][1]["scopes"] = ["audit.>"]
    monkeypatch.setenv("DAAISA_LEDGER_WRITER_KEY_AUDIT", str(tmp_path / "audit.key"))
    monkeypatch.setenv("DAAISA_LEDGER_CHAIN_ID", "stub-chain")
    ledger.reset_writers()
    rogue = ledger.LedgerWriter.from_file(tmp_path / "rogue.key", "audit")
    with StubLedger(al) as stub:
        sink = AuditSink(site, ledger_rpc=stub.url, dead_letter_path=tmp_path / "dl.jsonl", ledger_retries=1)
        k = sink.key_for("audit_drop", "fake")
        ledger.commit(stub.url, k, {"kind": "audit_drop", "dropped_decision_ids": ["lost"]}, writer=rogue)
        sink._record_receipts(["fake"], {"key": k})
        rep = sink.reconcile(["lost"])
        assert rep["dropped"] == 0 and rep["unexplained"] == ["lost"]
        sink.close(1.0)
    ledger.reset_writers()


def test_unsafe_receipts_and_dead_letter_files_are_not_trusted(tmp_path):
    """A receipts or dead-letter file that others can write is not read
    (it could vouch for any id), and the report names it."""
    import json
    import os
    site = load_manifest("replay")
    dl = tmp_path / "dl.jsonl"
    sink = AuditSink(site, ledger_rpc="http://127.0.0.1:9", dead_letter_path=dl, ledger_retries=1,
                     ledger_timeout_s=0.2)
    sink._stop.set()
    sink.receipts_path.write_text(json.dumps({"id": "r1", "key": "audit.replay.reflex.r1", "height": 1}) + "\n")
    dl.write_text(json.dumps({"key": "k", "error": "x", "record": {"decision_id": "d1"}}) + "\n")
    os.chmod(sink.receipts_path, 0o600)
    os.chmod(dl, 0o600)
    rep = sink.reconcile(["r1", "d1"], query_ledger=False)
    assert rep["on_ledger"] == 1 and rep["dead_lettered"] == 1 and rep["unexplained"] == []
    os.chmod(sink.receipts_path, 0o666)
    os.chmod(dl, 0o622)
    rep = sink.reconcile(["r1", "d1"], query_ledger=False)
    assert rep["on_ledger"] == 0 and rep["unexplained"] == ["r1", "d1"] and len(rep["file_problems"]) == 2
    os.chmod(sink.receipts_path, 0o600)
    link = tmp_path / "link.jsonl"
    link.symlink_to(sink.receipts_path)
    sink.receipts_path = link
    rep = sink.reconcile(["r1"], query_ledger=False)
    assert rep["on_ledger"] == 0 and rep["file_problems"]


def test_flush_and_reconcile_all_reports_every_sink(tmp_path, monkeypatch):
    """Bench run records flush and reconcile the process's sinks before they
    close ([HIL institution removed] bench 2026-10-26: the last batch was lost at exit)."""
    from types import SimpleNamespace
    from agents.core import audit
    calls = []

    class FakeSink:
        manifest = SimpleNamespace(name="hil-rtds")
        ledger_rpc = "http://127.0.0.1:1"
        submitted_ids = ["a", "b"]
        counters = {"submitted": 2}

        def flush(self, timeout_s):
            calls.append(("flush", timeout_s))
            return True

        def reconcile(self, ids, query_ledger=True):
            calls.append(("reconcile", tuple(ids), query_ledger))
            return {"total": 2, "on_ledger": 1, "dropped": 0, "dead_lettered": 1, "unexplained": [],
                    "unverified": [], "squatted": [], "ledger_errors": []}
    monkeypatch.setattr(audit, "_sinks", {"h": FakeSink()})
    rep = audit.flush_and_reconcile_all(tmp_path, flush_timeout_s=5.0)
    assert rep["hil-rtds"]["on_ledger"] == 1 and rep["hil-rtds"]["unexplained"] == 0
    assert (tmp_path / "audit_report.json").exists()
    assert calls[0] == ("flush", 5.0) and calls[1] == ("reconcile", ("a", "b"), True)
    monkeypatch.setattr(audit, "_sinks", {})
    assert audit.flush_and_reconcile_all(tmp_path) is None


def test_sinks_are_flushed_at_interpreter_exit(monkeypatch):
    from agents.core import audit
    flushed = []
    monkeypatch.setattr(audit, "_sinks", {"h": type("S", (), {"flush": lambda self, t: flushed.append(t)})()})
    audit._flush_at_exit()
    assert flushed == [audit.EXIT_FLUSH_TIMEOUT_S]
