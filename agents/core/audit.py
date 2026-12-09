"""One audit record schema and one asynchronous audit sink (PLAN.md WS1,
WS5; ADR 0012).

Invariant 1 enforcement: `AuditSink.submit()` never blocks. It places the
record on bounded in-memory queues and returns; a Postgres worker and a
CometBFT worker drain them on their own threads. A slow or unreachable
ledger therefore delays only the audit trail, never the next decision
(the harmonization audit found the reflex `log` node used to wait for
`broadcast_tx_commit`, up to 10 s, before returning).

Completeness accounting, so a reconciliation can account for every
decision id (WS5 "done when"):
- queue overflow drops the oldest queued record and remembers its id;
  the dropped ids are committed later as an `audit_drop` record;
- a ledger write that still fails after its retries is appended to a
  local dead-letter file (JSON lines) with the record; if that file cannot
  be written, to a fallback file in the private runtime directory, and if
  that fails too, to stderr, counted as `dead_letter_failed` (counters
  move only after a write succeeded). The worker loop catches every
  exception, so no single failure stops the audit trail (round-3 review:
  one dead-letter write error used to kill the ledger worker for good);
- the sink checks at construction that its dead-letter location is
  writable, and runners build it at start (agents.graph.build_graph), not
  on the first decision;
- `reconcile()` reports, for a list of decision ids, which are on the
  ledger, which were dropped, which are dead-lettered, and which are
  missing with no explanation (the last set must be empty). A record
  found on the ledger counts only if the key's provenance names this
  sink's writer and that writer's signature verifies locally over the
  stored value (ledger.verified_query), and the stored record holds the
  id; one held by another writer is reported as `squatted`, one that does
  not verify as `unverified`. Drop records are checked the same way. The
  receipts and dead-letter files are trusted only as private regular
  files of this user.

Ledger keys are namespaced by site (round-3 review, key squatting):
`audit.<site>.<kind>.<decision id>`, batches `audit.<site>.batch.<id>`,
drop records `audit.<site>.audit_drop.<id>`, where <site> is the sink's
manifest name as one key segment (ledger.site_segment). The allowlist
gives each site's audit writer the scope `audit.{site}.>` only, so no
other writer can occupy a site's record ids.

Memory bounds (round-3 review): the sink keeps the most recent
SUBMITTED_WINDOW submitted ids and COMMITTED_WINDOW commit receipts in
memory. Every receipt is also appended to a receipts file in the private
runtime directory, and `reconcile()` reads it for ids that left the window.
A harness that reconciles one run wraps the run in `collect_ids()`, which
keeps that run's ids (and only those) in a list the harness owns.
"""
from __future__ import annotations

import atexit
import collections
import contextlib
import json
import os
import queue
import sys
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from agents.core import ledger as ledger_client
from agents.core.manifest import SiteManifest, active_manifest, private_runtime_dir

LEDGER_KEY_PREFIX = "audit"
SUBMITTED_WINDOW = 100_000
COMMITTED_WINDOW = 100_000
DROPPED_IDS_MAX = 100_000
BATCH_MAX = 64
RECONCILE_READ_ATTEMPTS = 3
BATCH_MAX_BYTES = 256 * 1024
BATCH_WAIT_S = 0.2


def new_decision_id() -> str:
    return uuid.uuid4().hex


@dataclass
class AuditRecord:
    """Every field the plan's WS5 schema names. Producers fill what they
    know; absent values stay None rather than being invented."""
    decision_id: str
    kind: str                      # "reflex" | "recovery" | "recovery_verdict" | "supervisor" | ...
    node_id: str
    site: str
    plant: str
    manifest_hash: str
    detector_id: str | None = None
    model_hash: str | None = None
    calibration_hash: str | None = None
    calibration_key: str | None = None
    anomaly_score: float | None = None
    evidence: dict | None = None
    threat_class: str | None = None
    proposed_action: str | None = None
    policy_verdict: str | None = None
    policy_version: str | None = None
    policy_endpoint: str | None = None
    policy_reason: str | None = None
    action_taken: str | None = None
    dispatch_result: dict | None = None
    approval_id: str | None = None
    incident_id: str | None = None
    strategy: str | None = None
    plant_time_s: float | None = None
    wall_time_s: float = field(default_factory=time.time)
    stage_times: dict = field(default_factory=dict)
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def ledger_key(self) -> str:
        """The key under the record's own site name. A sink commits under its
        manifest's ledger site (AuditSink.key_for), which differs for a
        manifest that declares audit.ledger_site; ask the sink for the key a
        record was queued under."""
        return ledger_key(self.site, self.kind, self.decision_id)


def ledger_key(site: str, kind: str, decision_id: str) -> str:
    """`audit.<site>.<kind>.<decision id>` (the audit writer's scope is
    `audit.{site}.>`, ADR 0016)."""
    return f"{LEDGER_KEY_PREFIX}.{ledger_client.site_segment(site)}.{kind}.{decision_id}"


def _ledger_rpc(manifest: SiteManifest) -> str | None:
    for var in ("DAAISA_LEDGER_RPC", "COMETBFT_LEDGER_RPC"):
        value = os.environ.get(var)
        if value is not None:
            return value or None
    return manifest.get("audit.ledger_rpc") or None


class AuditSink:
    def __init__(self, manifest: SiteManifest, ledger_rpc: str | None = None,
                 postgres_dsn: str | None = None, maxsize: int | None = None,
                 dead_letter_path: Path | None = None, ledger_retries: int = 3,
                 ledger_timeout_s: float | None = None):
        self.manifest = manifest
        self.ledger_rpc = ledger_rpc
        self.postgres_dsn = postgres_dsn
        maxsize = int(maxsize or manifest.get("audit.queue_maxsize", 10000))
        self.ledger_timeout_s = float(ledger_timeout_s or manifest.get("audit.ledger_timeout_s", 10.0))
        self.ledger_retries = ledger_retries
        if dead_letter_path is None:
            env_path = os.environ.get("DAAISA_AUDIT_DEAD_LETTER")
            if env_path:
                dead_letter_path = Path(env_path)
            else:
                # Security review fix: a predictable name in world-writable /tmp
                # could be pre-created or symlinked by another user.
                from agents.core.manifest import private_runtime_dir
                dead_letter_path = private_runtime_dir(manifest) / f"audit-deadletter-{os.getpid()}-{uuid.uuid4().hex[:8]}.jsonl"
        self.dead_letter_path = Path(dead_letter_path)
        from agents.core.manifest import private_runtime_dir
        try:
            self.fallback_dead_letter_path = private_runtime_dir(manifest) / \
                f"audit-deadletter-fallback-{os.getpid()}-{uuid.uuid4().hex[:8]}.jsonl"
        except OSError:
            self.fallback_dead_letter_path = None
        self.dead_letter_writable = self._check_writable(self.dead_letter_path)
        if ledger_rpc and not self.dead_letter_writable and not (
                self.fallback_dead_letter_path and self._check_writable(self.fallback_dead_letter_path)):
            raise PermissionError(f"audit dead-letter locations {self.dead_letter_path} and "
                                  f"{self.fallback_dead_letter_path} are not writable")
        self._ledger_q: queue.Queue = queue.Queue(maxsize=maxsize)
        self._pg_q: queue.Queue = queue.Queue(maxsize=maxsize)
        self._lock = threading.Lock()
        self.counters = {"submitted": 0, "ledger_committed": 0, "ledger_dropped": 0,
                         "ledger_dead_lettered": 0, "dead_letter_fallback": 0, "dead_letter_failed": 0,
                         "ledger_loop_errors": 0, "ledger_squatted": 0, "dropped_ids_spilled": 0,
                         "receipts_failed": 0, "pg_written": 0, "pg_dropped": 0, "pg_failed": 0}
        self.last_loop_error: str | None = None
        self.file_problems: list[str] = []
        # the manifest's ledger identity (ledger.ledger_site: audit.ledger_site, else
        # its name): a derived test manifest writes under its parent site's scope
        self.site_segment = ledger_client.site_segment(ledger_client.ledger_site(manifest))
        self._dropped_ids: list[str] = []
        # bounded (round-3 review): the newest ids and receipts in memory,
        # every receipt also in the receipts file
        self.submitted_ids: collections.deque[str] = collections.deque(maxlen=SUBMITTED_WINDOW)
        self.committed: collections.OrderedDict[str, dict] = collections.OrderedDict()
        self._collectors: list[list[str]] = []
        self.receipts_path: Path | None = None
        if ledger_rpc:
            try:
                self.receipts_path = private_runtime_dir(manifest) / \
                    f"audit-receipts-{os.getpid()}-{uuid.uuid4().hex[:8]}.jsonl"
            except OSError:
                self.receipts_path = None
        self._writer = None
        self._stop = threading.Event()
        self._idle = {"ledger": threading.Event(), "pg": threading.Event()}
        self._threads: list[threading.Thread] = []
        if self.ledger_rpc:
            self._start("ledger", self._ledger_loop)
        else:
            self._idle["ledger"].set()
        if self.postgres_dsn:
            self._start("pg", self._pg_loop)
        else:
            self._idle["pg"].set()

    # --- producer side: never blocks ------------------------------------
    def key_for(self, kind: str, decision_id: str) -> str:
        """The ledger key of a record this sink commits: under this sink's
        site, the only audit namespace its writer may write."""
        return f"{LEDGER_KEY_PREFIX}.{self.site_segment}.{kind}.{decision_id}"

    def submit(self, record: AuditRecord) -> None:
        payload = record.to_dict()
        with self._lock:
            self.counters["submitted"] += 1
            self.submitted_ids.append(record.decision_id)
            for ids in self._collectors:
                ids.append(record.decision_id)
        if self.ledger_rpc:
            self._put_drop_oldest(self._ledger_q, (self.key_for(record.kind, record.decision_id), payload), "ledger")
        if self.postgres_dsn:
            self._put_drop_oldest(self._pg_q, payload, "pg")

    def _put_drop_oldest(self, q: queue.Queue, item, name: str) -> None:
        while True:
            try:
                q.put_nowait(item)
                self._idle[name].clear()
                return
            except queue.Full:
                try:
                    dropped = q.get_nowait()
                except queue.Empty:
                    continue
                spill = None
                with self._lock:
                    self.counters[f"{name}_dropped"] += 1
                    if name == "ledger":
                        self._dropped_ids.append(dropped[1]["decision_id"])
                        if len(self._dropped_ids) >= DROPPED_IDS_MAX:
                            spill, self._dropped_ids = self._dropped_ids, []
                if spill:
                    self._spill_dropped(spill)

    def _spill_dropped(self, ids: list[str]) -> None:
        """Too many dropped ids waiting for a drop record (the ledger worker
        is stuck): they go to the dead-letter file as a drop record now,
        which reconcile() reads, instead of growing in memory."""
        drop = {"decision_id": new_decision_id(), "kind": "audit_drop", "dropped_decision_ids": ids,
                "site": self.manifest.name, "manifest_hash": self.manifest.manifest_hash, "wall_time_s": time.time()}
        with self._lock:
            self.counters["dropped_ids_spilled"] += len(ids)
        self._dead_letter(self.key_for("audit_drop", drop["decision_id"]), [(None, drop)],
                          "dropped ids spilled: ledger worker behind")

    @contextlib.contextmanager
    def collect_ids(self):
        """Run-scoped list of the decision ids submitted while the block
        runs (unbounded, owned by the caller), for harnesses that reconcile
        one run: `with sink.collect_ids() as ids: ...; sink.reconcile(ids)`."""
        ids: list[str] = []
        with self._lock:
            self._collectors.append(ids)
        try:
            yield ids
        finally:
            with self._lock:
                self._collectors.remove(ids)

    def commit_blocking(self, record: AuditRecord, timeout_s: float | None = None) -> dict:
        """Synchronous commit, used ONLY by the declared consensus-in-loop
        baseline strategy (PLAN.md E2), which waits for BFT finality before
        acting. Never called on the governed path."""
        if not self.ledger_rpc:
            raise RuntimeError("consensus-in-loop strategy needs a ledger (DAAISA_LEDGER_RPC)")
        return ledger_client.commit(self.ledger_rpc, self.key_for(record.kind, record.decision_id) + ".pre",
                                    record.to_dict(), timeout_s=timeout_s or self.ledger_timeout_s,
                                    writer=self.writer())

    def writer(self):
        """This sink's audit writer (its site's key, ledger.writer_key_path)."""
        if self._writer is None:
            self._writer = ledger_client.load_writer("audit", self.manifest)
        return self._writer

    @staticmethod
    def _check_writable(path: Path) -> bool:
        """The file can be opened for append (created if absent, then left
        in place empty, so no other user can claim the name)."""
        try:
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            os.close(os.open(path, flags, 0o600))
            return True
        except OSError:
            return False

    # --- workers ----------------------------------------------------------
    def _start(self, name: str, target) -> None:
        # The audit workers stay with the reflex process (on the real-time
        # apparatus: its isolated core), unlike the other background threads
        # (agents/core/realtime.py). Measured on an Oracle Ampere 2-core host
        # with memory stress on the housekeeping core: there, the worker
        # committed 719 and 1160 of 2100 records and the flush timed out;
        # with the reflex, 2100 of 2100, at a reflex p99 of 10.6 ms against
        # 5.5 ms. Complete audit wins; the cost is in the E1 rows.
        t = threading.Thread(target=target, name=f"daaisa-audit-{name}", daemon=True)
        t.start()
        self._threads.append(t)

    def _ledger_loop(self) -> None:
        """Batches up to BATCH_MAX records (or what arrives within
        BATCH_WAIT_S) into one transaction (dsn-core-r1 fix: one record per
        block bounded a single sink to about one record per second; E1, E6)."""
        while not self._stop.is_set():
            batch: list = []
            try:
                try:
                    first = self._ledger_q.get(timeout=0.2)
                except queue.Empty:
                    self._flush_drop_record()
                    if self._ledger_q.empty():
                        self._idle["ledger"].set()
                    continue
                batch, size = [first], len(json.dumps(first[1], default=str))
                deadline = time.monotonic() + BATCH_WAIT_S
                while len(batch) < BATCH_MAX and size < BATCH_MAX_BYTES:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    try:
                        item = self._ledger_q.get(timeout=remaining)
                    except queue.Empty:
                        break
                    batch.append(item)
                    size += len(json.dumps(item[1], default=str))
                self._commit_batch(batch)
                self._flush_drop_record()
            except Exception as e:  # the worker must survive anything one batch does
                with self._lock:
                    self.counters["ledger_loop_errors"] += 1
                    self.last_loop_error = f"{type(e).__name__}: {e}"
                try:
                    self._dead_letter(self.key_for("loop_error", new_decision_id()), batch, e)
                except Exception:
                    pass
            if self._ledger_q.empty():
                self._idle["ledger"].set()

    def _commit_batch(self, batch: list) -> None:
        if len(batch) == 1:
            self._commit_with_retry(*batch[0])
            return
        key = self.key_for("batch", new_decision_id())
        payload = {"kind": "audit_batch", "records": [p for _, p in batch], "keys": [k for k, _ in batch]}
        self._commit_with_retry(key, payload, count=len(batch))

    def _record_receipts(self, ids: list[str], receipt: dict) -> None:
        with self._lock:
            for did in ids:
                self.committed[did] = receipt
                self.committed.move_to_end(did)
            while len(self.committed) > COMMITTED_WINDOW:
                self.committed.popitem(last=False)
        if self.receipts_path is None:
            return
        line = "".join(json.dumps({"id": did, **receipt}, default=str) + "\n" for did in ids)
        try:
            fd = os.open(self.receipts_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
                         0o600)
            with os.fdopen(fd, "a") as f:
                _check_private_fd(f.fileno(), self.receipts_path, "audit receipts file")
                f.write(line)
        except OSError:
            with self._lock:
                self.counters["receipts_failed"] += len(ids)

    def _commit_with_retry(self, key: str, payload: dict, count: int = 1) -> bool:
        last_error = None
        batched = payload.get("kind") == "audit_batch"
        for attempt in range(self.ledger_retries):
            try:
                result = ledger_client.commit(self.ledger_rpc, key, payload, timeout_s=self.ledger_timeout_s,
                                              writer=self.writer())
                with self._lock:
                    self.counters["ledger_committed"] += count
                ids = [p.get("decision_id") for p in payload["records"]] if batched else \
                    [payload.get("decision_id", key)]
                self._record_receipts(ids, {"key": key, **({"batched": True} if batched else {}), **result})
                return True
            except ledger_client.LedgerSquatted as e:
                # another writer holds this key: retrying cannot help
                last_error = e
                with self._lock:
                    self.counters["ledger_squatted"] += count
                break
            except Exception as e:  # network, RPC, or app rejection
                last_error = e
                time.sleep(min(0.2 * (2 ** attempt), 2.0))
        records = payload.get("records") if batched else [payload]
        self._dead_letter(key, [(key, r) for r in records], last_error)
        return False

    def _dead_letter(self, key: str, items: list, error) -> None:
        """Writes (key, record) items to the dead-letter file, else the
        fallback file, else stderr. Counters move only after a write
        succeeded; stderr counts as dead_letter_failed (nothing durable)."""
        if not items:
            return
        lines = "".join(json.dumps({"key": k or key, "error": str(error), "record": rec}, default=str) + "\n"
                        for k, rec in items)
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        for i, path in enumerate(p for p in (self.dead_letter_path, self.fallback_dead_letter_path) if p):
            try:
                fd = os.open(path, flags, 0o600)
                with os.fdopen(fd, "a") as f:
                    f.write(lines)
                    f.flush()
                with self._lock:
                    self.counters["ledger_dead_lettered"] += len(items)
                    if i:
                        self.counters["dead_letter_fallback"] += len(items)
                return
            except Exception:
                continue
        try:
            sys.stderr.write("audit dead-letter (no writable file): " + lines)
            sys.stderr.flush()
        finally:
            with self._lock:
                self.counters["dead_letter_failed"] += len(items)

    def _flush_drop_record(self) -> None:
        with self._lock:
            if not self._dropped_ids:
                return
            ids, self._dropped_ids = self._dropped_ids, []
        drop = {"decision_id": new_decision_id(), "kind": "audit_drop", "dropped_decision_ids": ids,
                "site": self.manifest.name, "manifest_hash": self.manifest.manifest_hash, "wall_time_s": time.time()}
        self._commit_with_retry(self.key_for("audit_drop", drop["decision_id"]), drop)

    def _pg_loop(self) -> None:
        import psycopg
        conn = None
        while not self._stop.is_set():
            try:
                payload = self._pg_q.get(timeout=0.2)
            except queue.Empty:
                if self._pg_q.empty():
                    self._idle["pg"].set()
                continue
            try:
                if conn is None or conn.closed:
                    conn = psycopg.connect(self.postgres_dsn, autocommit=True)
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO action_log_stub (node_id, threat_class, anomaly_score, proposed_action, "
                        "policy_verdict, action_taken, raw_state, policy_bundle_hash) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                        (payload["node_id"], payload.get("threat_class"), payload.get("anomaly_score"),
                         payload.get("proposed_action"), payload.get("policy_verdict"), payload.get("action_taken"),
                         json.dumps(payload, default=str), payload.get("policy_version")))
                with self._lock:
                    self.counters["pg_written"] += 1
            except Exception:
                with self._lock:
                    self.counters["pg_failed"] += 1
                conn = None
            if self._pg_q.empty():
                self._idle["pg"].set()

    # --- shutdown / reconciliation ---------------------------------------
    def flush(self, timeout_s: float = 30.0) -> bool:
        deadline = time.monotonic() + timeout_s
        for name, ev in self._idle.items():
            remaining = max(0.0, deadline - time.monotonic())
            if not ev.wait(remaining):
                return False
        return True

    def close(self, timeout_s: float = 30.0) -> None:
        self.flush(timeout_s)
        self._stop.set()
        for t in self._threads:
            t.join(timeout=2.0)

    def _receipts(self, decision_ids) -> dict[str, dict]:
        """Receipts for these ids: the in-memory window, then the receipts file."""
        wanted = set(decision_ids)
        with self._lock:
            found = {d: self.committed[d] for d in wanted if d in self.committed}
        missing = wanted - set(found)
        if missing and self.receipts_path is not None:
            for line in _private_lines(self.receipts_path, "audit receipts file", self.file_problems):
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if isinstance(r, dict) and isinstance(r.get("key"), str) and r.get("id") in missing:
                    found[r.pop("id")] = r
        return found

    def _drop_receipt_keys(self) -> list[str]:
        keys = set()
        with self._lock:
            keys.update(r["key"] for r in self.committed.values()
                        if r["key"].startswith(f"{LEDGER_KEY_PREFIX}.{self.site_segment}.audit_drop."))
        if self.receipts_path is not None:
            for line in _private_lines(self.receipts_path, "audit receipts file", self.file_problems):
                try:
                    k = json.loads(line).get("key", "")
                except (ValueError, AttributeError):
                    continue
                if isinstance(k, str) and k.startswith(f"{LEDGER_KEY_PREFIX}.{self.site_segment}.audit_drop."):
                    keys.add(k)
        return sorted(keys)

    def reconcile(self, decision_ids: list[str], query_ledger: bool = True) -> dict:
        """For each decision id: on the ledger, explained (dropped or
        dead-lettered), or unexplained. Queries the ledger by key when
        query_ledger and a ledger is configured; otherwise uses this
        process's own commit receipts (`verified` False in the report).

        On the ledger, when the ledger is queried, means: the key holds a
        write by this sink's writer whose signature verifies locally over
        the stored value (ledger.verified_query), and the stored record (or
        batch) holds the decision id. A key held by another writer is
        reported in `squatted`; a key without provenance, with a signature
        that does not verify, or that could not be read (`unverified`, with
        the read errors in `ledger_errors`) does not count; all of these are
        unexplained. A drop record explains ids only after the same check.
        If this sink's writer key cannot be loaded nothing counts as on the
        ledger. Receipts and dead-letter files are read only when they are
        regular files owned by this user without group or other access; an
        unsafe file is skipped and named in `file_problems`."""
        self.file_problems = []
        dropped: set[str] = set()
        dead: set[str] = set()
        for path in (self.dead_letter_path, self.fallback_dead_letter_path):
            if not path:
                continue
            for line in _private_lines(path, "audit dead-letter file", self.file_problems):
                try:
                    item = json.loads(line)["record"]
                except (ValueError, KeyError, TypeError):
                    continue
                rec = item[1] if isinstance(item, list) and len(item) == 2 else item
                if not isinstance(rec, dict):
                    continue
                dead.add(rec.get("decision_id"))
                ids = rec.get("dropped_decision_ids", [])
                if isinstance(ids, list):
                    dropped.update(i for i in ids if isinstance(i, str))
        live = bool(query_ledger and self.ledger_rpc)
        my_pub, ledger_errors = None, []
        if live:
            try:
                my_pub = self.writer().pubkey_hex
            except Exception as e:
                ledger_errors.append(f"writer key: {type(e).__name__}: {e}")
        key_cache: dict = {}

        def verified(key: str):
            if key not in key_cache:
                if my_pub is None:
                    key_cache[key] = (None, "unverified")
                else:
                    # a read that raises (RPC timeout under load) is retried
                    # before the record counts as unverified
                    for attempt in range(RECONCILE_READ_ATTEMPTS):
                        try:
                            key_cache[key] = ledger_client.verified_query(self.ledger_rpc, key, {my_pub})
                            break
                        except Exception as e:
                            if attempt + 1 < RECONCILE_READ_ATTEMPTS:
                                time.sleep(0.5 * (attempt + 1))
                                continue
                            ledger_errors.append(f"{key}: {type(e).__name__}: {e}")
                            key_cache[key] = (None, "unverified")
            return key_cache[key]

        if live:
            for key in self._drop_receipt_keys():
                value, problem = verified(key)
                if problem is None and isinstance(value, dict) and value.get("kind") == "audit_drop" and \
                        isinstance(value.get("dropped_decision_ids"), list):
                    dropped.update(i for i in value["dropped_decision_ids"] if isinstance(i, str))
        receipts = self._receipts(decision_ids)
        on_ledger, unexplained, squatted, unverified = [], [], [], []
        for did in decision_ids:
            receipt = receipts.get(did)
            present = receipt is not None
            if live and present:
                value, problem = verified(receipt["key"])
                if problem == "squatted":
                    squatted.append(did)
                    present = False
                elif problem is not None:
                    if problem != "absent":
                        unverified.append(did)
                    present = False
                elif isinstance(value, dict) and value.get("kind") == "audit_batch":
                    present = any(isinstance(r, dict) and r.get("decision_id") == did
                                  for r in value.get("records", []) or [])
                else:
                    present = isinstance(value, dict) and value.get("decision_id") == did
            if present:
                on_ledger.append(did)
            elif did in dropped or did in dead:
                continue
            else:
                unexplained.append(did)
        return {"total": len(decision_ids), "on_ledger": len(on_ledger),
                "dropped": len([d for d in decision_ids if d in dropped]),
                "dead_lettered": len([d for d in decision_ids if d in dead]),
                "squatted": squatted, "unverified": unverified, "unexplained": unexplained,
                "verified": live, "ledger_errors": ledger_errors[:20], "file_problems": list(self.file_problems),
                "counters": dict(self.counters)}


def _check_private_fd(fd: int, path, what: str) -> None:
    """The open file is a regular file owned by this user with no group or
    other access (round-4 review: a receipts or dead-letter file another
    user could write would let it vouch for records)."""
    import stat as _stat
    st = os.fstat(fd)
    if not _stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise PermissionError(f"{what} {path} is not a private regular file of this user "
                              f"(uid {st.st_uid}, mode {oct(st.st_mode & 0o777)})")


def _private_lines(path, what: str, problems: list | None = None):
    """Lines of a private file (_check_private_fd), opened without
    following a symlink. Absent: no lines. Unsafe or unreadable: no lines,
    and the reason is appended to `problems`."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return []
    except OSError as e:
        if problems is not None:
            problems.append(f"{what} {path}: {e}")
        return []
    try:
        _check_private_fd(fd, path, what)
        with os.fdopen(fd, "r", closefd=False) as f:
            return f.read().splitlines()
    except (OSError, UnicodeDecodeError) as e:
        if problems is not None:
            problems.append(str(e))
        return []
    finally:
        os.close(fd)


_sinks: dict[str, AuditSink] = {}
_sink_lock = threading.Lock()


def write_report(path, manifest: SiteManifest | None = None, flush_timeout_s: float = 120.0) -> dict:
    """Flushes this process's sink and writes its reconciliation over every
    decision it submitted. Runners call this at exit."""
    sink = audit_sink(manifest)
    flushed = sink.flush(flush_timeout_s)
    report = sink.reconcile(list(sink.submitted_ids), query_ledger=True)
    # the in-memory window holds the newest SUBMITTED_WINDOW ids; say when
    # older ones are not in this report (runners that need every id use
    # collect_ids())
    report.update({"flushed": flushed, "ledger_rpc": sink.ledger_rpc, "site": sink.manifest.name,
                   "manifest_hash": sink.manifest.manifest_hash,
                   "ids_outside_window": max(0, sink.counters["submitted"] - len(sink.submitted_ids))})
    Path(path).write_text(json.dumps(report, indent=2))
    return report


def flush_and_reconcile_all(out_dir=None, flush_timeout_s: float = 60.0) -> dict | None:
    """Flushes every audit sink of this process and reconciles the ids it
    submitted (write_report's report, per site). Bench run records call it
    when a run finishes, so the run states what reached the ledger instead
    of losing the last batch at exit ([HIL institution removed] bench, 2026-10-26: the
    process exited before the asynchronous sink committed its last batch,
    and nothing recorded the loss). Writes audit_report.json into out_dir
    when given. None when this process audited nothing."""
    with _sink_lock:
        sinks = list(_sinks.values())
    if not sinks:
        return None
    reports = {}
    for sink in sinks:
        flushed = sink.flush(flush_timeout_s)
        rep = sink.reconcile(list(sink.submitted_ids), query_ledger=True)
        reports[sink.manifest.name] = {
            "flushed": flushed, "ledger_rpc": sink.ledger_rpc, "total": rep["total"],
            "on_ledger": rep["on_ledger"], "dropped": rep["dropped"], "dead_lettered": rep["dead_lettered"],
            "unexplained": len(rep["unexplained"]), "unverified": len(rep["unverified"]),
            "squatted": len(rep["squatted"]), "ledger_errors": rep["ledger_errors"][:5],
            "ids_outside_window": max(0, sink.counters["submitted"] - len(sink.submitted_ids))}
    if out_dir is not None:
        Path(out_dir, "audit_report.json").write_text(json.dumps(reports, indent=2))
    return reports


EXIT_FLUSH_TIMEOUT_S = 15.0


def _flush_at_exit() -> None:
    """A process that exits normally first gives its sinks a bounded time to
    commit what is queued (the workers are daemon threads and would
    otherwise be dropped with the queue). What still fails is dead-lettered
    by the worker; what is still queued after the timeout is lost and is the
    'unexplained' a reconciliation reports."""
    with _sink_lock:
        sinks = list(_sinks.values())
    for sink in sinks:
        try:
            sink.flush(EXIT_FLUSH_TIMEOUT_S)
        except Exception:                       # never fail interpreter exit
            pass


atexit.register(_flush_at_exit)


def postgres_dsn(manifest: SiteManifest | None = None) -> str | None:
    """The one Postgres DSN for the agent's checkpoint and audit store:
    DAAISA_POSTGRES_DSN if set, else built from POSTGRES_PASSWORD and the
    manifest's audit.postgres_host/port/user/db (defaults: the local compose
    service). None when no password is available."""
    explicit = os.environ.get("DAAISA_POSTGRES_DSN")
    if explicit:
        return explicit
    password = os.environ.get("POSTGRES_PASSWORD")
    if not password:
        return None
    m = manifest
    if m is None:
        try:
            m = active_manifest()
        except Exception:
            m = None
    get = (lambda k, d: m.get(k, d)) if m is not None else (lambda k, d: d)
    return (f"postgresql://{get('audit.postgres_user', 'daaisa_agent')}:{password}@"
            f"{get('audit.postgres_host', '127.0.0.1')}:{get('audit.postgres_port', 5432)}/"
            f"{get('audit.postgres_db', 'agent_checkpoints')}")


def audit_sink(manifest: SiteManifest | None = None) -> AuditSink:
    """Process-wide sink for a manifest, created on first use."""
    manifest = manifest or active_manifest()
    with _sink_lock:
        sink = _sinks.get(manifest.manifest_hash)
        if sink is None:
            dsn = postgres_dsn(manifest) if manifest.get("audit.postgres", True) else None
            sink = AuditSink(manifest, ledger_rpc=_ledger_rpc(manifest), postgres_dsn=dsn)
            _sinks[manifest.manifest_hash] = sink
        return sink


def reset_sinks() -> None:
    """Test hook."""
    with _sink_lock:
        for sink in _sinks.values():
            sink.close(timeout_s=1.0)
        _sinks.clear()
