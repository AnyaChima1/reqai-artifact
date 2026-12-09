"""WS18: decisions reached on the ledger (ADR 0019,
docs/reqai-authority-requirements.md AR-15 to AR-19).

For an action class placed on the ledger, the verdict is computed by the
ledger application itself (coordination/cometbft_daaisa/daaisa_decide.go):
every validator evaluates the site's policy on the request inside block
validation, and a block is accepted only when its verdict is the one the
validator computed. The verdict is therefore part of what consensus agrees
on, and a committed record `decision.<site>.<decision_id>` is the verdict of
at least 2f+1 validators.

This module is the client side, used by the signer and by dispatch:

  decide()          the signer's call: submits the signed request
                    `decide.<site>.<decision_id>` and waits for the committed
                    record, up to reqai.verdict_timeout_s;
  read_committed()  reads the record from every validator endpoint the
                    manifest names and accepts it only when 2f+1 distinct
                    validators on the pinned chain return the same bytes
                    (dispatch calls it for itself and does not take the
                    signer's word);
  record_problem()  compares a record with the envelope dispatch was handed;
  request_problem() compares the request the validators hold with the one
                    the signer built (a decision id is not reusable with
                    other values).

Nothing here is reached for a class placed on the local path
(test_reqai.py::test_local_class_executes_without_ledger).
"""
from __future__ import annotations

import base64
import concurrent.futures as cf
import json
import time

from agents.core import ledger, reqai

READ_TIMEOUT_S = 2.0
POLL_S = 0.05


def site_of(manifest) -> str:
    return ledger.site_segment(ledger.ledger_site(manifest))


def request_key(manifest, decision_id: str) -> str:
    return f"{reqai.DECIDE_NAMESPACE}.{site_of(manifest)}.{decision_id}"


def record_key(manifest, decision_id: str) -> str:
    return f"{reqai.DECISION_NAMESPACE}.{site_of(manifest)}.{decision_id}"


def genesis_config(manifests) -> dict:
    """The ledger app's decision configuration (genesis app_state
    "daaisa_decisions") for the sites among `manifests` that enforce a class
    on the ledger."""
    return {"version": 1, "sites": {site_of(m): reqai.ledger_site_config(m)
                                    for m in manifests if reqai.enabled(m) and reqai.ledger_actions(m)}}


def writer(manifest) -> ledger.LedgerWriter:
    """The site signer's key for decision requests (ledger role `decide`,
    scope decide.{site}.>)."""
    return ledger.load_writer("decide", manifest)


def _pinned_chain(manifest) -> str:
    chain = ledger.expected_chain_id(manifest)
    if not chain:
        raise ledger.LedgerAuthError("no chain id is pinned; a ledger decision cannot be read")
    return chain


def _each(eps: list[str], fn, timeout_s: float, enough=None):
    """fn(endpoint) on every endpoint in parallel, yielding (endpoint,
    result | Exception) as answers arrive, for at most timeout_s. The caller
    stops reading when it has what it needs; an endpoint that has not
    answered by then is left behind (its thread ends on its own timeout)."""
    ex = cf.ThreadPoolExecutor(max_workers=max(1, len(eps)))
    futs = {ex.submit(fn, ep): ep for ep in eps}
    try:
        for fut in cf.as_completed(futs, timeout=timeout_s):
            try:
                yield futs[fut], fut.result()
            except Exception as e:  # an endpoint that fails gives no answer
                yield futs[fut], e
    except cf.TimeoutError:
        for fut, ep in futs.items():
            if not fut.done():
                yield ep, TimeoutError(f"no answer in {timeout_s:.1f} s")
    finally:
        ex.shutdown(wait=False, cancel_futures=True)


def read_committed(manifest, decision_id: str, *, timeout_s: float = READ_TIMEOUT_S, key: str | None = None) -> dict:
    """{"ok", "record", "raw", "count", "need", "answers", "absent",
    "errors"}. ok only when `need` = 2f+1 distinct validators that serve the
    pinned chain return the same record bytes for this decision; an endpoint
    that is unreachable, on another chain, or the same node as another
    endpoint is not counted. key: another key of this decision read under
    the same rule (the request, request_key())."""
    eps, need = reqai.validators_rpc(manifest), reqai.quorum(manifest)
    chain = _pinned_chain(manifest)
    key = key or record_key(manifest, decision_id)

    def one(ep):
        network, node = ledger.node_identity(ep, timeout_s)
        if network != chain:
            raise RuntimeError(f"serves chain {network!r}")
        return node, ledger.query_raw(ep, key, timeout_s)

    groups: dict[str, set[str]] = {}
    seen, errors, absent = set(), [], 0
    for ep, got in _each(eps, one, timeout_s + 0.5):
        if isinstance(got, Exception):
            errors.append(f"{ep}: {type(got).__name__}: {got}")
            continue
        node, raw = got
        if node in seen:
            errors.append(f"{ep}: node {node[:16]} already answered")
            continue
        seen.add(node)
        if raw is None:
            absent += 1
            continue
        groups.setdefault(raw, set()).add(node)
        if len(groups[raw]) >= need:
            break
    best = max(groups.items(), key=lambda kv: len(kv[1]), default=(None, set()))
    out = {"ok": False, "record": None, "raw": None, "count": len(best[1]), "need": need, "answers": len(seen),
           "absent": absent, "errors": errors}
    if best[0] is not None and len(best[1]) >= need:
        try:
            rec = json.loads(best[0])
        except ValueError:
            rec = None
        if isinstance(rec, dict):
            out["ok"], out["record"], out["raw"] = True, rec, best[0]
    return out


def request_problem(manifest, decision_id: str, raw_request: str, *, timeout_s: float = READ_TIMEOUT_S) -> str | None:
    """None when the request 2f+1 validators hold under this decision id is
    byte for byte `raw_request`. A record names the asset, class and command
    but not the confidence the policy was evaluated on, and the request key
    is write-once: a decision id asked before with other values keeps its
    first request and the verdict on it, which is not a verdict on this one."""
    q = read_committed(manifest, decision_id, timeout_s=timeout_s, key=request_key(manifest, decision_id))
    if not q["ok"]:
        return "request_unread"
    held = q["raw"].decode() if isinstance(q["raw"], bytes) else q["raw"]
    return None if held == raw_request else "request_mismatch"


def record_problem(manifest, record: dict, *, decision_id: str, node_id: str, action: str, command) -> str | None:
    """The first field of a committed record that is not this request's, or
    None. The ledger app wrote the record from the request the site signer
    signed, so a record about another asset, class, command, manifest or
    decision cannot authorize this one."""
    want = {"site": site_of(manifest), "decision_id": decision_id, "node_id": node_id, "action": action,
            "command": reqai.normalize_command(action, command), "manifest_hash": manifest.manifest_hash,
            "placement": "ledger"}
    for field, value in want.items():
        if record.get(field) != value:
            return field
    return None


def submit(manifest, raw_request: str, decision_id: str, writer: ledger.LedgerWriter, timeout_s: float) -> dict:
    """Hands the signed request to every validator's mempool. {"accepted":
    bool, "code", "log"}: accepted when at least one validator took it (or
    already holds it); else the refusal of the validator that answered."""
    eps = reqai.validators_rpc(manifest)
    tx = ledger.build_tx(writer, _pinned_chain(manifest), request_key(manifest, decision_id), None,
                         raw_value=raw_request)
    params = {"tx": base64.b64encode(tx).decode()}

    def one(ep):
        try:
            return ledger._rpc_one(ep, "broadcast_tx_sync", params, timeout_s)
        except RuntimeError as e:
            if "already exists in cache" in str(e):
                return {"code": 0}
            raise

    refusal, taken = None, 0
    for _, got in _each(eps, one, timeout_s + 0.5):
        if isinstance(got, Exception):
            continue
        if int(got.get("code", 0)) == 0:
            # every validator is handed the request, so that the next
            # proposer holds it whichever validator that is; one is enough
            # to go on, the others receive it by gossip
            taken += 1
            if taken >= reqai.fault_tolerance(manifest) + 1:
                break
        else:
            refusal = {"accepted": False, "code": int(got["code"]), "log": got.get("log")}
    if taken:
        return {"accepted": True, "code": 0, "log": None}
    return refusal or {"accepted": False, "code": None, "log": "no validator reachable"}


def decide(manifest, writer: ledger.LedgerWriter, *, decision_id: str, node_id: str, action: str, command,
           threat_confidence: float, policy_version: str, timeout_s: float) -> dict:
    """The signer's side. {"ok", "verdict", "tier", "policy_version",
    "reason", "count", "latency_s", "timed_out", "code"}; ok only with a
    committed record for exactly this request. Without one the caller
    escalates: the reason says whether the validators refused the request,
    reached no agreement before timeout_s, or returned a record that is not
    this request's. A verdict counts only when the request the validators
    hold under the decision id is the one built here (request_problem)."""
    t0 = time.perf_counter()
    deadline = t0 + timeout_s
    raw = reqai.ledger_request(site=site_of(manifest), decision_id=decision_id, node_id=node_id, action=action,
                               command=command, manifest_hash=manifest.manifest_hash,
                               policy_version=policy_version, threat_confidence=threat_confidence)
    out = {"ok": False, "verdict": None, "tier": None, "policy_version": None, "reason": None, "count": 0,
           "timed_out": False, "code": None}
    sent = submit(manifest, raw, decision_id, writer, min(READ_TIMEOUT_S, timeout_s))
    if not sent["accepted"]:
        out["reason"] = "request_refused" if sent["code"] else "ledger_unreachable"
        out["code"], out["log"] = sent["code"], sent["log"]
    else:
        while True:
            r = read_committed(manifest, decision_id, timeout_s=max(0.1, min(READ_TIMEOUT_S, deadline - time.perf_counter())))
            out["count"] = r["count"]
            if r["ok"]:
                rec = r["record"]
                problem = record_problem(manifest, rec, decision_id=decision_id, node_id=node_id, action=action,
                                         command=command)
                if problem:
                    out["reason"] = f"record_mismatch: {problem}"
                elif (problem := request_problem(manifest, decision_id, raw, timeout_s=max(
                        0.1, min(READ_TIMEOUT_S, deadline - time.perf_counter())))):
                    out["reason"] = problem
                else:
                    out.update(ok=True, verdict=rec.get("verdict"), tier=rec.get("tier"),
                               policy_version=rec.get("policy_version"))
                break
            if time.perf_counter() + POLL_S >= deadline:
                out["reason"], out["timed_out"] = "no_committed_verdict", True
                break
            time.sleep(POLL_S)
    out["latency_s"] = time.perf_counter() - t0
    return out
