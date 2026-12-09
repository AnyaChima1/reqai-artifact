"""Ledger writers outside the two graphs go through the core (PLAN.md WS5),
and sign with their role's writer key (ADR 0016). The reintegration CLI
tests moved to agents/core/test_operator.py with the round 3 operator
redesign.

Uses the signed stub ledger (agents/core/test_ledger_support.py), which
enforces the DAAISA ledger app's rules, so it needs no running cluster.
"""
from __future__ import annotations

import json
import time

from agents.core import ledger
from agents.core.test_ledger_support import signed_ledger  # noqa: F401  (fixture)


def test_decoy_interactions_reach_ledger_aggregated_and_signed(signed_ledger, tmp_path, monkeypatch):  # noqa: F811
    from agents.core.manifest import active_manifest
    from agents.deception import ledger_hook
    spool = tmp_path / "bay.audit.jsonl"
    agg = ledger_hook.InteractionAggregator(str(spool), interval_s=3600, samples=2, decoy="bay-1")
    for fc in (3, 3, 3, 8):
        agg.add(fc, 1 if fc == 8 else None)
    line = agg.flush()
    assert line["total"] == 4 and line["counts"] == {"3": 3, "8.1": 1} and len(line["samples"]) == 2
    assert spool.stat().st_mode & 0o777 == 0o600
    assert agg.flush() is None                     # nothing new, no line
    site = "replay"                                # the stub allowlist scopes decoy.replay.>
    fwd = ledger_hook.DecoyAuditForwarder(site, signed_ledger.url, poll_s=0.05)
    fwd.add_spool("bay-1", spool)
    fwd.start()
    try:
        deadline = time.monotonic() + 5
        while not signed_ledger.txs and time.monotonic() < deadline:
            time.sleep(0.02)
        assert fwd.flush(5)
    finally:
        fwd.stop()
    assert len(signed_ledger.txs) == 1             # one aggregate, not one commit per request
    key, value = signed_ledger.txs[0]
    assert key.startswith(f"decoy.{site}.bay-1.")
    assert value["kind"] == "decoy_interaction_aggregate" and value["total"] == 4
    assert value["manifest_hash"] == active_manifest().manifest_hash
    prov = ledger.verify_provenance(signed_ledger.url, key, {ledger.public_key_of(signed_ledger.key_dir / "decoy.key")})
    assert prov and prov["writer"].endswith("-decoy")
    # re-reading the spool after a restart does not double-commit
    fwd2 = ledger_hook.DecoyAuditForwarder(site, signed_ledger.url)
    fwd2.add_spool("bay-1", spool)
    fwd2.poll_once()
    decoy, rec = fwd2._q.get_nowait()
    fwd2._commit(decoy, rec)
    assert fwd2.counters["committed"] == 1 and len(signed_ledger.txs) == 1


def test_decoy_hook_is_noop_without_spool(monkeypatch):
    monkeypatch.delenv("DAAISA_DECOY_AUDIT_SPOOL", raising=False)
    from agents.deception import ledger_hook
    assert ledger_hook._get_aggregator() is None
    ledger_hook.record_decoy_interaction(3, None)      # returns, writes nothing


def test_decoy_hook_never_commits_from_the_decoy(signed_ledger, tmp_path, monkeypatch):  # noqa: F811
    """The decoy side writes only its spool, even with a ledger configured."""
    from agents.deception import ledger_hook
    monkeypatch.setenv("DAAISA_DECOY_AUDIT_SPOOL", str(tmp_path / "s.jsonl"))
    monkeypatch.setenv("DAAISA_DECOY_AUDIT_INTERVAL_S", "3600")
    for _ in range(50):
        ledger_hook.record_decoy_interaction(3, None)
    rec = ledger_hook.flush()
    assert rec["total"] == 50
    assert signed_ledger.txs == []
    lines = (tmp_path / "s.jsonl").read_text().splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["total"] == 50


def test_decoy_aggregator_bounded_drop_oldest(tmp_path):
    from agents.deception import ledger_hook
    agg = ledger_hook.InteractionAggregator(str(tmp_path / "s.jsonl"), interval_s=3600, buffer_max=10)
    for i in range(25):
        agg.add(i, None)
    rec = agg.flush()
    assert rec["total"] == 10 and rec["dropped"] == 15
    assert set(rec["counts"]) == {str(i) for i in range(15, 25)}


def test_federated_round_provenance_commits_core_records(signed_ledger):  # noqa: F811
    import pytest
    pytest.importorskip("trio")
    from agents.perception.federated_training_graph import commit_round_provenance
    fed = {"round_update_hashes": {"0": [{"round": 1, "hash": "h01"}], "1": [{"round": 1, "hash": "h11"}]}}
    out = commit_round_provenance(signed_ledger.url, 7, fed, 0.9)
    assert out["committed"] and out["n_events"] == 2
    keys = [k for k, _ in signed_ledger.txs]
    assert keys == ["req12fed_prod_s7_c0_r1", "req12fed_prod_s7_c1_r1"]
    v = signed_ledger.txs[0][1]
    assert v["kind"] == "federated_round" and v["update_hash"] == "h01" and v["manifest_hash"]
    assert signed_ledger.provenance["req12fed_prod_s7_c0_r1"]["writer"].endswith("-fl")
