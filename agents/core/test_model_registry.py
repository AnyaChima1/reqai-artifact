"""WS9 model registry tests against the local CometBFT node."""
from __future__ import annotations

import uuid

import pytest
import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agents.core.model_registry import ContentStore, ModelAuthority, registration, sha256_file, verify_loadable

LEDGER = "http://127.0.0.1:26657"


def _up():
    try:
        return requests.get(f"{LEDGER}/status", timeout=1).ok
    except requests.RequestException:
        return False


pytestmark = pytest.mark.skipif(not _up(), reason="local CometBFT not running")


def test_registered_model_loads_others_refused(tmp_path):
    model = tmp_path / "m.onnx"
    model.write_bytes(b"model-bytes-" + uuid.uuid4().bytes)
    auth = ModelAuthority()
    store = ContentStore(tmp_path / "store")
    digest = store.put(model)
    with pytest.raises(PermissionError, match="unregistered"):
        verify_loadable(model, LEDGER, auth.public_key)
    auth.register(LEDGER, digest, kind="forecaster", site="cosim-ieee13", provenance={"round": 3})
    got, reg, data = verify_loadable(store.get(digest), LEDGER, auth.public_key)
    assert got == digest and reg["provenance"] == {"round": 3} and data == model.read_bytes()
    # registered, but for another kind or site: refused (security review: scope)
    with pytest.raises(PermissionError, match="registered for site"):
        verify_loadable(model, LEDGER, auth.public_key, kind="forecaster", site="hil-rtds")
    with pytest.raises(PermissionError, match="registered as"):
        verify_loadable(model, LEDGER, auth.public_key, kind="classifier", site="cosim-ieee13")
    verify_loadable(model, LEDGER, auth.public_key, kind="forecaster", site="cosim-ieee13")
    # one changed byte is a different, unregistered model
    model.write_bytes(model.read_bytes() + b"x")
    with pytest.raises(PermissionError, match="unregistered"):
        verify_loadable(model, LEDGER, auth.public_key)
    # a registration by a different authority does not count
    other = tmp_path / "o.onnx"
    other.write_bytes(b"other-" + uuid.uuid4().bytes)
    ModelAuthority(Ed25519PrivateKey.generate()).register(LEDGER, sha256_file(other), kind="forecaster", site="x")
    _, reason = registration(LEDGER, sha256_file(other), auth.public_key)
    assert reason == "unregistered"           # records are keyed by authority (write-once ledger, ADR 0016)
    # registering again with the same scope is a no-op; another scope is refused (write-once)
    assert auth.register(LEDGER, digest, kind="forecaster", site="cosim-ieee13",
                         provenance={"round": 3}) == {"already_registered": True}
    from agents.core.ledger import LedgerRejected
    with pytest.raises(LedgerRejected, match="write-once"):
        auth.register(LEDGER, digest, kind="forecaster", site="hil-rtds")


def test_store_detects_corruption(tmp_path):
    store = ContentStore(tmp_path / "s")
    f = tmp_path / "f"
    f.write_bytes(b"abc")
    d = store.put(f)
    (tmp_path / "s" / d).write_bytes(b"tampered")
    with pytest.raises(ValueError):
        store.get(d)


def test_detector_refuses_unregistered_forecaster(tmp_path, monkeypatch):
    """With require_registered_model, the forecaster loads only after its
    hash is registered by the configured model authority."""
    import json as _json
    from agents.core.detector import MeasurementDetector
    from agents.core.manifest import REPO_ROOT, load_manifest
    base = (REPO_ROOT / "sites/replay.toml").read_text()
    model = tmp_path / "model_int8.onnx"
    model.write_bytes((REPO_ROOT / "agents/perception/eval/artifacts_stackedgru_feeder_retrain/model/model_int8.onnx")
                      .read_bytes() + uuid.uuid4().bytes)   # unique bytes: an unregistered model
    base = base.replace('model_file = "agents/perception/eval/artifacts_stackedgru_feeder_retrain/model/model_int8.onnx"',
                        f'model_file = "{model}"')
    base = base.replace("[criticality]", "[detector_extra]\n[criticality]")
    base = base.replace("startup_grace_s = 2700.0", "startup_grace_s = 2700.0\nrequire_registered_model = true")
    site_file = tmp_path / "site.toml"
    site_file.write_text(base)
    auth = ModelAuthority()
    monkeypatch.setenv("DAAISA_LEDGER_RPC", LEDGER)
    monkeypatch.setenv("DAAISA_MODEL_AUTHORITY_PUBKEY", auth.public_key.public_bytes_raw().hex())
    # round 3: verification happens when the detector is built (agent start-up)
    with pytest.raises(PermissionError, match="unregistered"):
        MeasurementDetector(load_manifest(site_file))
    auth.register(LEDGER, sha256_file(model), kind="forecaster", site="replay")
    det = MeasurementDetector(load_manifest(site_file))
    assert det.model_source == "ledger"
    # the registered bytes would now load (the appended bytes make ONNX parsing fail, which is fine:
    # the registry check passed, so the error is no longer a PermissionError)
    with pytest.raises(Exception) as exc:
        det._get_forecaster()
    assert not isinstance(exc.value, PermissionError)


def test_detector_loads_the_bytes_it_verified(tmp_path, monkeypatch):
    """No time-of-check/time-of-use gap: the session is built from the
    verified bytes, so swapping the file after the check changes nothing,
    and a registration for another site does not authorize this one."""
    from agents.core import detector as det_mod
    from agents.core.detector import MeasurementDetector
    from agents.core.manifest import REPO_ROOT, load_manifest
    src = REPO_ROOT / "agents/perception/eval/artifacts_stackedgru_feeder_retrain/model/model_int8.onnx"
    model = tmp_path / "model_int8.onnx"
    model.write_bytes(src.read_bytes())
    base = (REPO_ROOT / "sites/replay.toml").read_text()
    base = base.replace(f'model_file = "{src.relative_to(REPO_ROOT)}"', f'model_file = "{model}"')
    base = base.replace("startup_grace_s = 2700.0", "startup_grace_s = 2700.0\nrequire_registered_model = true")
    site_file = tmp_path / "site.toml"
    site_file.write_text(base)
    auth = ModelAuthority()
    monkeypatch.setenv("DAAISA_LEDGER_RPC", LEDGER)
    monkeypatch.setenv("DAAISA_MODEL_AUTHORITY_PUBKEY", auth.public_key.public_bytes_raw().hex())
    manifest = load_manifest(site_file)
    digest = sha256_file(model)
    auth.register(LEDGER, digest, kind="forecaster", site="some-other-site")
    with pytest.raises(PermissionError, match="registered for site"):
        MeasurementDetector(manifest)
    # the ledger is write-once per authority and digest: this site's registration
    # comes from its own authority
    auth = ModelAuthority()
    monkeypatch.setenv("DAAISA_MODEL_AUTHORITY_PUBKEY", auth.public_key.public_bytes_raw().hex())
    auth.register(LEDGER, digest, kind="forecaster", site=manifest.name)
    seen = {}
    import onnxruntime as ort
    real = ort.InferenceSession

    def spy(source, *a, **k):
        seen["source"] = source
        model.write_bytes(b"swapped after the check")   # the attacker's swap
        return real(source, *a, **k)
    det = MeasurementDetector(manifest)
    monkeypatch.setattr(ort, "InferenceSession", spy)
    det._get_forecaster()
    assert isinstance(seen["source"], bytes) and seen["source"] == src.read_bytes()


def _registered_site(tmp_path, monkeypatch, auth, runtime):
    from agents.core.manifest import REPO_ROOT, load_manifest
    src = REPO_ROOT / "agents/perception/eval/artifacts_stackedgru_feeder_retrain/model/model_int8.onnx"
    model = tmp_path / "model_int8.onnx"
    model.write_bytes(src.read_bytes())
    base = (REPO_ROOT / "sites/replay.toml").read_text()
    base = base.replace(f'model_file = "{src.relative_to(REPO_ROOT)}"', f'model_file = "{model}"')
    base = base.replace("startup_grace_s = 2700.0", "startup_grace_s = 2700.0\nrequire_registered_model = true")
    base = base.replace('runtime_dir = "~/.daaisa/run"', f'runtime_dir = "{runtime}"')
    site_file = tmp_path / "site.toml"
    site_file.write_text(base)
    monkeypatch.setenv("DAAISA_MODEL_AUTHORITY_PUBKEY", auth.public_key.public_bytes_raw().hex())
    return load_manifest(site_file), model


def test_start_without_ledger_uses_verified_cache_or_refuses(tmp_path, monkeypatch):
    """Round-3 finding 8: verification at start-up with a local cache. With
    the ledger unreachable, the detector starts on a cached verified copy
    of the same bytes, and refuses to start without one. Scoring never
    calls the registry."""
    import tempfile
    from agents.core import model_registry
    from agents.core.detector import MeasurementDetector
    auth = ModelAuthority()
    runtime = tempfile.mkdtemp(prefix="daaisa-rt-")
    manifest, model = _registered_site(tmp_path, monkeypatch, auth, runtime)
    # no ledger and no cache: refuse to start
    monkeypatch.setenv("DAAISA_LEDGER_RPC", "http://127.0.0.1:9")
    with pytest.raises(PermissionError, match="no verified cached copy"):
        MeasurementDetector(manifest)
    # ledger up: verified and cached
    monkeypatch.setenv("DAAISA_LEDGER_RPC", LEDGER)
    auth.register(LEDGER, sha256_file(model), kind="forecaster", site=manifest.name)
    first = MeasurementDetector(manifest)
    assert first.model_source == "ledger"
    # ledger down at the next start: the cached copy is used
    monkeypatch.setenv("DAAISA_LEDGER_RPC", "http://127.0.0.1:9")
    second = MeasurementDetector(manifest)
    assert second.model_source == "cache" and second._model_bytes == model.read_bytes()
    # scoring with the ledger gone never asks the registry
    calls = []
    monkeypatch.setattr(model_registry, "registration", lambda *a, **k: calls.append(a) or (None, "x"))
    second.prepare()
    import json as _json
    cal = _json.loads(manifest.calibration_path.read_text())["bus-634"]
    for _ in range(second.window + 2):
        second.score("bus-634", cal["mean"])
    assert calls == []
    # a cached registration by another authority is not accepted
    other = ModelAuthority()
    monkeypatch.setenv("DAAISA_MODEL_AUTHORITY_PUBKEY", other.public_key.public_bytes_raw().hex())
    monkeypatch.setattr(model_registry, "registration",
                        lambda *a, **k: (None, "ledger_unreachable: test"))
    with pytest.raises(PermissionError, match="cached registration does not verify"):
        MeasurementDetector(manifest)
