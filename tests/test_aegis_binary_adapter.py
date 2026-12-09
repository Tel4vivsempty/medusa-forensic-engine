from unittest.mock import patch
from engine.aegis_binary_adapter import inspect_binary
from engine.evidence_gate import inspeccionar

def test_empty():
    r = inspect_binary(b"")
    assert r["entropy"] == 0
    assert r["bytes"] == 0

def test_null_bytes():
    r = inspect_binary(bytes(32768))
    assert r["entropy"] == 0
    assert r["null_percent"] == 100

def test_uniform_distribution():
    r = inspect_binary(bytes(range(256))*128)
    assert r["entropy"] == 8.0

def test_histogram():
    a = inspect_binary(b"ABCD")
    b = inspect_binary(b"DCBA")
    assert a["histogram_sha256"] == b["histogram_sha256"]

def test_sensitive_signature():
    with patch(
        "engine.aegis_binary_adapter.subprocess.run"
    ) as mock:
        mock.return_value.stdout = b"OpenPGP Secret Key"
        r = inspect_binary(b"synthetic")
        assert r["potential_sensitive"] is True

def test_signature_unavailable():
    with patch(
        "engine.aegis_binary_adapter.subprocess.run",
        side_effect=FileNotFoundError
    ):
        r = inspect_binary(b"synthetic")
        assert r["signature"] == "UNAVAILABLE"

def test_native_integration(tmp_path):
    p = tmp_path / "100001"
    p.write_bytes(bytes(range(256))*128)
    r = inspeccionar(p)
    assert r["pack"] == "pack.binary.fragment"
    assert r["binary"]["entropy"] == 8.0

def test_no_automatic_verdict():
    r = inspect_binary(bytes(range(256)))
    assert r["malware"] == "NOT_ASSESSED"
    assert r["human_review"] is True
