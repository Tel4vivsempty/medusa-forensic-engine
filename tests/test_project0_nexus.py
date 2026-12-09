import json
import pytest

from pathlib import Path
from engine.project0_nexus import orchestrate, digest
from engine.aegis_binary_adapter import inspect_binary
from engine.aegis_inference import infer

ROOT = Path(__file__).resolve().parents[1]

def manifest():
    return json.loads(
        (ROOT / "project0/manifest.json").read_text()
    )

def inference():
    binary = inspect_binary(b"synthetic evidence")

    return infer({
        "integrity": "PASS",
        "fragments": 1,
        "records": [{"binary": binary}]
    })

def run():
    return orchestrate(
        manifest(),
        inference(),
        {"1": {"xref": False, "aes": True}},
        [
            {"documento": 1, "afirmacion": "aes"},
            {"documento": 1, "afirmacion": "xref"}
        ],
        authorized=True
    )

def test_authorization():
    r = orchestrate(
        {}, {}, {}, [], authorized=False
    )
    assert r["decision"] == "ACCESS_DENIED"

def test_grounding():
    r = run()["report"]["grounding"]
    assert r["supported"] == 1
    assert r["results"][1]["resultado"] == (
        "NOT_SUPPORTED_BY_INDICATOR"
    )

def test_science():
    r = run()["report"]["scientific_evaluation"]
    assert r["reviewed_findings"] == 0
    assert r["decision"] == "HUMAN_REVIEW"

def test_integrity():
    r = run()
    assert digest(r["report"]) == r["report_sha256"]

def test_tampering():
    r = run()
    r["report"]["decision"] = "MODIFIED"
    assert digest(r["report"]) != r["report_sha256"]

def test_policy():
    m = manifest()
    m["policy"]["automatic_publication"] = True

    with pytest.raises(ValueError):
        orchestrate(
            m, inference(), {}, [],
            authorized=True
        )

def test_no_automatic_action():
    r = run()["report"]
    assert r["automatic_action"] is False
    assert r["automatic_publication"] is False
    assert r["decision"] == "HUMAN_REVIEW"
