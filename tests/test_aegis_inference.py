import pytest
from engine.aegis_inference import infer

def sample(entropy=7.9):
    return {
        "integrity": "PASS",
        "fragments": 1,
        "records": [{
            "binary": {
                "entropy": entropy,
                "potential_sensitive": True
            }
        }]
    }

def test_high_entropy():
    r = infer(sample())
    assert r["hypotheses"][
        "compression_or_encryption"
    ] == "POSSIBLE"

def test_no_malware_verdict():
    assert infer(sample())["malware"] == "NOT_ASSESSED"

def test_human_review():
    r = infer(sample())
    assert r["decision"] == "HUMAN_REVIEW"
    assert r["automatic_action"] is False

def test_invalid_integrity():
    r = sample()
    r["integrity"] = "FAIL"
    with pytest.raises(ValueError):
        infer(r)

def test_invalid_entropy():
    with pytest.raises(ValueError):
        infer(sample(9))

def test_inconsistent_inventory():
    r = sample()
    r["fragments"] = 2
    with pytest.raises(ValueError):
        infer(r)

def test_independence():
    assert infer(sample())[
        "source_independence"
    ] == "NOT_ESTABLISHED"
