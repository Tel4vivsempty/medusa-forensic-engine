from engine.jessa_grounding_gate import validate_claims

def test_supported():
    r = validate_claims(
        {"1": {"xref": True}},
        [{"documento": 1, "afirmacion": "xref"}]
    )
    assert r["supported"] == 1

def test_unsupported():
    r = validate_claims(
        {"1": {"xref": False}},
        [{"documento": 1, "afirmacion": "xref"}]
    )
    assert r["results"][0]["resultado"] == \
        "NOT_SUPPORTED_BY_INDICATOR"

def test_missing_evidence():
    r = validate_claims(
        {},
        [{"documento": 1, "afirmacion": "xref"}]
    )
    assert r["results"][0]["resultado"] == \
        "INSUFFICIENT_EVIDENCE"

def test_no_automatic_action():
    r = validate_claims({}, [])
    assert r["automatic_action"] is False
    assert r["decision"] == "HUMAN_REVIEW"
