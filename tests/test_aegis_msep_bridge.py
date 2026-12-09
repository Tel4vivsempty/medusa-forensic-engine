import pytest

from engine.aegis_msep_bridge import (
    evaluate_inference,
    CRITERIA,
)


def sample():
    return {
        "schema": "medusa.inference.v1",
        "hypotheses": {
            k: "POSSIBLE" for k in CRITERIA
        },
    }


def run():
    return evaluate_inference(
        sample(), authorized=True
    )


def test_insufficient():
    for e in run()["evaluations"].values():
        assert e["scientific_evaluation"][
            "decision"
        ] == "INDETERMINATE"


def test_missing_criteria():
    for name, e in run()["evaluations"].items():
        assert set(e["scientific_evaluation"][
            "missing"
        ]) == set(CRITERIA[name])


def test_no_fabrication():
    assert run()["reviewed_findings"] == 0


def test_human_review():
    assert run()["decision"] == "HUMAN_REVIEW"
    assert run()["automatic_action"] is False


def test_denied():
    assert evaluate_inference(
        {}, authorized=False
    )["decision"] == "ACCESS_DENIED"


def test_invalid_schema():
    with pytest.raises(ValueError):
        evaluate_inference({}, authorized=True)


def test_no_malware_verdict():
    assert run()["malware"] == "NOT_ASSESSED"
