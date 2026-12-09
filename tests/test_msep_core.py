import pytest
from engine.msep_core import evaluate_sufficiency


def evidence(
    key="A",
    outcome="SUPPORT",
    reviewed=True,
    digest="a" * 64
):
    return dict(
        criterion=key,
        outcome=outcome,
        reviewed=reviewed,
        sha256=digest
    )


def run(rows, required=("A",), **kwargs):
    return evaluate_sufficiency(
        required, rows,
        **({"authorized": True} | kwargs)
    )


def test_sufficient():
    assert run([evidence()])["decision"] == "CLOSE_SUFFICIENT"


def test_duplicates():
    r = run([evidence()] * 100, ("A", "B"))
    assert r["decision"] == "INDETERMINATE"
    assert r["duplicates"] == 99
    assert r["missing"] == ["B"]


def test_refutation():
    r = run([evidence(outcome="REFUTE")])
    assert r["decision"] == "HYPOTHESIS_REFUTED"


def test_contradiction():
    r = run([
        evidence(),
        evidence(outcome="REFUTE")
    ])
    assert r["decision"] == "HUMAN_REVIEW"


def test_unreviewed():
    r = run([evidence(reviewed=False)])
    assert r["action"] == "CONTINUE"


def test_exhausted():
    assert run([], exhausted=True)["action"] == "STOP"


def test_denied():
    r = run([], authorized=False)
    assert r["decision"] == "ACCESS_DENIED"


def test_invalid_hash():
    with pytest.raises(ValueError):
        run([evidence(digest="bad")])


def test_order():
    rows = [
        evidence(),
        evidence("B", digest="b" * 64)
    ]
    assert run(rows, ("A", "B")) == run(
        rows[::-1], ("B", "A")
    )


def test_out_of_scope():
    with pytest.raises(ValueError):
        run([evidence("B")])
