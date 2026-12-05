import json

from unittest.mock import patch

import pytest

from test_verified_neural import (
    signed_case, binaries, keys, digest
)

COMMIT = "dc4aacd29604a68eb27513d5871a413eef837cdf"


@pytest.fixture
def report_case(signed_case):
    from crypto_trust import fingerprint
    from signed_neural_report import issue_signed_report

    c = signed_case
    root = c["database"].parent

    private, public = keys(root, "report")
    trusted = fingerprint(public)

    anchor = json.loads(c["anchor"].read_text())

    context = {
        "scope": c["expected_scope"],
        "snapshot_sha256": digest(c["database"]),
        "anchor_sha256": c["trusted_anchor_digest"],
        "checkpoint_head": anchor["head_sha256"],
        "checkpoint_key": c["trusted_checkpoint_key"],
        "anchor_key": c["trusted_anchor_key"],
        "declared_engine_commit": COMMIT,
        "first": c["first"],
        "second": c["second"]
    }

    document, signature = issue_signed_report(
        c, private, public, trusted, COMMIT
    )

    return document, signature, public, trusted, context


def test_signed_report(report_case):
    from signed_neural_report import verify_signed_report

    result = verify_signed_report(*report_case)

    assert result["signature_valid"] is True
    assert result["decision"] == "HUMAN_REVIEW"
    assert result["automatic_action"] is False
    assert result["runtime_provenance"] == "NOT_ESTABLISHED"


@pytest.mark.parametrize("attack,error", [
    ("document", "INVALID_REPORT_SIGNATURE"),
    ("signature", "INVALID_REPORT_SIGNATURE"),
    ("scope", "REPORT_CONTEXT_MISMATCH"),
    ("snapshot", "REPORT_CONTEXT_MISMATCH"),
    ("commit", "REPORT_CONTEXT_MISMATCH"),
    ("key", "UNTRUSTED_PUBLIC_KEY"),
    ("query", "REPORT_CONTEXT_MISMATCH")
])
def test_reject_modified_report(
    report_case, attack, error
):
    from signed_neural_report import verify_signed_report

    doc, sig, pub, trusted, context = report_case

    if attack == "document":
        doc = doc.replace(
            b"HUMAN_REVIEW", b"AUTO_VERDICT"
        )
    elif attack == "signature":
        sig = bytes(64)
    elif attack == "scope":
        context["scope"] = "OTHER-CASE"
    elif attack == "snapshot":
        context["snapshot_sha256"] = "a" * 64
    elif attack == "commit":
        context["declared_engine_commit"] = "a" * 40
    elif attack == "key":
        trusted = "a" * 64
    elif attack == "query":
        context["first"] = "D"

    with pytest.raises(ValueError, match=error):
        verify_signed_report(
            doc, sig, pub, trusted, context
        )


def test_report_key_separation(signed_case):
    from signed_neural_report import issue_signed_report

    c = signed_case

    with pytest.raises(
        ValueError, match="REPORT_KEY_NOT_SEPARATE"
    ):
        issue_signed_report(
            c, c["database"],
            c["checkpoint_key"],
            c["trusted_checkpoint_key"],
            COMMIT
        )


def test_no_signature_for_invalid_input(signed_case):
    from crypto_trust import fingerprint
    from signed_neural_report import issue_signed_report

    c = signed_case
    private, public = keys(
        c["database"].parent, "report"
    )

    with c["database"].open("ab") as f:
        f.write(b"ALTERED")

    with patch("signed_neural_report._sign") as signer:
        with pytest.raises(
            ValueError, match="SNAPSHOT_HASH_MISMATCH"
        ):
            issue_signed_report(
                c, private, public,
                fingerprint(public), COMMIT
            )

        signer.assert_not_called()
