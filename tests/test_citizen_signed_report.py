from io import BytesIO
from zipfile import ZipFile

import pytest

from test_signed_neural_report import report_case
from test_verified_neural import signed_case, binaries


def test_citizen_export(report_case):
    from citizen_signed_report import prepare_citizen_report

    summary, package = prepare_citizen_report(*report_case)

    assert summary["signature_valid"] is True
    assert summary["decision"] == "HUMAN_REVIEW"
    assert summary["automatic_action"] is False
    assert summary["source_authenticity"] == "NOT_ESTABLISHED"

    with ZipFile(BytesIO(package)) as archive:
        assert set(archive.namelist()) == {
            "report.json", "report.sig"
        }
        assert archive.read("report.json") == report_case[0]
        assert archive.read("report.sig") == report_case[1]


@pytest.mark.parametrize("attack", [
    "document", "signature", "context", "key"
])
def test_citizen_rejects_tampering(report_case, attack):
    from citizen_signed_report import prepare_citizen_report

    doc, sig, pub, trusted, context = report_case

    if attack == "document":
        doc += b"ALTERED"
    elif attack == "signature":
        sig = bytes(64)
    elif attack == "context":
        context = dict(context, scope="OTHER-CASE")
    elif attack == "key":
        trusted = "a" * 64

    with pytest.raises(ValueError):
        prepare_citizen_report(
            doc, sig, pub, trusted, context
        )
