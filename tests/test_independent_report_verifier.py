from io import BytesIO
from zipfile import ZipFile
import warnings

import pytest

from test_signed_neural_report import report_case
from test_verified_neural import signed_case, binaries


def make_zip(entries):
    output = BytesIO()

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)

        with ZipFile(output, "w") as archive:
            for name, data in entries:
                archive.writestr(name, data)

    return output.getvalue()


def test_independent_verification(report_case):
    from citizen_signed_report import prepare_citizen_report
    from independent_report_verifier import verify_package

    _, package = prepare_citizen_report(*report_case)

    result = verify_package(
        package, *report_case[2:]
    )

    assert result["status"] == "VERIFIED"
    assert result["decision"] == "HUMAN_REVIEW"
    assert result["automatic_action"] is False
    assert result["verification"]["signature_valid"] is True


@pytest.mark.parametrize("attack", [
    "document",
    "signature",
    "duplicate",
    "extra",
    "traversal",
    "missing",
    "oversized",
    "invalid_zip",
    "wrong_key",
    "wrong_context"
])
def test_reject_unsafe_package(report_case, attack):
    from independent_report_verifier import verify_package

    doc, sig, pub, trusted, context = report_case

    entries = [
        ("report.json", doc),
        ("report.sig", sig)
    ]

    if attack == "document":
        entries[0] = ("report.json", doc + b"ALTERED")

    elif attack == "signature":
        entries[1] = ("report.sig", bytes(64))

    elif attack == "duplicate":
        entries.append(("report.json", doc))

    elif attack == "extra":
        entries.append(("unknown.txt", b"extra"))

    elif attack == "traversal":
        entries.append(("../escape", b"unsafe"))

    elif attack == "missing":
        entries.pop()

    elif attack == "oversized":
        entries[0] = ("report.json", b"A" * 1100000)

    elif attack == "wrong_key":
        trusted = "a" * 64

    elif attack == "wrong_context":
        context = dict(context, scope="OTHER-CASE")

    package = (
        b"INVALID ZIP"
        if attack == "invalid_zip"
        else make_zip(entries)
    )

    with pytest.raises(ValueError):
        verify_package(
            package, pub, trusted, context
        )
