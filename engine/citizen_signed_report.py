"""MEDUSA Citizen Reports v0.11."""

from io import BytesIO
from zipfile import ZipFile, ZIP_DEFLATED

from signed_neural_report import verify_signed_report


def prepare_citizen_report(
    document, signature, public_key,
    trusted_report_key, expected_context
):
    verified = verify_signed_report(
        document, signature, public_key,
        trusted_report_key, expected_context
    )

    summary = {
        "schema": "medusa.citizen.report.v1",
        "signature_valid": True,
        "report_sha256": verified["report_sha256"],
        "report_key_sha256": trusted_report_key,
        "decision": "HUMAN_REVIEW",
        "automatic_action": False,
        "source_authenticity": "NOT_ESTABLISHED",
        "runtime_provenance": "NOT_ESTABLISHED",
        "message": (
            "Firma e integridad verificadas. "
            "El informe requiere revision humana. "
            "No demuestra por si solo la autenticidad "
            "de las fuentes."
        )
    }

    package = BytesIO()

    with ZipFile(package, "w", ZIP_DEFLATED) as archive:
        archive.writestr("report.json", document)
        archive.writestr("report.sig", signature)

    return summary, package.getvalue()
