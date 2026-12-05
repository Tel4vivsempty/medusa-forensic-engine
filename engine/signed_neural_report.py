"""MEDUSA signed neural reports v0.10."""

import json
import re
import subprocess

from pathlib import Path
from tempfile import TemporaryDirectory

from crypto_trust import verify, fingerprint
from signed_checkpoint_chain import (
    read_limited, unique_fields
)
from verified_neural import verified_report

MAX_REPORT = 1048576

CONTEXT_FIELDS = {
    "scope",
    "snapshot_sha256",
    "anchor_sha256",
    "checkpoint_head",
    "checkpoint_key",
    "anchor_key",
    "declared_engine_commit",
    "first",
    "second"
}


def canonical(data):
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False
    ).encode("utf-8")


def validate_context(context, report_key):
    if set(context) != CONTEXT_FIELDS:
        raise ValueError("INVALID_CONTEXT")

    for field in (
        "snapshot_sha256", "anchor_sha256",
        "checkpoint_head", "checkpoint_key",
        "anchor_key"
    ):
        if not re.fullmatch(
            r"[a-f0-9]{64}", context[field]
        ):
            raise ValueError("INVALID_CONTEXT_HASH")

    if not re.fullmatch(
        r"[a-f0-9]{40}",
        context["declared_engine_commit"]
    ):
        raise ValueError("INVALID_ENGINE_COMMIT")

    if len({
        context["checkpoint_key"],
        context["anchor_key"],
        report_key
    }) != 3:
        raise ValueError("REPORT_KEY_NOT_SEPARATE")


def _sign(document, private_key, signature):
    subprocess.run([
        "openssl", "pkeyutl",
        "-sign", "-rawin",
        "-inkey", str(private_key),
        "-in", str(document),
        "-out", str(signature)
    ], check=True, capture_output=True, timeout=30)


def verify_signed_report(
    document, signature, public_key,
    trusted_report_key, expected_context
):
    validate_context(
        expected_context, trusted_report_key
    )

    if not 0 < len(document) <= MAX_REPORT:
        raise ValueError("REPORT_SIZE_INVALID")

    if len(signature) != 64:
        raise ValueError("INVALID_SIGNATURE_LENGTH")

    with TemporaryDirectory() as tmp:
        root = Path(tmp)

        doc = root / "report.json"
        sig = root / "report.sig"
        pub = root / "report.pub"

        doc.write_bytes(document)
        sig.write_bytes(signature)
        pub.write_bytes(
            read_limited(public_key, 16384)
        )

        trust = verify(
            doc, sig, pub, trusted_report_key
        )

    if not trust["signature_valid"]:
        raise ValueError("INVALID_REPORT_SIGNATURE")

    envelope = json.loads(
        document, object_pairs_hook=unique_fields
    )

    if envelope["schema"] != \
            "medusa.signed.neural.v1":
        raise ValueError("INVALID_REPORT_SCHEMA")

    if envelope["context"] != expected_context:
        raise ValueError("REPORT_CONTEXT_MISMATCH")

    result = envelope["result"]
    context = envelope["context"]
    chain = result["checkpoint_chain"]
    report = result["report"]

    if (
        result["scope"] != context["scope"]
        or result["snapshot_sha256"]
            != context["snapshot_sha256"]
        or result["anchor_sha256"]
            != context["anchor_sha256"]
        or chain["head_sha256"]
            != context["checkpoint_head"]
        or chain["snapshot_sha256"]
            != context["snapshot_sha256"]
        or report["temporal"]["first"]["id"]
            != context["first"]
        or report["temporal"]["second"]["id"]
            != context["second"]
    ):
        raise ValueError("REPORT_BINDING_MISMATCH")

    if (
        result["cryptographic_integrity"] != "VERIFIED"
        or result["decision"] != "HUMAN_REVIEW"
        or result["automatic_action"] is not False
        or report["decision"] != "HUMAN_REVIEW"
        or report["automatic_action"] is not False
    ):
        raise ValueError("UNSAFE_REPORT_DECISION")

    return {
        "signature_valid": True,
        "report_sha256": trust["document_sha256"],
        "report_key_sha256": trusted_report_key,
        "context": context,
        "source_authenticity": "NOT_ESTABLISHED",
        "runtime_provenance": "NOT_ESTABLISHED",
        "decision": "HUMAN_REVIEW",
        "automatic_action": False
    }


def issue_signed_report(
    case, private_key, public_key,
    trusted_report_key, declared_engine_commit
):
    if fingerprint(public_key) != trusted_report_key:
        raise ValueError("UNTRUSTED_REPORT_KEY")

    if trusted_report_key in (
        case["trusted_checkpoint_key"],
        case["trusted_anchor_key"]
    ):
        raise ValueError("REPORT_KEY_NOT_SEPARATE")

    result = verified_report(**case)

    context = {
        "scope": result["scope"],
        "snapshot_sha256": result["snapshot_sha256"],
        "anchor_sha256": result["anchor_sha256"],
        "checkpoint_head":
            result["checkpoint_chain"]["head_sha256"],
        "checkpoint_key":
            case["trusted_checkpoint_key"],
        "anchor_key":
            case["trusted_anchor_key"],
        "declared_engine_commit":
            declared_engine_commit,
        "first": case["first"],
        "second": case["second"]
    }

    validate_context(context, trusted_report_key)

    document = canonical({
        "schema": "medusa.signed.neural.v1",
        "context": context,
        "result": result
    })

    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        doc = root / "report.json"
        sig = root / "report.sig"

        doc.write_bytes(document)
        _sign(doc, private_key, sig)
        signature = sig.read_bytes()

    verify_signed_report(
        document, signature, public_key,
        trusted_report_key, context
    )

    return document, signature
