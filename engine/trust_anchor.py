"""MEDUSA signed trust anchor v0.7."""

import hashlib
import json

from pathlib import Path
from tempfile import TemporaryDirectory

from crypto_trust import verify
from signed_checkpoint_chain import (
    valid_hash, read_limited, unique_fields
)
from checkpoint_provenance import consultar_procedencia


def verificar_anclaje(
    anchor, signature, public_key,
    trusted_key, trusted_digest,
    expected_scope
):
    if not valid_hash(trusted_digest):
        raise ValueError("TRUSTED_ANCHOR_REQUIRED")

    data = read_limited(anchor, 65536)
    digest = hashlib.sha256(data).hexdigest()

    if digest != trusted_digest:
        raise ValueError("UNTRUSTED_ANCHOR")

    with TemporaryDirectory() as tmp:
        root = Path(tmp)

        doc = root / "anchor.json"
        sig = root / "anchor.sig"
        key = root / "anchor.pem"

        doc.write_bytes(data)
        sig.write_bytes(read_limited(signature, 64))
        key.write_bytes(read_limited(public_key, 16384))

        trust = verify(doc, sig, key, trusted_key)

        if not trust["signature_valid"]:
            raise ValueError("INVALID_ANCHOR_SIGNATURE")

    anchor_data = json.loads(
        data, object_pairs_hook=unique_fields
    )

    fields = {
        "schema",
        "scope",
        "head_sha256",
        "checkpoint_key_sha256"
    }

    if (
        not isinstance(anchor_data, dict)
        or set(anchor_data) != fields
        or anchor_data["schema"] != "medusa.anchor.v1"
    ):
        raise ValueError("INVALID_ANCHOR_SCHEMA")

    if anchor_data["scope"] != expected_scope:
        raise ValueError("ANCHOR_SCOPE_MISMATCH")

    for field in (
        "head_sha256", "checkpoint_key_sha256"
    ):
        if not valid_hash(anchor_data[field]):
            raise ValueError("INVALID_ANCHOR_HASH")

    if anchor_data["checkpoint_key_sha256"] == (
        trust["public_key_sha256"]
    ):
        raise ValueError("ANCHOR_KEY_NOT_SEPARATE")

    return anchor_data


def consultar_anclada(
    baseline, events, snapshot,
    signature, key, trusted_key,
    evidence_by_hash,
    anchor, anchor_signature, anchor_key,
    trusted_anchor_key, trusted_anchor_digest,
    expected_scope
):
    trusted = verificar_anclaje(
        anchor, anchor_signature, anchor_key,
        trusted_anchor_key, trusted_anchor_digest,
        expected_scope
    )

    if trusted["checkpoint_key_sha256"] != trusted_key:
        raise ValueError("CHECKPOINT_KEY_MISMATCH")

    result = consultar_procedencia(
        baseline, events, snapshot,
        signature, key, trusted_key,
        trusted["head_sha256"],
        evidence_by_hash
    )

    for record in result["records"]:
        if record["case_id"] != trusted["scope"]:
            raise ValueError(
                "ANCHOR_EVIDENCE_SCOPE_MISMATCH"
            )

    result["anchor_scope"] = trusted["scope"]

    for record in result["records"]:
        if record["case_id"] != trusted["scope"]:
            raise ValueError("ANCHOR_EVIDENCE_SCOPE_MISMATCH")

    result["anchor_scope"] = trusted["scope"]
    result["anchor_origin"] = "SIGNED_PINNED_ANCHOR"
    result["anchor_sha256"] = trusted_anchor_digest
    result["anchor_signature"] = "VERIFIED"
    result["anchor_key_separation"] = True
    result["anchor_independence"] = "NOT_ESTABLISHED"

    return result
