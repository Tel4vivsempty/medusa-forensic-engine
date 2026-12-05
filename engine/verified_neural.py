"""MEDUSA verified neural processing v0.9."""

import json
import hashlib

from pathlib import Path
from tempfile import TemporaryDirectory

from trust_anchor import verificar_anclaje
from signed_checkpoint_chain import (
    verify_chain, read_limited, unique_fields
)
from jessa_bridge import build_report

MAX_DATABASE = 64 * 1024 * 1024


def verified_report(
    database, baseline, events,
    checkpoint_key, trusted_checkpoint_key,
    anchor, anchor_sig, anchor_key,
    trusted_anchor_key, trusted_anchor_digest,
    expected_scope, first, second
):
    trusted = verificar_anclaje(
        anchor, anchor_sig, anchor_key,
        trusted_anchor_key,
        trusted_anchor_digest,
        expected_scope
    )

    if trusted["checkpoint_key_sha256"] != \
            trusted_checkpoint_key:
        raise ValueError("CHECKPOINT_KEY_MISMATCH")

    with TemporaryDirectory(
        prefix="medusa-verified-"
    ) as tmp:
        root = Path(tmp)

        base = root / "baseline.json"
        base.write_bytes(
            read_limited(baseline, 1048576)
        )

        metadata = json.loads(
            base.read_bytes(),
            object_pairs_hook=unique_fields
        )

        if metadata != {
            "schema": "medusa.neural.baseline.v1",
            "scope": expected_scope
        }:
            raise ValueError("BASELINE_SCOPE_MISMATCH")

        chain = verify_chain(
            base, events,
            checkpoint_key,
            trusted_checkpoint_key,
            trusted["head_sha256"]
        )

        data = read_limited(
            database, MAX_DATABASE
        )

        digest = hashlib.sha256(data).hexdigest()

        if digest != chain["snapshot_sha256"]:
            raise ValueError("SNAPSHOT_HASH_MISMATCH")

        if (
            not data.startswith(b"SQLite format 3\x00")
            or data[18:20] != b"\x01\x01"
        ):
            raise ValueError(
                "STANDALONE_SQLITE_REQUIRED"
            )

        snapshot = root / "verified.db"
        snapshot.write_bytes(data)

        report = build_report(
            snapshot, first, second
        )

        if hashlib.sha256(
            snapshot.read_bytes()
        ).hexdigest() != digest:
            raise ValueError("SNAPSHOT_MODIFIED")

    return {
        "schema": "medusa.verified.neural.v1",
        "scope": expected_scope,
        "snapshot_sha256": digest,
        "anchor_sha256": trusted_anchor_digest,
        "signature_algorithm": "Ed25519",
        "checkpoint_chain": chain,
        "cryptographic_integrity": "VERIFIED",
        "source_authenticity": "NOT_ESTABLISHED",
        "independent_timestamp": "NOT_ESTABLISHED",
        "anchor_independence": "NOT_ESTABLISHED",
        "report": report,
        "decision": "HUMAN_REVIEW",
        "automatic_action": False
    }
