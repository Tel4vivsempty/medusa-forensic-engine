"""MEDUSA evidence provenance v0.7."""

import hashlib
import json

from pathlib import Path
from tempfile import TemporaryDirectory

from evidence_gate import MAX_BYTES
from signed_checkpoint_chain import read_limited, unique_fields
from medusa_pipeline import analizar


def verificar_procedencia(evidence, record):

    source = Path(evidence).expanduser()

    if source.is_symlink() or not source.is_file():
        raise ValueError("PROVENANCE_NOT_ESTABLISHED")

    if source.suffix.lower() != ".json":
        raise ValueError("UNSUPPORTED_EVIDENCE")

    data = read_limited(source, MAX_BYTES)
    digest = hashlib.sha256(data).hexdigest()

    stored = record["classification"]

    if stored["input_sha256"] != digest:
        raise ValueError("EVIDENCE_HASH_MISMATCH")

    from signed_checkpoint_chain import unique_fields

    case = json.loads(
        data, object_pairs_hook=unique_fields
    )

    if not isinstance(case, dict):
        raise ValueError("INVALID_EVIDENCE_SCHEMA")

    case_id = case.get("case_id")

    if not isinstance(case_id, str) or not case_id.strip():
        raise ValueError("CASE_ID_REQUIRED")

    case = json.loads(data, object_pairs_hook=unique_fields)

    if not isinstance(case, dict):
        raise ValueError("INVALID_EVIDENCE_SCHEMA")

    case_id = case.get("case_id")

    if not isinstance(case_id, str) or not case_id.strip():
        raise ValueError("CASE_ID_REQUIRED")

    with TemporaryDirectory() as tmp:
        snapshot = Path(tmp) / "evidence.json"
        snapshot.write_bytes(data)
        result = analizar(snapshot, meta=True)

    meta = result["meta_audit"]
    clas = meta["clasificacion"]

    state = clas["reported_account_state"]

    codes = {
        "DISABLED": "META-ACCOUNT-DISABLED-001",
        "UNKNOWN": "META-STATE-UNKNOWN"
    }

    if state not in codes:
        raise ValueError("INVALID_STATE")

    if (
        meta["sha256_objetivo"] != digest
        or meta["integridad"] != "HASH_COINCIDENTE"
        or clas["decision"] != "HUMAN_REVIEW"
    ):
        raise ValueError("DERIVATION_REJECTED")

    expected = {
        "schema": "medusa.meta.store.v1",
        "input_sha256": digest,
        "state": state,
        "internal_code": codes[state],
        "decision": "HUMAN_REVIEW"
    }

    payload = json.dumps(
        expected,
        sort_keys=True,
        separators=(",", ":")
    )

    expected_id = hashlib.sha256(
        payload.encode()
    ).hexdigest()

    if (
        stored != expected
        or record["record_id"] != expected_id
    ):
        raise ValueError("RECORD_PROVENANCE_REJECTED")

    return {
        "schema": "medusa.provenance.v1",
        "record_id": expected_id,
        "case_id": case_id,
        "reported_state": state,
        "reported_state": state,
        "case_id": case_id,
        "evidence_sha256": digest,
        "provenance": "DERIVATION_MATCH",
        "source_authenticity": "NOT_ESTABLISHED",
        "independent_timestamp": "NOT_ESTABLISHED",
        "automatic_verdict": False,
        "decision": "HUMAN_REVIEW"
    }
