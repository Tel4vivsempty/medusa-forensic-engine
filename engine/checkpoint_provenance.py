"""MEDUSA checkpoint-bound provenance v0.7."""

from checkpoint_memory import consultar_checkpoint
from evidence_provenance import verificar_procedencia


def consultar_procedencia(
    baseline, events, snapshot,
    signature, key, trusted_key,
    expected_head, evidence_by_hash
):
    checkpoint = consultar_checkpoint(
        baseline, events, snapshot,
        signature, key, trusted_key,
        expected_head
    )

    records = checkpoint[
        "verified_memory"
    ]["memory"]["memory"]

    verified = []

    for record in records:
        digest = record[
            "classification"
        ]["input_sha256"]

        if digest not in evidence_by_hash:
            raise ValueError(
                "PROVENANCE_NOT_ESTABLISHED"
            )

        verified.append(
            verificar_procedencia(
                evidence_by_hash[digest],
                record
            )
        )

    return {
        "schema": "medusa.checkpoint.provenance.v1",
        "checkpoint_chain": checkpoint[
            "checkpoint_chain"
        ],
        "records_verified": len(verified),
        "records": verified,
        "anchor_origin": "CALLER_SUPPLIED",
        "source_authenticity": "NOT_ESTABLISHED",
        "independent_timestamp": "NOT_ESTABLISHED",
        "automatic_verdict": False,
        "decision": "HUMAN_REVIEW"
    }
