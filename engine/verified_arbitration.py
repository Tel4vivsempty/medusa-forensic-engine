"""MEDUSA verified arbitration v0.7."""

from trust_anchor import consultar_anclada
from meta_audit_arbiter import arbitrar_observacion


def arbitrar_verificada(*args, **kwargs):

    verified = consultar_anclada(*args, **kwargs)

    if not verified["records"]:
        raise ValueError("NO_VERIFIED_EVIDENCE")

    observations = []

    for record in verified["records"]:

        arbitration = arbitrar_observacion(
            record["evidence_sha256"],
            record["reported_state"]
        )

        observations.append({
            "record_id": record["record_id"],
            "case_id": record["case_id"],
            "arbitration": arbitration
        })

    return {
        "schema": "medusa.verified.arbitration.v1",
        "case_id": verified["anchor_scope"],
        "anchor_sha256": verified["anchor_sha256"],
        "checkpoint_chain": verified["checkpoint_chain"],
        "records_verified": len(observations),
        "observations": observations,
        "source_independence": "NOT_ESTABLISHED",
        "source_authenticity": "NOT_ESTABLISHED",
        "anchor_independence": "NOT_ESTABLISHED",
        "attribution": "NOT_ESTABLISHED",
        "automatic_verdict": False,
        "decision": "HUMAN_REVIEW"
    }
