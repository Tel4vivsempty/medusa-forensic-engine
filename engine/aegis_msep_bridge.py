"""AEGIS scientific sufficiency bridge."""

from .msep_core import evaluate_sufficiency

CRITERIA = {
    "compression_or_encryption": (
        "STRUCTURAL_VALIDATION",
        "FORMAT_CONFIRMATION",
    ),
    "cryptographic_material": (
        "OPENPGP_VALIDATION",
        "PROVENANCE",
    ),
    "physical_damage": (
        "DEVICE_DIAGNOSTICS",
        "INDEPENDENT_VERIFICATION",
    ),
    "deliberate_manipulation": (
        "VERIFIED_TIMELINE",
        "ATTRIBUTION",
        "INDEPENDENT_CORROBORATION",
    ),
}


def evaluate_inference(inference, *, authorized):

    if authorized is not True:
        return {
            "decision": "ACCESS_DENIED",
            "automatic_action": False,
        }

    if inference.get("schema") != "medusa.inference.v1":
        raise ValueError("INVALID_SCHEMA")

    hypotheses = inference["hypotheses"]

    if set(hypotheses) != set(CRITERIA):
        raise ValueError("INVALID_HYPOTHESES")

    evaluations = {}

    for name, criteria in CRITERIA.items():
        evaluations[name] = {
            "inference": hypotheses[name],
            "scientific_evaluation":
                evaluate_sufficiency(
                    required=criteria,
                    findings=[],
                    authorized=True,
                    exhausted=False,
                ),
        }

    return {
        "schema": "medusa.aegis.msep.v1",
        "evaluations": evaluations,
        "reviewed_findings": 0,
        "source_independence": "NOT_ESTABLISHED",
        "malware": "NOT_ASSESSED",
        "decision": "HUMAN_REVIEW",
        "automatic_action": False,
    }
