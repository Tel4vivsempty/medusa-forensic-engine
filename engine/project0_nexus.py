"""Proyecto 0: evidence orchestration."""

import json
import hashlib

from .aegis_msep_bridge import evaluate_inference
from .jessa_grounding_gate import validate_claims

POLICY = {
    "read_only_default": True,
    "authorization_required": True,
    "automatic_publication": False,
    "human_review": True
}

def digest(data):
    return hashlib.sha256(
        json.dumps(
            data,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False
        ).encode()
    ).hexdigest()

def orchestrate(manifest, inference,
                observations, claims, *,
                authorized):

    if authorized is not True:
        return {
            "decision": "ACCESS_DENIED",
            "automatic_action": False
        }

    if manifest.get("name") != "PROYECTO 0":
        raise ValueError("INVALID_PROJECT")

    for key, value in POLICY.items():
        if manifest.get("policy", {}).get(key) is not value:
            raise ValueError("POLICY_VIOLATION")

    report = {
        "schema": "medusa.project0.nexus.v0.1",
        "manifest_sha256": digest(manifest),
        "input_sha256": digest({
            "inference": inference,
            "observations": observations,
            "claims": claims
        }),
        "grounding": validate_claims(
            observations, claims
        ),
        "scientific_evaluation": evaluate_inference(
            inference, authorized=True
        ),
        "decision": "HUMAN_REVIEW",
        "automatic_action": False,
        "automatic_publication": False
    }

    return {
        "report": report,
        "report_sha256": digest(report)
    }
