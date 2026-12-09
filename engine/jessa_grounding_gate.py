"""MEDUSA: structured cognitive evidence arbitration."""

def validate_claims(observations, claims):
    results = []

    for claim in claims:
        doc = claim["documento"]
        criterion = claim["afirmacion"]

        observed = observations.get(str(doc), {}).get(
            criterion
        )

        if observed is True:
            status = "SUPPORTED"
        elif observed is False:
            status = "NOT_SUPPORTED_BY_INDICATOR"
        else:
            status = "INSUFFICIENT_EVIDENCE"

        results.append({
            "documento": doc,
            "afirmacion": criterion,
            "resultado": status
        })

    return {
        "schema": "medusa.jessa.grounding.v0.1",
        "results": results,
        "supported": sum(
            r["resultado"] == "SUPPORTED"
            for r in results
        ),
        "decision": "HUMAN_REVIEW",
        "automatic_action": False
    }
