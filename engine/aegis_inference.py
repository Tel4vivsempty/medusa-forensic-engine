import math
import statistics

def infer(report):
    if report.get("integrity") != "PASS":
        raise ValueError("Integridad no verificada")

    records = report["records"]

    if not records or len(records) != report["fragments"]:
        raise ValueError("Inventario inconsistente")

    values = [
        float(r["binary"]["entropy"])
        for r in records
    ]

    if any(not math.isfinite(e) or not 0 <= e <= 8
           for e in values):
        raise ValueError("Entropia invalida")

    sensitive = sum(
        r["binary"]["potential_sensitive"] is True
        for r in records
    )

    high = sum(e >= 7.5 for e in values)

    return {
        "schema": "medusa.inference.v1",
        "observations": {
            "fragments": len(records),
            "mean_entropy": statistics.mean(values),
            "high_entropy": high,
            "potential_sensitive": sensitive
        },
        "hypotheses": {
            "compression_or_encryption":
                "POSSIBLE" if high else "UNDETERMINED",
            "cryptographic_material":
                "UNVERIFIED" if sensitive else "NO_INDICATOR",
            "physical_damage": "UNDETERMINED",
            "deliberate_manipulation": "UNDETERMINED"
        },
        "source_independence": "NOT_ESTABLISHED",
        "malware": "NOT_ASSESSED",
        "decision": "HUMAN_REVIEW",
        "automatic_action": False
    }
