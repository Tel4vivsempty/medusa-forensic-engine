"""MEDUSA META evidence arbitration adapter."""

import argparse
import json

from medusa_pipeline import analizar
from jessa_interrogador import dialogar


def arbitrar(archivo):
    resultado = analizar(archivo, meta=True)

    meta = resultado["meta_audit"]
    clas = meta["clasificacion"]
    sha = meta["sha256_objetivo"]

    estado = clas["reported_account_state"]

    return arbitrar_observacion(sha, estado)


def arbitrar_observacion(sha, estado):

    if estado not in {"DISABLED", "UNKNOWN"}:
        raise ValueError("INVALID_STATE")

    dialogo = None

    if estado == "DISABLED":
        variantes = [{
            "claim_id": "META-DISABLED-NOTICE",
            "nombre": "META-OBSERVATION",
            "veredicto": "AVISO_REGISTRADO",
            "confianza": 1.0,
            "fuente_raiz": "DECLARED-OBSERVATION",
            "fuente_sha256": sha,
            "evidencia": {
                "reported_state": estado,
                "input_sha256": sha
            }
        }]

        dialogo = dialogar(variantes)

    return {
        "schema": "medusa.meta.arbiter.v1",
        "input_sha256": sha,
        "reported_state": estado,
        "dialogo": dialogo,
        "weight_semantics": "UNIT_WEIGHT_NOT_PROBABILITY",
        "source_authenticity": "NOT_VERIFIED",
        "disablement_cause": "UNKNOWN",
        "attribution": "NOT_ESTABLISHED",
        "automatic_verdict": False,
        "decision": "HUMAN_REVIEW"
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("case")
    args = parser.parse_args()

    print(json.dumps(
        arbitrar(args.case),
        indent=2,
        ensure_ascii=False
    ))
