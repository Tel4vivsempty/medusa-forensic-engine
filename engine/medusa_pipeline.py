"""Coordinador portable de auditorias Medusa."""

import argparse
import json
from pathlib import Path

from medusa_note import cargar_nota
from evidence_gate import inspeccionar
from rulepack_loader import evaluar
from audit_chain import verificar_cadena
from jessa_interrogador import dialogar

ROOT = Path(__file__).resolve().parents[1]
PY_RULES = ROOT / "rules/packs/script_python.json"


def analizar(archivo, baseline=None, eventos=None, variantes=None):
    if (baseline is None) != (eventos is None):
        raise ValueError(
            "Baseline y eventos deben proporcionarse juntos"
        )

    nota = cargar_nota()
    entrada = inspeccionar(archivo)
    reglas = None

    if (
        entrada.get("pack") == "pack.code.python"
        and entrada.get("sha256")
    ):
        reglas = evaluar(archivo, PY_RULES)

        if (
            reglas["sha256_objetivo"]
            != entrada["sha256"]
        ):
            raise RuntimeError(
                "El archivo cambio durante la inspeccion"
            )

    cadena = {"estado": "NO_SOLICITADA"}

    if baseline is not None:
        cadena = verificar_cadena(
            baseline, eventos
        )

    return {
        "schema": "medusa.pipeline.v1",
        "memoria": {
            "id": nota["id"],
            "version": nota["version"],
            "capacidades": len(nota["capabilities"])
        },
        "evidence_gate": entrada,
        "rulepack": reglas,
        "audit_chain": cadena,
        "revision_humana": "PENDIENTE",
        "veredicto": "no_automatico",
        "dialogo_forense": (
            dialogar(variantes)
            if variantes is not None else None
        )
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("archivo")
    parser.add_argument("--baseline")
    parser.add_argument("--eventos")
    args = parser.parse_args()

    resultado = analizar(
        args.archivo,
        baseline=args.baseline,
        eventos=args.eventos
    )

    print(json.dumps(
        resultado,
        ensure_ascii=False,
        indent=2
    ))
