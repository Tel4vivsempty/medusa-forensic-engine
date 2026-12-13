"""Coordinador portable de auditorias Medusa."""

import argparse
import json
from pathlib import Path

if __package__:
    from .medusa_note import cargar_nota
else:
    from medusa_note import cargar_nota
if __package__:
    from .evidence_gate import inspeccionar
else:
    from evidence_gate import inspeccionar
if __package__:
    from .rulepack_loader import evaluar
else:
    from rulepack_loader import evaluar
if __package__:
    from .audit_chain import verificar_cadena
else:
    from audit_chain import verificar_cadena
if __package__:
    from .jessa_interrogador import dialogar
else:
    from jessa_interrogador import dialogar

ROOT = Path(__file__).resolve().parents[1]
PY_RULES = ROOT / "rules/packs/script_python.json"


def _verificar_vinculo(variantes, entrada, expediente_id):
    """Comprueba la vinculacion declarada, sin certificar autenticidad."""
    if not isinstance(expediente_id, str) or not expediente_id.strip():
        return ["EXPEDIENTE_NO_DECLARADO"]
    if not entrada.get("sha256"):
        return ["ARCHIVO_SIN_HUELLA"]
    if not isinstance(variantes, list) or not variantes:
        return ["VARIANTES_INVALIDAS"]
    motivos = []
    for indice, variante in enumerate(variantes):
        if not isinstance(variante, dict):
            motivos.append(f"VARIANTE_INVALIDA:{indice}")
            continue
        if variante.get("expediente_id") != expediente_id:
            motivos.append(f"EXPEDIENTE_DIFERENTE:{indice}")
        if variante.get("sha256_objetivo") != entrada["sha256"]:
            motivos.append(f"OBJETIVO_NO_COINCIDE:{indice}")
    return motivos


def analizar(archivo, baseline=None, eventos=None, variantes=None,
            expediente_id=None, meta=False):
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

    resultado_meta = None
    if meta:
        if __package__:
            from .meta_audit_adapter import clasificar_meta
        else:
            from meta_audit_adapter import clasificar_meta
        resultado_meta = clasificar_meta(archivo, entrada)

    cadena = {"estado": "NO_SOLICITADA"}

    if baseline is not None:
        cadena = verificar_cadena(
            baseline, eventos
        )

    dialogo = None
    if variantes is not None:
        motivos = _verificar_vinculo(variantes, entrada, expediente_id)
        if motivos:
            # No sumar puntuaciones de un archivo o caso no comprobado.
            dialogo = {
                "schema": "medusa.dialogue.v1",
                "estado": "VINCULO_NO_VERIFICADO",
                "debate": None,
                "motivos": motivos,
                "preguntas": [
                    {"destino": "usuario", "pregunta":
                     "¿Cual es el expediente y hash del documento?"},
                    {"destino": "medusa", "pregunta":
                     "¿Las variantes se refieren a este archivo exacto?"}
                ],
                "revision_humana": True
            }
        else:
            dialogo = dialogar(variantes)
            dialogo["vinculo"] = {
                "estado": "VINCULO_DECLARADO_COINCIDENTE",
                "expediente_id": expediente_id,
                "sha256_objetivo": entrada["sha256"]
            }

    return {
        "schema": "medusa.pipeline.v1",
        "memoria": {
            "id": nota["id"],
            "version": nota["version"],
            "capacidades": len(nota["capabilities"])
        },
        "evidence_gate": entrada,
        **({"meta_audit": resultado_meta} if meta else {}),
        "rulepack": reglas,
        "audit_chain": cadena,
        "revision_humana": "PENDIENTE",
        "veredicto": "no_automatico",
        "dialogo_forense": dialogo
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("archivo")
    parser.add_argument("--baseline")
    parser.add_argument("--eventos")
    parser.add_argument(
        "--meta-audit", action="store_true"
    )
    args = parser.parse_args()

    resultado = analizar(
        args.archivo,
        baseline=args.baseline,
        eventos=args.eventos,
        meta=args.meta_audit
    )

    print(json.dumps(
        resultado,
        ensure_ascii=False,
        indent=2
    ))
