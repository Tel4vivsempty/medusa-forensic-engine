"""Medusa: cargador controlado de reglas Python."""

import json
import hashlib
from pathlib import Path
if __package__:
    from .evidence_gate import inspeccionar
else:
    from evidence_gate import inspeccionar

REGISTRY = {
    "sha256": None,
    "ast_parse": "PY-PARSE-001",
    "mixed_scripts": "PY-MIXED-001",
    "bidi_controls": "UNICODE-BIDI-001",
    "sensitive_calls": "PY-SINK-001"
}


def cargar_paquete(ruta):
    ruta = Path(ruta)

    if ruta.is_symlink() or ruta.stat().st_size > 65536:
        raise ValueError("Paquete no permitido")

    raw = ruta.read_bytes()
    paquete = json.loads(raw.decode("utf-8"))
    paquete["_sha256"] = hashlib.sha256(raw).hexdigest()

    if paquete.get("schema") != "medusa.rulepack.v1":
        raise ValueError("Esquema desconocido")

    if paquete.get("execution_allowed") is not False:
        raise ValueError("Ejecucion no permitida")

    if paquete.get("language") != "python":
        raise ValueError("Lenguaje no soportado")

    reglas = paquete.get("checks")
    if not isinstance(reglas, list) or not reglas:
        raise ValueError("Reglas invalidas")

    ids = set()

    for regla in reglas:
        if not isinstance(regla, dict):
            raise ValueError("Regla malformada")

        ident = regla.get("id")
        tipo = regla.get("type")

        if not isinstance(ident, str) or not ident:
            raise ValueError("Identificador invalido")

        if ident in ids or tipo not in REGISTRY:
            raise ValueError("Regla duplicada o desconocida")

        ids.add(ident)

    return paquete


def evaluar(ruta, archivo_reglas):
    paquete = cargar_paquete(archivo_reglas)
    resultado = inspeccionar(ruta)

    indicadores = {
        h["regla"] for h in resultado["hallazgos"]
    }

    analizado = (
        resultado.get("pack") == "pack.code.python"
        and resultado["estado"] in {
            "ANALISIS_ESTATICO_SIN_ALERTAS",
            "HALLAZGOS_PARA_REVISION"
        }
    )

    sintaxis_ok = (
        analizado
        and "PY-PARSE-001" not in indicadores
    )

    evaluaciones = []

    for regla in paquete["checks"]:
        tipo = regla["type"]
        indicador = REGISTRY[tipo]

        if tipo == "sha256":
            estado = (
                "calculado" if resultado["sha256"]
                else "no_evaluado"
            )

        elif tipo == "ast_parse":
            if not analizado:
                estado = "no_evaluado"
            elif indicador in indicadores:
                estado = "error"
            else:
                estado = "correcto"

        elif tipo == "bidi_controls":
            if not analizado:
                estado = "no_evaluado"
            else:
                estado = (
                    "hallazgo" if indicador in indicadores
                    else "sin_indicadores"
                )

        elif not sintaxis_ok:
            estado = "no_evaluado"

        else:
            estado = (
                "hallazgo" if indicador in indicadores
                else "sin_indicadores"
            )

        evaluaciones.append({
            "id": regla["id"],
            "check": tipo,
            "estado": estado
        })

    return {
        "rulepack": paquete["id"],
        "version": paquete["version"],
        "rulepack_sha256": paquete["_sha256"],
        "sha256_objetivo": resultado["sha256"],
        "evaluaciones": evaluaciones,
        "veredicto": "no_automatico"
    }
