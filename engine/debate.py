"""Medusa: arbitraje evidencial sin veredictos automaticos."""

import hashlib
import json
import math
import re
from collections import defaultdict


def hash_evidencia(evidencia):
    if not isinstance(evidencia, dict):
        raise ValueError("Evidencia debe ser un objeto")

    canonico = json.dumps(
        evidencia,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False
    ).encode("utf-8")

    return hashlib.sha256(canonico).hexdigest()


def debatir(variantes):
    if not isinstance(variantes, list) or not variantes:
        raise ValueError("Se requieren variantes")

    if len(variantes) > 10000:
        raise ValueError("Demasiadas variantes")

    registros = []
    afirmaciones = set()

    for v in variantes:
        if not isinstance(v, dict):
            raise ValueError("Variante invalida")

        claim = v.get("claim_id", "SIN_CRITERIO")
        if claim is None:
            claim = "SIN_CRITERIO"

        nombre = v.get("nombre")
        postura = v.get("veredicto")
        confianza = v.get("confianza")

        for campo in (claim, nombre, postura):
            if (
                not isinstance(campo, str)
                or not campo.strip()
                or len(campo) > 256
            ):
                raise ValueError("Identificador invalido")

        if (
            isinstance(confianza, bool)
            or not isinstance(confianza, (int, float))
            or not math.isfinite(confianza)
            or not 0 <= confianza <= 1
        ):
            raise ValueError("Confianza fuera de rango")

        origen = v.get("fuente_raiz")
        fuente_sha256 = v.get("fuente_sha256")
        if fuente_sha256 is not None:
            if (not isinstance(fuente_sha256, str)
                    or not re.fullmatch(r"[a-fA-F0-9]{64}", fuente_sha256)):
                raise ValueError("SHA-256 de fuente invalido")
            fuente_sha256 = fuente_sha256.lower()

        if origen is not None and (
            not isinstance(origen, str)
            or len(origen) > 256
        ):
            raise ValueError("Fuente raiz invalida")

        origen = origen.strip() if isinstance(
            origen, str
        ) else ""

        afirmaciones.add(claim)

        registros.append({
            "nombre": nombre,
            "claim_id": claim,
            "veredicto": postura,
            "confianza": float(confianza),
            "fuente_raiz": origen or None,
            "fuente_sha256": fuente_sha256,
            "sha256_evidencia": hash_evidencia(
                v.get("evidencia")
            )
        })

    if len(afirmaciones) != 1:
        raise ValueError(
            "No se deben mezclar afirmaciones distintas"
        )

    # Agrupacion conservadora por identidad relacionada.
    padres = {}

    def raiz(clave):
        while padres[clave] != clave:
            padres[clave] = padres[padres[clave]]
            clave = padres[clave]
        return clave

    def conectar(a, b):
        padres[raiz(b)] = raiz(a)

    identificadores_por_registro = []

    for registro in registros:
        identificadores = []

        if registro["fuente_raiz"]:
            identificadores.append(
                ("declarada", registro["fuente_raiz"])
            )

        if registro["fuente_sha256"]:
            identificadores.append(
                ("sha256", registro["fuente_sha256"])
            )

        identificadores_por_registro.append(
            identificadores
        )

        for clave in identificadores:
            padres.setdefault(clave, clave)

        if len(identificadores) == 2:
            conectar(
                identificadores[0],
                identificadores[1]
            )

    grupos = defaultdict(list)
    sin_fuente = []

    for registro, identificadores in zip(
        registros, identificadores_por_registro
    ):
        if identificadores:
            clave = raiz(identificadores[0])
            grupos[clave].append(registro)
        else:
            sin_fuente.append(registro)

    votos = defaultdict(float)
    fuentes = defaultdict(list)

    descuento_dependencia = 0.0
    descuento_conflictos = 0.0
    conflictos = []

    for clave, evidencias in sorted(grupos.items()):
        origen = f"{clave[0]}:{clave[1]}"

        hashes = sorted({
            e["fuente_sha256"]
            for e in evidencias
            if e["fuente_sha256"]
        })

        if len(hashes) > 1:
            descuento_conflictos += sum(
                e["confianza"] for e in evidencias
            )
            conflictos.append({
                "fuente_raiz": origen,
                "tipo": "HASHES_INCOMPATIBLES",
                "hashes": hashes
            })
            continue

        posturas = {
            e["veredicto"] for e in evidencias
        }

        if len(posturas) > 1:
            descuento_conflictos += sum(
                e["confianza"] for e in evidencias
            )

            conflictos.append({
                "fuente_raiz": origen,
                "posturas": sorted(posturas)
            })
            continue

        postura = next(iter(posturas))
        pesos = [
            e["confianza"] for e in evidencias
        ]

        mayor = max(pesos)

        descuento_dependencia += (
            sum(pesos) - mayor
        )

        votos[postura] += mayor
        fuentes[postura].append(origen)

    descuento_sin_fuente = sum(
        e["confianza"] for e in sin_fuente
    )

    bruto = sum(
        e["confianza"] for e in registros
    )

    ajustado = sum(votos.values())
    maximo = max(votos.values(), default=0.0)

    candidatas = [
        p for p, valor in votos.items()
        if valor == maximo and valor > 0
    ]

    hipotesis = (
        candidatas[0]
        if len(candidatas) == 1
        else None
    )

    contraevidencia = (
        ajustado - votos[hipotesis]
        if hipotesis else 0.0
    )

    independientes = len(
        fuentes.get(hipotesis, [])
    )

    posturas_positivas = [
        p for p, valor in votos.items()
        if valor > 0
    ]

    if "SIN_CRITERIO" in afirmaciones:
        estado = "CRITERIO_INCOMPLETO"
    elif any(
        c.get("tipo") == "HASHES_INCOMPATIBLES"
        for c in conflictos
    ):
        estado = "CONFLICTO_IDENTIDAD_FUENTE"
    elif conflictos:
        estado = "DISCREPANCIA_DE_ORIGEN"
    elif sin_fuente:
        estado = "PROCEDENCIA_INCOMPLETA"
    elif len(posturas_positivas) > 1:
        estado = "CONTRAEVIDENCIA_PENDIENTE"
    elif independientes < 2:
        estado = "CORROBORACION_INSUFICIENTE"
    else:
        # La coincidencia entre fuentes nominales no confirma independencia.
        estado = "INDEPENDENCIA_NO_VERIFICADA"

    accion = "solicitar_corroboracion"

    def redondear(numero):
        return round(numero, 6)

    return {
        "schema": "medusa.evidence.debate.v2",
        "claim_id": next(iter(afirmaciones)),
        "estado": estado,
        "accion": accion,
        "ganador": None,
        "hipotesis_mayor_apoyo": hipotesis,
        "consenso": (
            redondear(maximo / ajustado)
            if ajustado else 0.0
        ),
        "consenso_calibrado": False,
        "calidad_respaldo": "NO_CALIBRADA",
        "independencia_verificada": False,
        "habilita_veredicto": False,
        "apoyo_bruto": redondear(bruto),
        "penalizacion_dependencia": redondear(
            descuento_dependencia
        ),
        "penalizacion_origen_conflictivo": redondear(
            descuento_conflictos
        ),
        "penalizacion_sin_procedencia": redondear(
            descuento_sin_fuente
        ),
        "apoyo_ajustado": redondear(ajustado),
        "contraevidencia_independiente": redondear(
            contraevidencia
        ),
        "votos": {
            p: redondear(v)
            for p, v in sorted(votos.items())
        },
        "fuentes_por_postura": dict(fuentes),
        "fuentes_en_disputa": conflictos,
        "variantes_sin_fuente": [
            v["nombre"] for v in sin_fuente
        ],
        "variantes": registros,
        "revision_humana": True,
        "advertencia": (
            "La fuente raiz y su SHA-256 son atributos declarados; "
            "no demuestra independencia real. "
            "El consenso no es probabilidad de verdad."
        ),
        "aprendizaje": "NO_IMPLEMENTADO"
    }


if __name__ == "__main__":
    ejemplo = [
        {
            "claim_id": "CASO-DEMO",
            "nombre": "A",
            "veredicto": "sospechoso",
            "confianza": 0.92,
            "fuente_raiz": "documento-X",
            "evidencia": {"indicador": "uno"}
        },
        {
            "claim_id": "CASO-DEMO",
            "nombre": "B",
            "veredicto": "sospechoso",
            "confianza": 0.85,
            "fuente_raiz": "documento-X",
            "evidencia": {"indicador": "dos"}
        },
        {
            "claim_id": "CASO-DEMO",
            "nombre": "C",
            "veredicto": "no_confirmado",
            "confianza": 0.61,
            "fuente_raiz": "documento-Y",
            "evidencia": {"indicador": "tres"}
        }
    ]

    print(json.dumps(
        debatir(ejemplo),
        indent=2,
        ensure_ascii=False
    ))
