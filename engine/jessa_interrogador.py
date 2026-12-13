"""Preguntas bidireccionales Jessa-Medusa."""

import copy

if __package__:
    from .debate import debatir
else:
    from debate import debatir


def preguntas(resultado):
    salida = []

    def agregar(destino, pregunta):
        item = {
            "destino": destino,
            "pregunta": pregunta
        }
        if item not in salida:
            salida.append(item)

    agregar(
        "usuario",
        "¿Que criterio y version del documento evaluamos?"
    )
    agregar(
        "medusa",
        "¿Que fuentes respaldan cada hallazgo?"
    )

    if resultado["variantes_sin_fuente"]:
        agregar(
            "usuario",
            "¿De donde proviene la evidencia sin fuente?"
        )
        agregar(
            "medusa",
            "¿Que datos debemos excluir por falta de origen?"
        )

    if resultado["penalizacion_dependencia"] > 0:
        agregar(
            "medusa",
            "¿Estamos contando varias veces la misma fuente?"
        )

    if resultado["fuentes_en_disputa"]:
        disputas = resultado["fuentes_en_disputa"]

        if any(
            c.get("tipo") == "HASHES_INCOMPATIBLES"
            for c in disputas
        ):
            agregar(
                "usuario",
                "¿Que archivo original y version corresponde a cada registro?"
            )
            agregar(
                "medusa",
                "¿Se recalcularon los SHA-256 desde los originales?"
            )

        if any(
            c.get("tipo") != "HASHES_INCOMPATIBLES"
            for c in disputas
        ):
            agregar(
                "medusa",
                "¿Por que una fuente produce conclusiones opuestas?"
            )

    if resultado["contraevidencia_independiente"] > 0:
        agregar(
            "usuario",
            "¿Existe contexto que explique las discrepancias?"
        )
        agregar(
            "medusa",
            "¿Que prueba independiente refutaria la hipotesis?"
        )

    if resultado["estado"] == "INDEPENDENCIA_NO_VERIFICADA":
        agregar(
            "medusa",
            "¿Que contraejemplos faltan por buscar?"
        )

    return salida


def dialogar(variantes):
    resultado = debatir(variantes)

    return {
        "schema": "medusa.dialogue.v1",
        "debate": resultado,
        "preguntas": preguntas(resultado),
        "revision_humana": True
    }


def registrar_respuesta(dialogo, destino, pregunta, texto):
    """Registra una respuesta; nunca la interpreta como evidencia validada.

    Devuelve copia del dialogo y una tarea explícita para corroboración.
    """
    if not isinstance(dialogo, dict):
        raise ValueError("Dialogo invalido")
    if not isinstance(texto, str) or not 0 < len(texto.strip()) <= 4096:
        raise ValueError("Respuesta invalida")
    disponibles = dialogo.get("preguntas", [])
    if not any(p.get("destino") == destino and p.get("pregunta") == pregunta
               for p in disponibles if isinstance(p, dict)):
        raise ValueError("Pregunta no registrada")
    copia = copy.deepcopy(dialogo)
    respuestas = copia.setdefault("respuestas", [])
    if any(r["destino"] == destino and r["pregunta"] == pregunta
           for r in respuestas):
        raise ValueError("Pregunta contestada previamente")
    respuestas.append({
        "destino": destino,
        "pregunta": pregunta,
        "respuesta": texto.strip(),
        "estado": "PENDIENTE_DE_CORROBORACION"
    })
    copia["estado_respuestas"] = "REQUIERE_NUEVA_VERIFICACION"
    copia["revision_humana"] = True
    return copia
