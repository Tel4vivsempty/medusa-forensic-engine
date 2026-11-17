"""Preguntas bidireccionales Jessa-Medusa."""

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

    if resultado["estado"] == "APOYO_CONVERGENTE_REVISABLE":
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
