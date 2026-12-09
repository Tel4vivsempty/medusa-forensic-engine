"""Medusa Evidence Gate v0.1: inspeccion estatica."""

import argparse
import ast
import hashlib
import io
import json
import re
import tokenize
import unicodedata
from pathlib import Path

MAX_BYTES = 12 * 1024 * 1024

BIDI = set(map(chr, [
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069
]))

SINKS = {
    "eval", "exec", "compile", "__import__",
    "system", "popen"
}

SHELL_PATTERN = re.compile(
    r"(^|[;&|]\s*)(eval|curl|wget|nc|ncat)\b"
)


def mezcla_identificador(nombre):
    grupos = set()
    for caracter in nombre:
        tipo = unicodedata.name(caracter, "")
        if "LATIN" in tipo:
            grupos.add("LATIN")
        if "CYRILLIC" in tipo:
            grupos.add("CYRILLIC")
    return len(grupos) > 1


def inspeccionar(ruta):
    ruta = Path(ruta).expanduser()

    resultado = {
        "archivo": str(ruta),
        "sha256": None,
        "estado": "REVISION_REQUERIDA",
        "hallazgos": [],
        "veredicto": "no_automatico"
    }

    if ruta.is_symlink():
        resultado["hallazgos"].append(
            {"regla": "FILE-SYMLINK", "detalle": "Enlace simbolico"}
        )
        return resultado

    if not ruta.is_file():
        resultado["hallazgos"].append(
            {"regla": "FILE-MISSING", "detalle": "Archivo ausente"}
        )
        return resultado

    try:
        if ruta.stat().st_size > MAX_BYTES:
            resultado["hallazgos"].append({
                "regla": "FILE-SIZE",
                "detalle": "Supera el limite de lectura"
            })
            return resultado

        datos = ruta.read_bytes()
    except OSError as exc:
        resultado["hallazgos"].append({
            "regla": "FILE-READ",
            "detalle": type(exc).__name__
        })
        return resultado

    resultado["sha256"] = hashlib.sha256(datos).hexdigest()
    ext = ruta.suffix.lower()

    if ext == ".pdf":
        resultado["pack"] = "pack.doc.pdf"
        if not datos.startswith(b"%PDF-"):
            resultado["hallazgos"].append({
                "regla": "PDF-HEADER",
                "detalle": "Cabecera PDF no reconocida"
            })
        if b"%%EOF" not in datos[-1024:]:
            resultado["hallazgos"].append({
                "regla": "PDF-EOF",
                "detalle": "Marcador final no localizado"
            })
        resultado["estado"] = "INSPECCION_PDF_PRELIMINAR"
        return resultado

    if not ext and ruta.name.isdecimal():
        if __package__:
            from .aegis_binary_adapter import inspect_binary
        else:
            from aegis_binary_adapter import inspect_binary

        resultado["pack"] = "pack.binary.fragment"
        resultado["binary"] = inspect_binary(datos)
        resultado["estado"] = "INSPECCION_BINARIA_PRELIMINAR"
        return resultado

    if ext not in {".py", ".sh", ".bash"}:
        resultado["estado"] = "TIPO_SIN_ADAPTADOR"
        return resultado

    resultado["pack"] = (
        "pack.code.python"
        if ext == ".py" else "pack.code.shell"
    )

    try:
        texto = datos.decode("utf-8-sig")
    except UnicodeDecodeError:
        resultado["hallazgos"].append({
            "regla": "ENCODING-001",
            "detalle": "Codificacion requiere revision"
        })
        return resultado

    if any(c in texto for c in BIDI):
        resultado["hallazgos"].append({
            "regla": "UNICODE-BIDI-001",
            "detalle": "Controles bidireccionales presentes"
        })

    if ext == ".py":
        try:
            arbol = ast.parse(texto)

            for tok in tokenize.generate_tokens(
                io.StringIO(texto).readline
            ):
                if tok.type == tokenize.NAME:
                    if mezcla_identificador(tok.string):
                        resultado["hallazgos"].append({
                            "regla": "PY-MIXED-001",
                            "linea": tok.start[0]
                        })

            for nodo in ast.walk(arbol):
                if isinstance(nodo, ast.Call):
                    funcion = nodo.func
                    nombre = (
                        funcion.id if isinstance(funcion, ast.Name)
                        else funcion.attr if isinstance(
                            funcion, ast.Attribute
                        )
                        else ""
                    )
                    if nombre in SINKS:
                        resultado["hallazgos"].append({
                            "regla": "PY-SINK-001",
                            "linea": nodo.lineno,
                            "funcion": nombre
                        })

        except (SyntaxError, tokenize.TokenError,
                IndentationError) as exc:
            resultado["hallazgos"].append({
                "regla": "PY-PARSE-001",
                "detalle": type(exc).__name__
            })

    else:
        for numero, linea in enumerate(
            texto.splitlines(), 1
        ):
            if linea.lstrip().startswith("#"):
                continue

            if SHELL_PATTERN.search(linea):
                resultado["hallazgos"].append({
                    "regla": "SH-SINK-001",
                    "linea": numero
                })

    resultado["estado"] = (
        "HALLAZGOS_PARA_REVISION"
        if resultado["hallazgos"]
        else "ANALISIS_ESTATICO_SIN_ALERTAS"
    )

    return resultado


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("archivo")
    args = parser.parse_args()

    print(json.dumps(
        inspeccionar(args.archivo),
        indent=2,
        ensure_ascii=False
    ))
