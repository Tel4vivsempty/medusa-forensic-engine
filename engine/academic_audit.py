"""Medusa: auditoria academica local."""
import argparse
import hashlib
import json
import re
import unicodedata
from pathlib import Path


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def tokens(text):
    text = unicodedata.normalize("NFKD", text.casefold())
    text = "".join(
        c for c in text
        if not unicodedata.combining(c)
    )
    return re.findall(r"\w+", text)


def shingles(words, size=5):
    return {
        tuple(words[i:i + size])
        for i in range(len(words) - size + 1)
    }


def leer(path):
    path = Path(path).expanduser().resolve(strict=True)
    if not path.is_file() or path.suffix.lower() != ".txt":
        raise ValueError("Esta etapa solo admite archivos TXT")
    if path.stat().st_size > 12 * 1024 * 1024:
        raise ValueError("Documento demasiado grande")
    raw = path.read_bytes()
    return raw.decode("utf-8-sig"), sha256(raw)


def analizar(objetivo, fuente, umbral=0.78):
    texto_a, hash_a = leer(objetivo)
    texto_b, hash_b = leer(fuente)

    if hash_a == hash_b:
        raise ValueError("Los archivos son identicos")

    parrafos_a = texto_a.strip().split("\n\n")
    parrafos_b = texto_b.strip().split("\n\n")
    coincidencias = []

    for i, a in enumerate(parrafos_a, 1):
        palabras_a = tokens(a)
        if len(palabras_a) < 20:
            continue
        grupos_a = shingles(palabras_a)

        for j, b in enumerate(parrafos_b, 1):
            palabras_b = tokens(b)
            if len(palabras_b) < 20:
                continue
            grupos_b = shingles(palabras_b)

            union = grupos_a | grupos_b
            similitud = (
                len(grupos_a & grupos_b) / len(union)
                if union else 0.0
            )

            if similitud >= umbral:
                coincidencias.append({
                    "parrafo_objetivo": i,
                    "parrafo_fuente": j,
                    "similitud": round(similitud, 6),
                    "revision_humana": True
                })

    return {
        "motor": "medusa.academic.v0.1",
        "sha256_objetivo": hash_a,
        "sha256_fuente": hash_b,
        "umbral": umbral,
        "coincidencias": coincidencias,
        "veredicto": "no_automatico"
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--source", required=True)
    args = parser.parse_args()

    resultado = analizar(args.target, args.source)
    print(json.dumps(resultado, indent=2))
