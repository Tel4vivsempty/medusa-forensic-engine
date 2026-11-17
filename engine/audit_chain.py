"""Medusa: verificador de cadena forense v0.1."""

import argparse
import hashlib
import json
from pathlib import Path


def hash_archivo(ruta):
    h = hashlib.sha256()
    with Path(ruta).open("rb") as f:
        for bloque in iter(lambda: f.read(65536), b""):
            h.update(bloque)
    return h.hexdigest()


def hash_evento(evento):
    datos = {
        k: v for k, v in evento.items()
        if k != "event_sha256"
    }
    canonico = json.dumps(
        datos,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(canonico).hexdigest()


def verificar_cadena(manifiesto, directorio):
    manifiesto = Path(manifiesto)
    directorio = Path(directorio)

    if manifiesto.is_symlink() or not manifiesto.is_file():
        raise ValueError("Manifiesto no disponible")

    if directorio.is_symlink() or not directorio.is_dir():
        raise ValueError("Directorio de eventos invalido")

    archivos = sorted(directorio.glob("*.json"))
    if not archivos:
        raise ValueError("No hay eventos")

    hash_base = hash_archivo(manifiesto)
    anterior = None

    for numero, ruta in enumerate(archivos, start=1):
        if ruta.is_symlink() or not ruta.is_file():
            raise ValueError("Evento no permitido")

        if ruta.name != f"{numero:06d}.json":
            raise ValueError("Secuencia de archivos alterada")

        evento = json.loads(
            ruta.read_text(encoding="utf-8")
        )

        if evento.get("sequence") != numero:
            raise ValueError("Numero de evento incorrecto")

        if evento.get("baseline_sha256") != hash_base:
            raise ValueError("Manifiesto no coincide")

        if evento.get("previous_event_sha256") != anterior:
            raise ValueError("Enlace de cadena incorrecto")

        calculado = hash_evento(evento)
        if evento.get("event_sha256") != calculado:
            raise ValueError("Integridad de evento alterada")

        anterior = calculado

    return {
        "estado": "CADENA_CONSISTENTE",
        "eventos_verificados": len(archivos),
        "ultimo_evento_sha256": anterior,
        "baseline_sha256": hash_base
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    base = Path.home() / ".local/share/medusa"

    parser.add_argument(
        "--baseline",
        default=str(base / "manifests/baseline_001.json")
    )
    parser.add_argument(
        "--events",
        default=str(base / "audit_events")
    )

    args = parser.parse_args()
    resultado = verificar_cadena(
        args.baseline, args.events
    )

    print(json.dumps(
        resultado,
        indent=2,
        ensure_ascii=False
    ))
