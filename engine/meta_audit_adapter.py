"""MEDUSA META Audit pipeline adapter v0.2."""

import hashlib
import json
import sys
from pathlib import Path

if __package__:
    from .evidence_gate import MAX_BYTES
else:
    from evidence_gate import MAX_BYTES

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from modules.meta_audit.medusa_meta import classify


def clasificar_meta(archivo, evidencia):
    ruta = Path(archivo).expanduser()

    if ruta.suffix.lower() != ".json":
        raise ValueError("META requiere JSON")

    if ruta.is_symlink() or not ruta.is_file():
        raise ValueError("Archivo no permitido")

    with ruta.open("rb") as f:
        datos = f.read(MAX_BYTES + 1)

    if len(datos) > MAX_BYTES:
        raise ValueError("Limite de lectura excedido")

    huella = hashlib.sha256(datos).hexdigest()

    if huella != evidencia.get("sha256"):
        raise ValueError("EVIDENCE_HASH_MISMATCH")

    resultado = classify(json.loads(datos))

    return {
        "schema": "medusa.meta.adapter.v1",
        "sha256_objetivo": huella,
        "integridad": "HASH_COINCIDENTE",
        "clasificacion": resultado,
        "revision_humana": True
    }
