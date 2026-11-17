"""Memoria declarativa portable de Medusa."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NOTE = ROOT / "knowledge/medusa_capabilities.json"

def cargar_nota():
    if NOTE.is_symlink() or not NOTE.is_file():
        raise ValueError("Nota no disponible")

    if NOTE.stat().st_size > 32768:
        raise ValueError("Nota demasiado grande")

    nota = json.loads(NOTE.read_text("utf-8"))

    if nota.get("schema") != "medusa.capability_note.v1":
        raise ValueError("Esquema no reconocido")

    if nota.get("data_policy", {}).get("automatic_verdict") is not False:
        raise ValueError("Veredictos automaticos no permitidos")

    return nota

if __name__ == "__main__":
    nota = cargar_nota()
    print("MEDUSA: MEMORIA CARGADA")
    print("Version:", nota["version"])
    print("Capacidades:", len(nota["capabilities"]))
    print("Veredicto automatico: DESHABILITADO")
