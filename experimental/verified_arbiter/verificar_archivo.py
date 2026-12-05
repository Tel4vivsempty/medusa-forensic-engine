import hashlib
import json
import sys

def sha256(ruta):
    with open(ruta, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

try:
    original = sha256(sys.argv[1])
    candidato = sha256(sys.argv[2])

    coincide = original == candidato

    print(json.dumps({
        "motor": "MEDUSA_EVIDENCE_GATE",
        "sha256_original": original,
        "sha256_candidato": candidato,
        "coinciden": coincide,
        "estado": "COINCIDE" if coincide else "NO_COINCIDE",
        "ejecucion_automatica": False
    }, indent=2))

    sys.exit(0 if coincide else 1)

except (OSError, IndexError) as e:
    print(json.dumps({
        "estado": "EVIDENCIA_INSUFICIENTE",
        "error": str(e)
    }))
    sys.exit(2)
