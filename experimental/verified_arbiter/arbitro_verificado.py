import hashlib
import json
import sys

def sha(ruta):
    with open(ruta, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

try:
    h1 = sha(sys.argv[1])
    h2 = sha(sys.argv[2])
    real = "INTEGRO" if h1 == h2 else "ALTERADO"

    variantes = json.load(sys.stdin)["variantes"]

    if not isinstance(variantes, list) or not variantes:
        raise ValueError("Se requieren variantes")

    admitidas = []
    rechazadas = []

    for v in variantes:
        if v["veredicto"] == real:
            admitidas.append(v["nombre"])
        else:
            rechazadas.append(v["nombre"])

    print(json.dumps({
        "motor": "MEDUSA_VERIFIED_ARBITER",
        "veredicto_verificado": real,
        "sha256_original": h1,
        "sha256_candidato": h2,
        "admitidas": admitidas,
        "rechazadas": rechazadas,
        "estado": "HUMAN_REVIEW" if rechazadas
                  else "VERIFICADO",
        "ejecucion_automatica": False
    }, indent=2))

except (OSError, ValueError, KeyError,
        TypeError, IndexError):
    print(json.dumps({
        "estado": "EVIDENCIA_INSUFICIENTE",
        "ejecucion_automatica": False
    }))
    sys.exit(2)
