import argparse
import http.client
import json

from pathlib import Path

RELATIONS = {
    "BEFORE": "Anterior",
    "AFTER": "Posterior",
    "OVERLAP_OR_UNCERTAIN": "Solapamiento o incertidumbre",
    "UNKNOWN": "Desconocida"
}


def interpret(report):
    if report["schema"] != "medusa.jessa.v1":
        raise ValueError("Invalid schema")

    if report["database_integrity"] != "OK":
        raise ValueError("Invalid database")

    if report["automatic_action"] is not False:
        raise ValueError("Unexpected action")

    n = report["neural"]

    keys = (
        "nodes", "relations", "groups", "support",
        "oppose", "mixed", "unresolved",
        "contradictions"
    )

    for k in keys:
        if type(n[k]) is not int or n[k] < 0:
            raise ValueError("Invalid count")

    if sum(n[k] for k in (
        "support", "oppose", "mixed", "unresolved"
    )) != n["groups"]:
        raise ValueError("Invalid groups")

    if n["groups"] > n["nodes"]:
        raise ValueError("Invalid nodes")

    temporal = RELATIONS[
        report["temporal"]["relation"]
    ]

    return {
        "evidencias": n["nodes"],
        "relaciones": n["relations"],
        "grupos": n["groups"],
        "apoyo": n["support"],
        "oposicion": n["oppose"],
        "grupos_mixtos": n["mixed"],
        "sin_resolver": n["unresolved"],
        "contradicciones": n["contradictions"],
        "cronologia": temporal,
        "autenticidad": "No establecida",
        "decision": "REVISION_HUMANA"
    }


def cognitive(facts):
    prompt = (
        "Eres Jessa, interprete forense de Medusa. "
        "Responde en español mexicano en maximo 80 palabras. "
        "Divide tu respuesta en HECHOS, INCERTIDUMBRES "
        "y CONCLUSION. "
        "Los grupos representan conjuntos evidenciales, "
        "no personas ni fuentes necesariamente independientes. "
        "La ausencia de grupos mixtos no demuestra certeza. "
        "Una contradiccion exige revision humana. "
        "No atribuyas culpabilidad ni inventes datos. "
        "No conviertas conteos en probabilidades. "
        "Datos:\n"
        + json.dumps(facts, ensure_ascii=False)
    )

    payload = json.dumps({
        "model": "jessa-definitiva-v2:latest",
        "prompt": prompt,
        "stream": True,
        "options": {
            "temperature": 0.1,
            "num_ctx": 2048,
            "num_predict": 192
        }
    })

    conn = http.client.HTTPConnection(
        "127.0.0.1", 11434, timeout=600
    )

    try:
        conn.request(
            "POST", "/api/generate",
            body=payload,
            headers={
                "Content-Type": "application/json"
            }
        )

        response = conn.getresponse()

        if response.status != 200:
            raise RuntimeError(
                f"Ollama HTTP {response.status}"
            )

        for line in response:
            if not line.strip():
                continue

            chunk = json.loads(line)

            if chunk.get("error"):
                raise RuntimeError(chunk["error"])

            print(
                chunk.get("response", ""),
                end="",
                flush=True
            )

            if chunk.get("done"):
                return ""

        raise RuntimeError("Incomplete generation")

    finally:
        conn.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("report")
    p.add_argument("--ollama", action="store_true")
    args = p.parse_args()

    report = json.loads(
        Path(args.report).read_text()
    )

    facts = interpret(report)

    print("=== JESSA: DATOS ESTRUCTURADOS ===")
    print(json.dumps(
        facts, indent=2, ensure_ascii=False
    ))

    if args.ollama:
        print("=== INTERPRETACION GENERATIVA ===")
        print("Salida pendiente de revision humana")
        print(cognitive(facts))
