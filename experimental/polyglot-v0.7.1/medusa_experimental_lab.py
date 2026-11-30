import os
import sys
import json
import hashlib
import tempfile
import subprocess

from pathlib import Path

ENGINE = Path(__file__).resolve().with_name(
    "medusa_threat_engine.py"
)

assert ENGINE.is_file()

results = {}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def check(name, condition):
    results[name] = bool(condition)
    print(name, "OK" if condition else "ERROR")

samples = {
    "F90001.py": b"value = 1\n",

    "F90002.py":
        "\u200bvalue = 1\n".encode(),

    "F90003.py":
        "# Texto con \u200b invisible\nvalue = 1\n".encode(),

    "F90004.py":
        "# Control \u202e visual\nvalue = 1\n".encode(),

    "F90005.py":
        b'value = eval("1+1")\n',

    "F90006.py":
        b'from builtins import eval as evaluate\n'
        b'value = evaluate("1+1")\n',

    "F90007.py":
        b"\xef\xbb\xbfvalue = 1\n",

    "F90008.md":
        b"\xff\xfe\xff",

    "F90009.py":
        b'from pathlib import Path\n'
        b'Path("fixture_executed").touch()\n'
}

print("=== MEDUSA EXPERIMENTAL LAB V0.7 ===")

with tempfile.TemporaryDirectory(
    prefix="medusa_lab_"
) as tmp:

    home = Path(tmp).resolve()

    base = home / "medusa_inventory"
    review = base / "review"
    stage = base / "stage"

    corpus = review / "corpus"
    edited = stage / "edited"

    corpus.mkdir(parents=True)
    edited.mkdir(parents=True)

    (base / "active_review.txt").write_text(
        str(review)
    )

    (base / "active_sanitization.txt").write_text(
        str(stage)
    )

    manifest = []
    mapping = []

    for name, raw in samples.items():

        fid = Path(name).stem

        (corpus / name).write_bytes(raw)

        manifest.append({
            "representative": fid,
            "sha256": sha(raw),
            "priority": "P2"
        })

        mapping.append({
            "id": fid,
            "copy": name
        })

    (stage / "sanitization_private.json").write_text(
        json.dumps(manifest)
    )

    (review / "mapping_private.json").write_text(
        json.dumps(mapping)
    )

    env = os.environ.copy()
    env["HOME"] = str(home)
    env["PYTHONNOUSERSITE"] = "1"

    env.pop("PYTHONPATH", None)
    env.pop("MEDUSA_PRIVATE_CONFIG", None)

    root = home / ".medusa/threat_detection"

    def scan():

        subprocess.run(
            [sys.executable, str(ENGINE)],
            cwd=home,
            env=env,
            capture_output=True,
            timeout=90,
            check=True
        )

        report = json.loads(
            sorted(root.glob("scan_*.json"))[-1]
            .read_text()
        )

        return report, {
            f["id"]: f
            for f in report["files"]
        }

    print("\n=== EXPERIMENTO 1: DETECCION ===")

    report, files = scan()

    check("COBERTURA",
          report["statistics"]["PROCESADOS"] == 9)

    check("INTEGRIDAD",
          report["statistics"]["SHA256_VALIDOS"] == 9)

    check("PYTHON_NORMAL",
          files["F90001"]["state"]
          == "SIN_INDICIOS_DETECTADOS")

    check("UNICODE_INVALIDO",
          "UNICODE" in files["F90002"]["indicators"])

    check("ERROR_SINTACTICO",
          files["F90002"]["signals"]["syntax"]
          == "ERROR")

    check("BIDI",
          files["F90004"]["signals"]["bidi"] == 1)

    check("EJECUCION_DINAMICA_DIRECTA",
          "EXECUTION_REFS"
          in files["F90005"]["indicators"])

    check("BOM_LEGITIMO",
          files["F90007"]["state"]
          == "SIN_INDICIOS_DETECTADOS")

    check("CODIFICACION_INVALIDA",
          "ENCODING" in files["F90008"]["indicators"])

    print("\n=== LIMITACIONES OBSERVABLES ===")

    comment_alert = (
        "UNICODE" in files["F90003"]["indicators"]
    )

    alias_detected = (
        "EXECUTION_REFS"
        in files["F90006"]["indicators"]
    )

    print("UNICODE_EN_COMENTARIO_ALERTADO:",
          comment_alert)

    print("EJECUCION_MEDIANTE_ALIAS_DETECTADA:",
          alias_detected)

    print("\n=== EXPERIMENTO 2: ESTABILIDAD ===")

    report, second = scan()

    check("ARCHIVOS_COMPARABLES",
          report["statistics"]["COMPARABLES"] == 9)

    check("SIN_CAMBIOS_HISTORICOS",
          report["statistics"].get(
              "CAMBIOS_HISTORICOS", 0
          ) == 0)

    check("INDICADORES_REPRODUCIBLES",
          all(
              files[fid]["indicators"]
              == second[fid]["indicators"]
              for fid in files
          ))

    print("\n=== EXPERIMENTO 3: CAMBIOS ===")

    # Solo se modifican muestras artificiales.

    (edited / "F90001.py").write_bytes(
        b"value = 2\n"
    )

    (edited / "F90005.py").write_bytes(
        b"value = 2\n"
    )

    (corpus / "F90007.py").write_bytes(
        b"value = 3\n"
    )

    report, third = scan()

    check("CAMBIO_DE_VERSION",
          "HISTORICAL_CHANGE"
          in third["F90001"]["indicators"])

    check("INDICADOR_RETIRADO",
          "EXECUTION_REFS"
          not in third["F90005"]["indicators"])

    check("ALTERACION_DE_INTEGRIDAD",
          third["F90007"]["state"]
          == "REVISION_INTEGRIDAD")

    check("CAMBIOS_HISTORICOS_ESPERADOS",
          report["statistics"].get(
              "CAMBIOS_HISTORICOS", 0
          ) == 2)

    check("MUESTRA_NO_EJECUTADA",
          not (home / "fixture_executed").exists())

print("\n=== RESULTADO EXPERIMENTAL ===")
print("MUESTRAS CONTROLADAS:", len(samples))
print("INSPECCIONES: 3")
print("PRUEBAS:", len(results))
print("SUPERADAS:", sum(results.values()))
print("FALLIDAS:", sum(not v for v in results.values()))
print("CORPUS REAL MODIFICADO: NO")
print("DATOS PERSONALES UTILIZADOS: 0")
print("PUBLICACION: BLOQUEADA")

sys.exit(0 if all(results.values()) else 1)
