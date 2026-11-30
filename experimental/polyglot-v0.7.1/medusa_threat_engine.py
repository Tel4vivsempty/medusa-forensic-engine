import ast
import os
import json
import hashlib
import warnings
import unicodedata

from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

os.umask(0o077)

BASE = Path.home() / "medusa_inventory"
ROOT = Path.home() / ".medusa/threat_detection"

ROOT.mkdir(parents=True, exist_ok=True)
ROOT.chmod(0o700)

LIMIT = 8 * 1024 * 1024

BIDI = {
    0x061C, 0x200E, 0x200F,
    0x202A, 0x202B, 0x202C,
    0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069
}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def load(path):
    return json.loads(path.read_text())

def active(name):
    p = Path(
        (BASE / name).read_text().strip()
    ).resolve()

    if not p.is_relative_to(BASE.resolve()):
        raise ValueError("RUTA BLOQUEADA")

    return p

def safe(root, name):
    p = (root / name).resolve()

    if not p.is_relative_to(root.resolve()):
        raise ValueError("RUTA BLOQUEADA")

    return p

def read_limited(path):
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)

    if len(raw) > LIMIT:
        raise ValueError("LIMITE DE TAMANO")

    return raw

def call_name(node):
    if isinstance(node, ast.Name):
        return node.id

    if isinstance(node, ast.Attribute):
        prefix = call_name(node.value)
        return prefix + "." + node.attr if prefix else ""

    return ""

def inspect(raw, ext):

    result = {
        "unicode_cf": 0,
        "unicode_review": 0,
        "bidi": 0,
        "unicode_types": {},
        "locations": [],
        "syntax": "NOT_APPLICABLE",
        "execution_refs": {}
    }

    chars = Counter()
    calls = Counter()

    try:
        text = raw.decode("utf-8")

    except UnicodeDecodeError:
        result["encoding"] = "REVIEW"
        return result

    result["encoding"] = "UTF8"

    for row, line in enumerate(text.split("\n"), 1):

        for col, char in enumerate(line, 1):

            cp = ord(char)

            if unicodedata.category(char) != "Cf":
                continue

            code = f"U+{cp:04X}"

            chars[code] += 1
            result["unicode_cf"] += 1

            initial_bom = (
                cp == 0xFEFF
                and row == 1
                and col == 1
            )

            if not initial_bom:
                result["unicode_review"] += 1

            if cp in BIDI:
                result["bidi"] += 1

            if len(result["locations"]) < 200:
                result["locations"].append({
                    "line": row,
                    "column": col,
                    "codepoint": code
                })

    result["unicode_types"] = dict(chars)

    if ext == ".py":

        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")

                compile(raw, "MEDUSA_TARGET", "exec")
                tree = ast.parse(raw)

            result["syntax"] = "OK"

            for node in ast.walk(tree):

                if not isinstance(node, ast.Call):
                    continue

                name = call_name(node.func)

                if name in {
                    "eval", "exec", "__import__",
                    "os.system", "os.popen",
                    "builtins.eval", "builtins.exec"
                } or name.startswith("subprocess."):

                    calls[name] += 1

        except SyntaxError as e:

            result["syntax"] = "ERROR"
            result["error_line"] = e.lineno
            result["error_column"] = e.offset

    result["execution_refs"] = dict(calls)

    return result

stage = active("active_sanitization.txt")
review = active("active_review.txt")

manifest = load(
    stage / "sanitization_private.json"
)

mapping = {
    x["id"]: x
    for x in load(review / "mapping_private.json")
}

previous_reports = sorted(
    ROOT.glob("scan_*.json")
)

previous = {}

if previous_reports:
    prior = load(previous_reports[-1])

    if prior.get("schema") != 1:
        raise SystemExit("BASE HISTORICA INCOMPATIBLE")

    previous = {
        x["id"]: x
        for x in prior["files"]
    }

stats = Counter()
records = []
alerts = []

print("=== MEDUSA THREAT DETECTION ENGINE ===")
print("OBJETIVOS:", len(manifest))
print("BASE HISTORICA:", "SI" if previous else "NO")

for item in manifest:

    fid = item["representative"]
    stats["OBJETIVOS"] += 1

    try:
        name = mapping[fid]["copy"]
        ext = Path(name).suffix.lower()

        original = safe(review / "corpus", name)
        edited = safe(stage / "edited", name)

        raw_original = read_limited(original)

        original_hash = sha(raw_original)

        integrity = (
            original_hash == item["sha256"]
        )

        raw = (
            read_limited(edited)
            if edited.exists()
            else raw_original
        )

        current_hash = sha(raw)

        signals = inspect(raw, ext)

        indicators = []

        if signals["unicode_review"]:
            indicators.append("UNICODE")

        if signals["bidi"]:
            indicators.append("BIDI")

        if signals["syntax"] == "ERROR":
            indicators.append("SYNTAX")

        if signals["execution_refs"]:
            indicators.append("EXECUTION_REFS")

        if not integrity:
            indicators.append("INTEGRITY")

        if signals["encoding"] == "REVIEW":
            indicators.append("ENCODING")

        previous_item = previous.get(fid, {})

        comparable = (
            integrity
            and previous_item.get("integrity") is True
            and previous_item.get("expected_sha256")
                == item["sha256"]
            and "current_sha256" in previous_item
        )

        historical_change = (
            comparable
            and previous_item["current_sha256"]
                != current_hash
        )

        if previous:
            if comparable:
                stats["COMPARABLES"] += 1
            else:
                stats["NO_COMPARABLES"] += 1

        if historical_change:
            indicators.append("HISTORICAL_CHANGE")
            stats["CAMBIOS_HISTORICOS"] += 1

        if not integrity:
            state = "REVISION_INTEGRIDAD"

        elif len(set(indicators) - {"BIDI"}) >= 2:
            state = "REVISION_CORRELACIONADA"

        elif indicators:
            state = "INDICADOR_AISLADO"

        else:
            state = "SIN_INDICIOS_DETECTADOS"

        stats[state] += 1

        stats["UNICODE_TOTAL"] += signals["unicode_cf"]
        stats["BIDI_TOTAL"] += signals["bidi"]

        if signals["unicode_review"]:
            stats["ARCHIVOS_CON_UNICODE"] += 1

        if signals["syntax"] == "ERROR":
            stats["ERRORES_SINTAXIS"] += 1

        if signals["execution_refs"]:
            stats["ARCHIVOS_CON_EXEC_REFS"] += 1

        if integrity:
            stats["SHA256_VALIDOS"] += 1

        if current_hash != original_hash:
            stats["VERSIONES_DIFERENTES"] += 1

        record = {
            "id": fid,
            "extension": ext,
            "priority": item["priority"],
            "expected_sha256": item["sha256"],
            "original_sha256": original_hash,
            "current_sha256": current_hash,
            "integrity": integrity,
            "signals": signals,
            "indicators": indicators,
            "state": state
        }

        if current_hash != original_hash:
            record["original_signals"] = inspect(
                raw_original, ext
            )

        records.append(record)

        if state in {
            "REVISION_INTEGRIDAD",
            "REVISION_CORRELACIONADA"
        }:
            alerts.append((fid, state, indicators))

        stats["PROCESADOS"] += 1

    except Exception as e:

        stats["ERRORES_LECTURA"] += 1

        records.append({
            "id": fid,
            "state": "REVISION_MANUAL",
            "error_type": type(e).__name__
        })

now = datetime.now(timezone.utc)

stamp = now.strftime(
    "%Y%m%dT%H%M%S_%fZ"
)

report = ROOT / f"scan_{stamp}.json"

with report.open("x") as stream:
    json.dump({
        "schema": 1,
        "timestamp_utc": now.isoformat(),
        "statistics": dict(stats),
        "files": records
    }, stream, ensure_ascii=True, indent=2)

report.chmod(0o600)

print("\n=== CORRELACIONES PRIORITARIAS ===")

for fid, state, indicators in alerts[:30]:
    print(fid, state, ",".join(indicators))

print("\n=== RESUMEN MTDE ===")

for key, value in sorted(stats.items()):
    print(key + ":", value)

print("ALERTAS_PRIORITARIAS:", len(alerts))
print("REPORTE PRIVADO: GUARDADO")
print("CODIGO OBJETIVO EJECUTADO: NO")
print("ORIGINALES MODIFICADOS: 0")
print("CONEXIONES EXTERNAS: 0")
print("PUBLICACION: BLOQUEADA")
