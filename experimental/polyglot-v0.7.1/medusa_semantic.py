import ast
import io
import os
import json
import hashlib
import tokenize
import warnings
import unicodedata

from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

os.umask(0o077)

BASE = Path.home() / "medusa_inventory"
ROOT = Path.home() / ".medusa/threat_detection"

LIMIT = 8 * 1024 * 1024

SENSITIVE = {
    "builtins.eval",
    "builtins.exec",
    "builtins.__import__",
    "os.system",
    "os.popen"
}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def load(path):
    return json.loads(path.read_text())

def active(name):
    p = Path((BASE / name).read_text().strip()).resolve()
    assert p.is_relative_to(BASE.resolve())
    return p

def safe(root, name):
    p = (root / name).resolve()
    assert p.is_relative_to(root.resolve())
    return p

def read_limited(path):
    with path.open("rb") as f:
        raw = f.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("LIMITE")
    return raw

def unicode_context(raw):

    text = raw.decode("utf-8-sig")
    tokens = []
    complete = True

    try:
        for token in tokenize.generate_tokens(
            io.StringIO(text).readline
        ):
            if token.type in {
                tokenize.COMMENT,
                tokenize.STRING
            }:
                tokens.append(token)

    except (tokenize.TokenError, SyntaxError):
        complete = False

    counts = Counter()

    for row, line in enumerate(text.split("\n"), 1):
        for col, char in enumerate(line):

            if unicodedata.category(char) != "Cf":
                continue

            position = (row, col)

            context = (
                "CODE_OR_OTHER"
                if complete else "UNKNOWN"
            )

            for token in tokens:

                if token.start <= position < token.end:

                    context = (
                        "COMMENT"
                        if token.type == tokenize.COMMENT
                        else "STRING"
                    )
                    break

            counts[context] += 1

    return dict(counts)

def alias_context(raw):

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(raw)

    except (SyntaxError, ValueError):
        return {
            "status": "AST_UNAVAILABLE",
            "candidates": 0
        }

    aliases = {}

    for node in tree.body:

        if isinstance(node, ast.Import):

            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name

        elif isinstance(node, ast.ImportFrom):

            if node.level == 0 and node.module:

                for a in node.names:
                    if a.asname:
                        aliases[a.asname] = (
                            node.module + "." + a.name
                        )

    def qualified(node):

        if isinstance(node, ast.Name):
            return aliases.get(node.id)

        if isinstance(node, ast.Attribute):
            parent = qualified(node.value)

            if parent:
                return parent + "." + node.attr

        return None

    candidates = 0

    for node in ast.walk(tree):

        if not isinstance(node, ast.Call):
            continue

        name = qualified(node.func)

        if name and (
            name in SENSITIVE
            or name.startswith("subprocess.")
        ):
            candidates += 1

    return {
        "status": "HEURISTIC",
        "candidates": candidates
    }

print("=== MEDUSA SEMANTIC LAB ===")

tests = {
    "UNICODE_COMMENT": (
        unicode_context(
            "# Texto \u200b\nx = 1\n".encode()
        ).get("COMMENT") == 1
    ),
    "UNICODE_STRING": (
        unicode_context(
            'x = "texto\u200b"\n'.encode()
        ).get("STRING") == 1
    ),
    "UNICODE_CODE": (
        unicode_context(
            "\u200bx = 1\n".encode()
        ).get("CODE_OR_OTHER") == 1
    ),
    "ALIAS_IMPORTADO": (
        alias_context(
            b"from builtins import eval as evaluate\n"
            b'value = evaluate("1+1")\n'
        )["candidates"] == 1
    ),
    "CODIGO_NORMAL": (
        alias_context(
            b"value = len([1,2,3])\n"
        )["candidates"] == 0
    ),
    "SINTAXIS_INVALIDA": (
        alias_context(b"x =\n")["status"]
        == "AST_UNAVAILABLE"
    )
}

for name, result in tests.items():
    print(name, "OK" if result else "ERROR")

print("PRUEBAS:", sum(tests.values()), "/", len(tests))

if not all(tests.values()):
    raise SystemExit("ANALISIS BLOQUEADO")

print("\n=== MEDUSA SEMANTIC CORPUS ===")

review = active("active_review.txt")
stage = active("active_sanitization.txt")

mapping = {
    x["id"]: x
    for x in load(review / "mapping_private.json")
}

source_report = sorted(ROOT.glob("scan_*.json"))[-1]
report_raw = source_report.read_bytes()
report = json.loads(report_raw)

stats = Counter()
records = []

for item in report["files"]:

    fid = item["id"]

    if item.get("extension") != ".py":
        continue

    if item.get("priority") in {
        "P0_ERROR", "P1_SECRET"
    }:
        stats["CUARENTENA"] += 1
        continue

    try:
        name = mapping[fid]["copy"]

        original = safe(review / "corpus", name)
        edited = safe(stage / "edited", name)

        raw_original = read_limited(original)

        raw = (
            read_limited(edited)
            if edited.exists()
            else raw_original
        )

        if (
            sha(raw_original) != item["expected_sha256"]
            or sha(raw) != item["current_sha256"]
        ):
            stats["VERSION_NO_COMPARABLE"] += 1
            continue

        contexts = unicode_context(raw)
        aliases = alias_context(raw)

        stats["ANALIZADOS"] += 1

        for context, count in contexts.items():
            stats["UNICODE_" + context] += count

        if aliases["status"] == "AST_UNAVAILABLE":
            stats["AST_NO_DISPONIBLE"] += 1

        if aliases["candidates"]:
            stats["ARCHIVOS_CON_ALIAS"] += 1
            stats["LLAMADAS_CANDIDATAS"] += (
                aliases["candidates"]
            )

        if contexts or aliases["candidates"]:
            records.append({
                "file_id": fid,
                "sha256": sha(raw),
                "unicode_contexts": contexts,
                "alias_review": aliases
            })

    except Exception:
        stats["REVISION_MANUAL"] += 1

stamp = datetime.now(timezone.utc).strftime(
    "%Y%m%dT%H%M%S_%fZ"
)

target = ROOT / f"semantic_{stamp}.json"

with target.open("x") as f:
    json.dump({
        "schema": 1,
        "source_scan_sha256": sha(report_raw),
        "statistics": dict(stats),
        "records": records
    }, f, indent=2)

target.chmod(0o600)

print("\n=== RESULTADO SEMANTICO ===")

for key, value in sorted(stats.items()):
    print(key + ":", value)

print("REPORTE PRIVADO: GUARDADO")
print("HISTORIAL ANTERIOR MODIFICADO: NO")
print("CODIGO OBJETIVO EJECUTADO: NO")
print("ORIGINALES MODIFICADOS: 0")
print("CONEXIONES EXTERNAS: 0")
print("PUBLICACION: BLOQUEADA")
