"""Strict signed manifest coverage."""

import re

REQUIRED = {
    "NEXUS.sha256": {
        "PROYECTO0_NEXUS_REAL.json"
    },
    "PROVENANCE.sha256": {
        "NEXUS_RUNTIME_COMMIT.txt",
        "INVENTARIO.jsonl",
        "RESUMEN.json",
        "QPDF_DIAGNOSTICO.txt",
        "MEDUSA_INFERENCIA_PDF.json",
        "JESSA_GROUNDING_REPORT.json",
        "JESSA_PRUEBA_COGNITIVA.txt",
        "PROYECTO0_NEXUS_REAL.json"
    }
}

def validate_coverage(name, content):
    entries = set()

    for line in content.splitlines():
        match = re.fullmatch(
            r"[0-9a-f]{64}  ([A-Za-z0-9_.-]+)",
            line
        )

        if not match:
            raise ValueError("INVALID_MANIFEST_ENTRY")

        filename = match.group(1)

        if filename in (".", ".."):
            raise ValueError("INVALID_PATH")

        if filename in entries:
            raise ValueError("DUPLICATE_ENTRY")

        entries.add(filename)

    if not entries:
        raise ValueError("EMPTY_MANIFEST")

    if name in REQUIRED and entries != REQUIRED[name]:
        raise ValueError("INCOMPLETE_OR_EXTRA_COVERAGE")

    return entries
