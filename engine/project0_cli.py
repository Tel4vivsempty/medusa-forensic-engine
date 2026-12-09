"""Proyecto 0: local command interface."""

import argparse
import json
import subprocess
import tempfile
from pathlib import Path

from .project0_nexus import digest
from .perennis_coverage import validate_coverage

ROOT = Path(__file__).resolve().parents[1]

def projects():
    m = json.loads(
        (ROOT / "project0/manifest.json").read_text()
    )

    print("=== PROYECTO 0 ===")

    for p in m["projects"]:
        print(
            f'{p["id"]:02d}',
            p["name"],
            p["status"],
            "ENABLED" if p["enabled"] else "DISABLED"
        )

    print("TOTAL:", len(m["projects"]))
    print("HABILITADOS:", sum(
        p["enabled"] for p in m["projects"]
    ))

def verify_seal(folder, name, namespace):

    key = (
        Path.home() / ".ssh/id_ed25519.pub"
    ).read_text().strip()

    manifest = folder / name
    signed_bytes = manifest.read_bytes()

    with tempfile.TemporaryDirectory() as tmp:
        allowed = Path(tmp) / "allowed_signers"

        allowed.write_text(
            "Tel4vivsempty " + key + "\n"
        )

        subprocess.run([
            "ssh-keygen", "-Y", "verify",
            "-f", str(allowed),
            "-I", "Tel4vivsempty",
            "-n", namespace,
            "-s", str(manifest) + ".sig"
        ], input=signed_bytes, check=True)

    entries = validate_coverage(
        name, signed_bytes.decode("utf-8")
    )

    for filename in entries:
        p = folder / filename
        if p.is_symlink() or not p.is_file():
            raise ValueError("INVALID_EVIDENCE_FILE")

    subprocess.run(
        ["sha256sum", "--strict", "-c", "-"],
        input=signed_bytes,
        cwd=folder, check=True
    )

def nexus_verify(folder):

    verify_seal(
        folder, "PROVENANCE.sha256",
        "medusa-provenance"
    )

    verify_seal(
        folder, "NEXUS.sha256",
        "medusa-nexus"
    )

    data = json.loads(
        (folder / "PROYECTO0_NEXUS_REAL.json")
        .read_text()
    )

    for row in data["reports"]:
        n = row["nexus"]

        if digest(n["report"]) != n["report_sha256"]:
            raise ValueError("REPORT_HASH_MISMATCH")

        print(
            "EVIDENCIA:", row["documento"],
            "DECISION:", n["report"]["decision"]
        )

    print("EVIDENCIAS:", len(data["reports"]))
    print("NEXUS: VERIFIED")

def main():
    parser = argparse.ArgumentParser(
        description="MEDUSA Proyecto 0 Nexus"
    )

    parser.add_argument(
        "module",
        choices=["projects", "nexus", "perennis", "jessa"]
    )

    parser.add_argument("action")

    parser.add_argument(
        "--audit",
        type=Path
    )

    args = parser.parse_args()

    if (args.module, args.action) == ("projects", "list"):
        projects()
        return

    if not args.audit:
        parser.error("--audit es obligatorio")

    folder = args.audit.resolve()

    if (args.module, args.action) == ("nexus", "verify"):
        nexus_verify(folder)

    elif (args.module, args.action) == ("perennis", "verify"):
        verify_seal(
            folder, "PROVENANCE.sha256",
            "medusa-provenance"
        )

    elif (args.module, args.action) == ("jessa", "explain"):
        verify_seal(
            folder, "PROVENANCE.sha256",
            "medusa-provenance"
        )

        print("INTERPRETACION HISTORICA NO VALIDADA")
        print(
            (folder / "JESSA_PRUEBA_COGNITIVA.txt")
            .read_text()
        )

    else:
        parser.error("Comando no implementado")

if __name__ == "__main__":
    main()
