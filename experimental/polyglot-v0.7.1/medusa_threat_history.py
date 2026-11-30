import os
import re
import json
import sqlite3
import hashlib

from pathlib import Path
from contextlib import closing

os.umask(0o077)

ROOT = Path.home() / ".medusa/threat_detection"
DB = ROOT / "threat_history_v02.sqlite3"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def valid_hash(value):
    return isinstance(value, str) and bool(
        re.fullmatch(r"[0-9a-f]{64}", value)
    )

reports = sorted(ROOT.glob("scan_*.json"))

if not reports:
    raise SystemExit("NO EXISTEN INFORMES")

with closing(sqlite3.connect(DB)) as con:

    con.execute("PRAGMA foreign_keys=ON")

    con.executescript("""
    CREATE TABLE IF NOT EXISTS scans (
        digest TEXT PRIMARY KEY,
        captured_utc TEXT UNIQUE NOT NULL,
        scope TEXT,
        total INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS observations (
        scan_digest TEXT NOT NULL,
        file_id TEXT NOT NULL,
        expected_sha TEXT,
        original_sha TEXT,
        current_sha TEXT,
        state TEXT NOT NULL,
        indicators TEXT NOT NULL,
        PRIMARY KEY (scan_digest, file_id),
        FOREIGN KEY (scan_digest)
            REFERENCES scans(digest)
    );
    """)

    imported = 0
    repeated = 0

    with con:

        for path in reports:

            raw = path.read_bytes()
            digest = sha(raw)
            report = json.loads(raw)

            if report.get("schema") != 1:
                raise ValueError("ESQUEMA INCOMPATIBLE")

            exists = con.execute(
                "SELECT 1 FROM scans WHERE digest=?",
                (digest,)
            ).fetchone()

            if exists:
                repeated += 1
                continue

            files = report["files"]
            ids = [f["id"] for f in files]

            if len(ids) != len(set(ids)):
                raise ValueError("IDENTIFICADORES DUPLICADOS")

            if any(
                not re.fullmatch(r"F[0-9]+", fid)
                for fid in ids
            ):
                raise ValueError("IDENTIFICADOR INVALIDO")

            complete = (
                len(files) == report["statistics"]["OBJETIVOS"]
                and all(
                    valid_hash(f.get("expected_sha256"))
                    for f in files
                )
            )

            scope = None

            if complete:
                scope = sha(json.dumps(sorted(
                    (f["id"], f["expected_sha256"])
                    for f in files
                )).encode())

            con.execute(
                "INSERT INTO scans VALUES (?,?,?,?)",
                (
                    digest,
                    report["timestamp_utc"],
                    scope,
                    len(files)
                )
            )

            for f in files:

                indicators = sorted(
                    set(f.get("indicators", []))
                    - {"HISTORICAL_CHANGE"}
                )

                con.execute("""
                    INSERT INTO observations
                    VALUES (?,?,?,?,?,?,?)
                """, (
                    digest,
                    f["id"],
                    f.get("expected_sha256"),
                    f.get("original_sha256"),
                    f.get("current_sha256"),
                    f["state"],
                    json.dumps(indicators)
                ))

            imported += 1

    scans = con.execute("""
        SELECT digest, captured_utc, scope, total
        FROM scans
        ORDER BY captured_utc DESC
        LIMIT 2
    """).fetchall()

    total_scans = con.execute(
        "SELECT COUNT(*) FROM scans"
    ).fetchone()[0]

    observations = con.execute(
        "SELECT COUNT(*) FROM observations"
    ).fetchone()[0]

    integrity = con.execute(
        "PRAGMA integrity_check"
    ).fetchall() == [("ok",)]

    print("=== MEDUSA THREAT HISTORY V0.2 ===")
    print("SQLITE:", "OK" if integrity else "ERROR")
    print("INFORMES IMPORTADOS:", imported)
    print("INFORMES YA REGISTRADOS:", repeated)
    print("INSPECCIONES HISTORICAS:", total_scans)
    print("OBSERVACIONES:", observations)

    if len(scans) < 2:

        print("ESTADO: LINEA BASE ESTABLECIDA")

    elif not scans[0][2] or scans[0][2] != scans[1][2]:

        print("ESTADO: CORPUS NO COMPARABLE")

    else:

        def snapshot(digest):

            rows = con.execute("""
                SELECT file_id, original_sha,
                       current_sha, indicators
                FROM observations
                WHERE scan_digest=?
            """, (digest,)).fetchall()

            return {
                row[0]: row[1:]
                for row in rows
            }

        current = snapshot(scans[0][0])
        previous = snapshot(scans[1][0])

        changed = 0
        original_changed = 0
        signal_changed = 0
        comparable = 0

        for fid in sorted(current.keys() & previous.keys()):

            a = previous[fid]
            b = current[fid]

            if not all(
                valid_hash(x)
                for x in (*a[:2], *b[:2])
            ):
                continue

            comparable += 1

            if a[0] != b[0]:
                original_changed += 1

            if a[1] != b[1]:
                changed += 1

            if a[2] != b[2]:
                signal_changed += 1

            if a != b:
                print("CAMBIO DETECTADO:", fid)

        print("ARCHIVOS COMPARABLES:", comparable)
        print("CAMBIOS EN ORIGINALES:", original_changed)
        print("CAMBIOS ENTRE VERSIONES:", changed)
        print("CAMBIOS DE INDICADORES:", signal_changed)

os.chmod(DB, 0o600)

print("CONTENIDO FUENTE ALMACENADO: NO")
print("CONEXIONES EXTERNAS: 0")
print("ORIGINALES MODIFICADOS: 0")
print("PUBLICACION: BLOQUEADA")
