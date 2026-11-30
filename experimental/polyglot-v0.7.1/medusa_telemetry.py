import os
import re
import json
import time
import shutil
import sqlite3
import hashlib
import subprocess

from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

os.umask(0o077)

ROOT = Path.home() / ".medusa/threat_detection"
DB = ROOT / "threat_history_v02.sqlite3"

if not DB.is_file():
    raise SystemExit("HISTORIAL NO ENCONTRADO")

def utc():
    return datetime.now(timezone.utc).isoformat()

def probe(command):

    if not shutil.which(command[0]):
        return "NO_DISPONIBLE", ""

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10
        )

        if result.returncode != 0:
            return "ACCESO_O_EJECUCION_LIMITADOS", ""

        return "OK", result.stdout

    except subprocess.TimeoutExpired:
        return "TIMEOUT", ""

    except OSError:
        return "ERROR_ACCESO", ""

started = utc()
clock = time.monotonic()

report = {}

# MEMORIA
try:

    memory = {}

    allowed = {
        "MemTotal",
        "MemAvailable",
        "SwapTotal",
        "SwapFree"
    }

    for line in Path("/proc/meminfo").read_text().splitlines():

        key, _, value = line.partition(":")

        if key in allowed:
            memory[key] = int(value.split()[0])

    report["memory"] = {
        "status": "OK" if memory else "SIN_DATOS",
        "values_kb": memory
    }

except Exception:
    report["memory"] = {
        "status": "ACCESO_LIMITADO"
    }

# PROCESOS VISIBLES
status, output = probe(["ps", "-A", "-o", "PID"])

report["processes"] = {
    "status": status,
    "visible_count": (
        sum(line.strip().isdigit()
            for line in output.splitlines())
        if status == "OK" else None
    )
}

# INTERFACES
status, output = probe(["ip", "-o", "link", "show"])

report["interfaces"] = {
    "status": status,
    "visible_count": (
        len(output.splitlines())
        if status == "OK" else None
    )
}

# TABLA DE ENRUTAMIENTO LOCAL
status, output = probe(["ip", "route", "show"])

report["routes"] = {
    "status": status,
    "visible_count": (
        len(output.splitlines())
        if status == "OK" else None
    )
}

# LOGCAT: NO CONSERVAR MENSAJES ORIGINALES
status, output = probe([
    "logcat",
    "-b", "main",
    "-b", "system",
    "-d", "-t", "300",
    "-v", "brief"
])

categories = Counter()

tags = {
    "ConnectivityService": "CONNECTIVITY",
    "WifiService": "WIFI",
    "ClientModeImpl": "WIFI",
    "WifiClientModeImpl": "WIFI",
    "ActivityManager": "SYSTEM_ACTIVITY",
    "lmkd": "MEMORY_MANAGEMENT",
    "PackageManager": "PACKAGE_MANAGEMENT"
}

parsed = 0

if status == "OK":

    for line in output.splitlines():

        match = re.match(
            r"^[VDIWEFAS]/\s*([^(]+)\(",
            line
        )

        if not match:
            continue

        parsed += 1
        tag = match.group(1).strip()

        if tag in tags:
            categories[tags[tag]] += 1

report["logcat"] = {
    "status": status,
    "parsed_events": parsed if status == "OK" else None,
    "categories": dict(categories),
    "raw_messages_saved": False
}

del output

finished = utc()

payload = json.dumps(
    report, sort_keys=True, ensure_ascii=True
)

digest = hashlib.sha256(
    payload.encode()
).hexdigest()

with sqlite3.connect(
    DB.as_uri() + "?mode=rw",
    uri=True
) as con:

    con.execute("PRAGMA foreign_keys=ON")

    con.execute("""
        CREATE TABLE IF NOT EXISTS telemetry (
            id INTEGER PRIMARY KEY,
            started_utc TEXT NOT NULL,
            finished_utc TEXT NOT NULL,
            scan_digest TEXT,
            telemetry_sha256 TEXT NOT NULL,
            payload TEXT NOT NULL,
            FOREIGN KEY (scan_digest)
                REFERENCES scans(digest)
        )
    """)

    scan = con.execute("""
        SELECT digest FROM scans
        WHERE captured_utc <= ?
        ORDER BY captured_utc DESC LIMIT 1
    """, (started,)).fetchone()

    con.execute("""
        INSERT INTO telemetry (
            started_utc,
            finished_utc,
            scan_digest,
            telemetry_sha256,
            payload
        ) VALUES (?, ?, ?, ?, ?)
    """, (
        started,
        finished,
        scan[0] if scan else None,
        digest,
        payload
    ))

    total = con.execute(
        "SELECT COUNT(*) FROM telemetry"
    ).fetchone()[0]

    integrity = con.execute(
        "PRAGMA quick_check"
    ).fetchall() == [("ok",)]

print("=== MEDUSA TELEMETRY ENGINE V0.3 ===")

for source, result in report.items():

    print(
        source.upper(),
        json.dumps(result, ensure_ascii=False)
    )

print("\n=== EVIDENCE GATE ===")
print("FUENTES EVALUADAS:", len(report))
print("FUENTES DISPONIBLES:",
      sum(r["status"] == "OK"
          for r in report.values()))
print("CAPTURAS HISTORICAS:", total)
print("REFERENCIA A INSPECCION:",
      "OK" if scan else "NO DISPONIBLE")
print("SQLITE:", "OK" if integrity else "ERROR")
print("TIEMPO:", round(time.monotonic() - clock, 3))
print("MENSAJES ORIGINALES ALMACENADOS: NO")
print("CONEXIONES EXTERNAS: 0")
print("PUBLICACION: BLOQUEADA")
