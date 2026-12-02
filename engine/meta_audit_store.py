"""MEDUSA forensic persistence layer."""

import argparse
import hashlib
import json
import re
import sqlite3

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from medusa_pipeline import analizar


def registrar(db, resultado):
    meta = resultado["meta_audit"]
    clas = meta["clasificacion"]
    sha = meta["sha256_objetivo"]

    if not re.fullmatch(r"[a-f0-9]{64}", sha):
        raise ValueError("INVALID_SHA256")

    if sha != resultado["evidence_gate"]["sha256"]:
        raise ValueError("HASH_MISMATCH")

    if meta["integridad"] != "HASH_COINCIDENTE":
        raise ValueError("INTEGRITY_REQUIRED")

    if clas["decision"] != "HUMAN_REVIEW":
        raise ValueError("HUMAN_REVIEW_REQUIRED")

    estado = clas["reported_account_state"]

    codes = {
        "DISABLED": "META-ACCOUNT-DISABLED-001",
        "UNKNOWN": "META-STATE-UNKNOWN"
    }

    if estado not in codes:
        raise ValueError("INVALID_STATE")

    registro = {
        "schema": "medusa.meta.store.v1",
        "input_sha256": sha,
        "state": estado,
        "internal_code": codes[estado],
        "decision": "HUMAN_REVIEW"
    }

    payload = json.dumps(
        registro, sort_keys=True,
        separators=(",", ":")
    )

    record_id = hashlib.sha256(
        payload.encode()
    ).hexdigest()

    db = Path(db).expanduser()
    db.parent.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(db)) as con:
        with con:
            con.execute("""
                CREATE TABLE IF NOT EXISTS
                meta_audits (
                    record_id TEXT PRIMARY KEY,
                    input_sha256 TEXT NOT NULL,
                    created_utc TEXT NOT NULL,
                    state TEXT NOT NULL,
                    payload TEXT NOT NULL
                )
            """)

            cur = con.execute("""
                INSERT INTO meta_audits
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(record_id) DO NOTHING
            """, (
                record_id,
                sha,
                datetime.now(timezone.utc).isoformat(),
                estado,
                payload
            ))

            inserted = cur.rowcount == 1

    return {
        "record_id": record_id,
        "inserted": inserted,
        "decision": "HUMAN_REVIEW"
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("case")
    parser.add_argument("--db", required=True)
    args = parser.parse_args()

    result = analizar(args.case, meta=True)

    print(json.dumps(
        registrar(args.db, result),
        indent=2
    ))
