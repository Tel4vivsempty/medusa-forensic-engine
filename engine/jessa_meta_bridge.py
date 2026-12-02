"""MEDUSA-JESSA read-only forensic bridge."""

import argparse
import hashlib
import json
import sqlite3

from pathlib import Path
from contextlib import closing


def consultar(db):
    ruta = Path(db).expanduser()

    if ruta.is_symlink() or not ruta.is_file():
        raise ValueError("DATABASE_NOT_AVAILABLE")

    uri = ruta.resolve().as_uri() + "?mode=ro"

    registros = []

    with closing(sqlite3.connect(uri, uri=True)) as con:
        con.execute("PRAGMA query_only=ON")

        if con.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] != "ok":
            raise ValueError("DATABASE_INTEGRITY_ERROR")

        for rid, sha, fecha, estado, payload in con.execute("""
            SELECT record_id, input_sha256,
                   created_utc, state, payload
            FROM meta_audits
            ORDER BY created_utc, record_id
        """):
            calculado = hashlib.sha256(
                payload.encode()
            ).hexdigest()

            if calculado != rid:
                raise ValueError("RECORD_HASH_MISMATCH")

            datos = json.loads(payload)

            if set(datos) != {
                "schema", "input_sha256", "state",
                "internal_code", "decision"
            }:
                raise ValueError("INVALID_SCHEMA")

            if datos["schema"] != "medusa.meta.store.v1":
                raise ValueError("INVALID_SCHEMA")

            if datos["input_sha256"] != sha:
                raise ValueError("INPUT_HASH_MISMATCH")

            if datos["state"] != estado:
                raise ValueError("STATE_MISMATCH")

            if datos["decision"] != "HUMAN_REVIEW":
                raise ValueError("HUMAN_REVIEW_REQUIRED")

            codes = {
                "DISABLED": "META-ACCOUNT-DISABLED-001",
                "UNKNOWN": "META-STATE-UNKNOWN"
            }

            if datos["state"] not in codes:
                raise ValueError("INVALID_STATE")

            if datos["internal_code"] != codes[datos["state"]]:
                raise ValueError("CODE_STATE_MISMATCH")

            registros.append({
                "record_id": rid,
                "created_utc": fecha,
                "integrity": "PAYLOAD_HASH_MATCH",
                "classification": datos
            })

    return {
        "engine": "JESSA-MEDUSA-BRIDGE",
        "schema": "medusa.jessa.meta.v1",
        "mode": "READ_ONLY",
        "records": len(registros),
        "memory": registros,
        "automatic_verdict": False,
        "human_review": True
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", required=True)
    args = parser.parse_args()

    print(json.dumps(
        consultar(args.db), indent=2
    ))
