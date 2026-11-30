import os
import json
import sqlite3
import hashlib

from pathlib import Path
from datetime import datetime, timezone
from collections import Counter
from contextlib import closing

os.umask(0o077)

ROOT = Path.home() / ".medusa/threat_detection"
DB = ROOT / "threat_history_v02.sqlite3"

nodes = {}
edges = []

def node(identifier, kind, **data):
    if identifier in nodes:
        raise ValueError("NODO DUPLICADO")

    nodes[identifier] = {
        "id": identifier,
        "type": kind,
        **data
    }

def edge(source, target, relation):
    if source not in nodes or target not in nodes:
        raise ValueError("RELACION INVALIDA")

    edges.append({
        "source": source,
        "target": target,
        "relation": relation,
        "causal": False
    })

with closing(sqlite3.connect(
    DB.as_uri() + "?mode=ro",
    uri=True
)) as con:

    con.execute("PRAGMA query_only=ON")
    con.execute("BEGIN")

    assert con.execute(
        "PRAGMA quick_check"
    ).fetchall() == [("ok",)]

    assert not con.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()

    scans = con.execute("""
        SELECT digest, captured_utc, scope
        FROM scans ORDER BY captured_utc
    """).fetchall()

    previous = {}

    for digest, utc, scope in scans:

        sid = "SCAN:" + digest

        node(sid, "inspection", utc=utc)

        observations = con.execute("""
            SELECT file_id, expected_sha,
                   original_sha, current_sha,
                   state, indicators
            FROM observations
            WHERE scan_digest=?
        """, (digest,)).fetchall()

        for fid, expected, original, current, state, signals in observations:

            oid = sid + ":" + fid

            node(
                oid, "observation",
                file_id=fid,
                state=state,
                expected_sha256=expected,
                original_sha256=original,
                current_sha256=current
            )

            edge(sid, oid, "OBSERVED")

            for signal in json.loads(signals):

                eid = oid + ":" + signal

                node(
                    eid, "indicator",
                    category=signal
                )

                edge(oid, eid, "CONTAINS_INDICATOR")

            key = (scope, fid, expected)

            if (
                scope and expected and current
                and original == expected
            ):

                if key in previous:

                    old_id, old_hash = previous[key]

                    relation = (
                        "UNCHANGED"
                        if old_hash == current
                        else "CONTENT_CHANGED"
                    )

                    edge(old_id, oid, relation)

                previous[key] = (oid, current)

    captures = con.execute("""
        SELECT id, started_utc, finished_utc,
               scan_digest, telemetry_sha256, payload
        FROM telemetry ORDER BY id
    """).fetchall()

    verified = 0
    rejected = 0

    for tid, start, finish, scan, digest, payload in captures:

        if hashlib.sha256(payload.encode()).hexdigest() != digest:
            rejected += 1
            continue

        verified += 1
        identifier = f"TELEMETRY:{tid}"

        node(
            identifier, "telemetry",
            started_utc=start,
            finished_utc=finish
        )

        if scan and "SCAN:" + scan in nodes:
            edge(
                "SCAN:" + scan,
                identifier,
                "TEMPORAL_CONTEXT"
            )

        for source, result in json.loads(payload).items():

            source_id = identifier + ":" + source

            node(
                source_id, "source",
                category=source,
                status=result["status"]
            )

            edge(
                identifier,
                source_id,
                "SOURCE_EVALUATED"
            )

types = Counter(
    n["type"] for n in nodes.values()
)

relations = Counter(
    e["relation"] for e in edges
)

stamp = datetime.now(timezone.utc).strftime(
    "%Y%m%dT%H%M%S_%fZ"
)

output = ROOT / f"evidence_graph_{stamp}.json"

with output.open("x") as f:
    json.dump({
        "schema": 1,
        "nodes": list(nodes.values()),
        "edges": edges
    }, f, indent=2)

output.chmod(0o600)

print("=== MEDUSA EVIDENCE GRAPH V0.4 ===")
print("NODOS:", len(nodes))
print("RELACIONES:", len(edges))

print("\n=== TIPOS DE NODOS ===")

for kind, count in sorted(types.items()):
    print(kind.upper(), count)

print("\n=== RELACIONES ===")

for kind, count in sorted(relations.items()):
    print(kind, count)

print("\n=== EVIDENCE GATE ===")
print("TELEMETRIAS VERIFICADAS:", verified)
print("TELEMETRIAS RECHAZADAS:", rejected)
print("RELACIONES CAUSALES AFIRMADAS: 0")
print("SQLITE: SOLO LECTURA")
print("GRAFO PRIVADO: GUARDADO")
print("CONEXIONES EXTERNAS: 0")
print("PUBLICACION: BLOQUEADA")
