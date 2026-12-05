import argparse
import json
import sqlite3
import subprocess
import tempfile

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from temporal_engine import analyze

BINARY = Path.home() / "medusa-build/sqlite_engine"

FIELDS = {
    "Nodes": "nodes",
    "Relations": "relations",
    "Groups": "groups",
    "Support": "support",
    "Oppose": "oppose",
    "Mixed": "mixed",
    "Unresolved": "unresolved",
    "Contradictions": "contradictions"
}


def neural_summary(output):
    result = {}

    for line in output.splitlines():
        key, sep, value = line.partition(":")

        if sep and key in FIELDS:
            field = FIELDS[key]

            if field in result:
                raise ValueError("Duplicate field")

            number = int(value.strip())

            if number < 0:
                raise ValueError("Negative count")

            result[field] = number

    if set(result) != set(FIELDS.values()):
        raise ValueError("Incomplete MNE output")

    total = sum(result[k] for k in (
        "support", "oppose", "mixed", "unresolved"
    ))

    if total != result["groups"]:
        raise ValueError("Inconsistent groups")

    if result["groups"] > result["nodes"]:
        raise ValueError("Inconsistent nodes")

    return result


def build_report(database, first, second):
    uri = Path(database).resolve().as_uri()
    uri += "?mode=ro"

    with tempfile.TemporaryDirectory(
        prefix="mne-jessa-"
    ) as directory:

        snapshot = Path(directory) / "snapshot.db"

        with closing(sqlite3.connect(
            uri, uri=True
        )) as src:
            with closing(sqlite3.connect(
                snapshot
            )) as dst:
                src.backup(dst)

                integrity = dst.execute(
                    "PRAGMA integrity_check"
                ).fetchall()

                foreign_keys = dst.execute(
                    "PRAGMA foreign_key_check"
                ).fetchall()

                if integrity != [("ok",)] or foreign_keys:
                    raise RuntimeError(
                        "Database validation failed"
                    )

        execution = subprocess.run(
            [str(BINARY), str(snapshot)],
            capture_output=True,
            text=True,
            check=True,
            timeout=30
        )

        neural = neural_summary(execution.stdout)
        temporal = analyze(snapshot, first, second)

    warnings = [
        "Source authenticity not established",
        "Group counts are not probabilities"
    ]

    if neural["contradictions"] or neural["mixed"]:
        warnings.append("Conflicting evidence")

    if temporal["relation"] == "UNKNOWN":
        warnings.append("Insufficient temporal data")

    return {
        "schema": "medusa.jessa.v1",
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "database_integrity": "OK",
        "neural": neural,
        "temporal": temporal,
        "warnings": warnings,
        "decision": "HUMAN_REVIEW",
        "automatic_action": False
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("database")
    parser.add_argument("first")
    parser.add_argument("second")
    args = parser.parse_args()

    print(json.dumps(
        build_report(
            args.database,
            args.first,
            args.second
        ),
        indent=2,
        ensure_ascii=False
    ))
