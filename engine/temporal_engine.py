import argparse
import json
import sqlite3

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


def utc(value):
    dt = datetime.fromisoformat(value)

    if dt.utcoffset() is None:
        raise ValueError("Timezone required")

    return dt.astimezone(timezone.utc)


def interval(start, end):
    if start is None and end is None:
        return None

    if start is None or end is None:
        raise ValueError("Incomplete interval")

    a, b = utc(start), utc(end)

    if a > b:
        raise ValueError("Invalid interval")

    return a, b


def compare(a, b):
    if a is None or b is None:
        return "UNKNOWN"

    if a[1] < b[0]:
        return "BEFORE"

    if a[0] > b[1]:
        return "AFTER"

    return "OVERLAP_OR_UNCERTAIN"


def load_event(db, identifier):
    row = db.execute("""
        SELECT e.id, e.registered_at,
               t.event_start, t.event_end,
               t.observed_at
        FROM evidence e
        LEFT JOIN temporal_events t
        ON e.id = t.evidence_id
        WHERE e.id = ?
    """, (identifier,)).fetchone()

    if row is None:
        raise ValueError("Unknown evidence ID")

    data = dict(row)

    period = interval(
        data["event_start"],
        data["event_end"]
    )

    if data["observed_at"] is not None:
        utc(data["observed_at"])

    return data, period


def analyze(path, first, second):
    uri = Path(path).resolve().as_uri() + "?mode=ro"

    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")

        a, period_a = load_event(db, first)
        b, period_b = load_event(db, second)

        return {
            "schema": "medusa.temporal.v1",
            "first": a,
            "second": b,
            "relation": compare(period_a, period_b),
            "decision": "HUMAN_REVIEW"
        }


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("database")
    p.add_argument("first")
    p.add_argument("second")
    args = p.parse_args()

    print(json.dumps(
        analyze(args.database, args.first, args.second),
        indent=2,
        ensure_ascii=False
    ))
