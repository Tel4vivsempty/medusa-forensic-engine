"""MEDUSA DTN local contact simulator."""

import hashlib
import json
import sqlite3


def digest(data):
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


class DTN:

    def __init__(self, path):
        self.db = sqlite3.connect(path)

        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS messages (
            node TEXT NOT NULL,
            id TEXT NOT NULL,
            body TEXT NOT NULL,
            PRIMARY KEY (node, id)
        );

        CREATE TABLE IF NOT EXISTS events (
            tick INTEGER,
            node TEXT,
            id TEXT,
            status TEXT
        );
        """)

    def close(self):
        self.db.close()

    def event(self, now, node, mid, status):
        self.db.execute(
            "INSERT INTO events VALUES (?, ?, ?, ?)",
            (now, node, mid, status)
        )

    def create(self, source, target, payload, now, ttl):

        if ttl <= 0:
            raise ValueError("INVALID_TTL")

        body = json.dumps({
            "source": source,
            "target": target,
            "payload": payload,
            "created": now,
            "expires": now + ttl
        }, sort_keys=True, separators=(",", ":"))

        mid = digest(body)

        with self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO messages VALUES (?, ?, ?)",
                (source, mid, body)
            )

        return mid

    def contact(self, sender, receiver, now, available=True):

        if not available:
            return 0

        transferred = 0

        with self.db:

            rows = self.db.execute(
                "SELECT id, body FROM messages WHERE node=?",
                (sender,)
            ).fetchall()

            for mid, body in rows:

                if digest(body) != mid:
                    self.event(
                        now, sender, mid, "HASH_MISMATCH"
                    )
                    continue

                data = json.loads(body)

                if now >= data["expires"]:
                    self.event(now, sender, mid, "EXPIRED")

                    self.db.execute(
                        "DELETE FROM messages WHERE node=? AND id=?",
                        (sender, mid)
                    )
                    continue

                if sender == data["target"]:
                    continue

                cur = self.db.execute(
                    "INSERT OR IGNORE INTO messages VALUES (?, ?, ?)",
                    (receiver, mid, body)
                )

                if cur.rowcount == 1:
                    transferred += 1

                    status = (
                        "DELIVERED"
                        if receiver == data["target"]
                        else "FORWARDED"
                    )

                    self.event(now, receiver, mid, status)

        return transferred

    def delivered(self, node, now):

        result = []

        rows = self.db.execute(
            "SELECT id, body FROM messages WHERE node=?",
            (node,)
        ).fetchall()

        for mid, body in rows:

            if digest(body) != mid:
                continue

            data = json.loads(body)

            if data["target"] == node and now < data["expires"]:
                result.append({
                    "id": mid,
                    "message": data
                })

        return result
