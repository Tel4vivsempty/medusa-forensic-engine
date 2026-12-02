import sys
import json
import hashlib
import sqlite3
import subprocess
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from audit_chain import hash_evento
from crypto_trust import fingerprint
from medusa_pipeline import analizar
from meta_audit_store import registrar
from checkpoint_memory import consultar_checkpoint


class TestCheckpointMemory(unittest.TestCase):

    def openssl(self, *args):
        subprocess.run(
            ["openssl", *map(str, args)],
            check=True,
            capture_output=True
        )

    def sign(self, path, signature):
        self.openssl(
            "pkeyutl", "-sign", "-rawin",
            "-inkey", self.private,
            "-in", path,
            "-out", signature
        )

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)

        self.root = Path(tmp.name)

        self.private = self.root / "private.pem"
        self.public = self.root / "public.pem"

        self.openssl(
            "genpkey", "-algorithm", "ED25519",
            "-out", self.private
        )

        self.openssl(
            "pkey", "-in", self.private,
            "-pubout", "-out", self.public
        )

        self.trusted = fingerprint(self.public)

        self.db = self.root / "memory.sqlite3"
        self.sig = self.root / "memory.sig"

        case = ROOT / "modules/meta_audit/case_redacted.json"

        registrar(
            self.db,
            analizar(case, meta=True)
        )

        self.sign(self.db, self.sig)

        self.baseline = self.root / "baseline.json"
        self.baseline.write_text('{"synthetic":true}')

        self.events = self.root / "events"
        self.events.mkdir()

        event = {
            "schema": "medusa.checkpoint.v1",
            "sequence": 1,
            "baseline_sha256": hashlib.sha256(
                self.baseline.read_bytes()
            ).hexdigest(),
            "previous_event_sha256": None,
            "snapshot_sha256": hashlib.sha256(
                self.db.read_bytes()
            ).hexdigest()
        }

        event["event_sha256"] = hash_evento(event)
        self.head = event["event_sha256"]

        path = self.events / "000001.json"
        path.write_text(json.dumps(event))

        self.sign(path, path.with_suffix(".sig"))

    def check(self):
        return consultar_checkpoint(
            self.baseline,
            self.events,
            self.db,
            self.sig,
            self.public,
            self.trusted,
            self.head
        )

    def test_valid_bound_memory(self):
        before = self.db.read_bytes()

        result = self.check()

        self.assertEqual(
            result["snapshot_binding"],
            "HASH_MATCH"
        )

        self.assertEqual(
            result["verified_memory"]["memory"]["records"],
            1
        )

        self.assertEqual(
            before, self.db.read_bytes()
        )

    def test_alternate_signed_snapshot(self):
        with closing(sqlite3.connect(self.db)) as con:
            with con:
                con.execute(
                    "CREATE TABLE alternate (id INTEGER)"
                )

        self.sign(self.db, self.sig)

        with self.assertRaisesRegex(
            ValueError, "CHECKPOINT_SNAPSHOT_MISMATCH"
        ):
            self.check()

    def test_wrong_trusted_head(self):
        self.head = "0" * 64

        with self.assertRaisesRegex(
            ValueError, "TRUSTED_HEAD_MISMATCH"
        ):
            self.check()

    def test_no_read_if_snapshot_mismatch(self):
        self.db.write_bytes(b"ALTERED")

        with patch(
            "checkpoint_memory.verified_memory"
        ) as reader:

            with self.assertRaises(ValueError):
                self.check()

            reader.assert_not_called()

    def test_human_review_required(self):
        result = self.check()

        self.assertTrue(result["human_review"])
        self.assertFalse(result["automatic_verdict"])


if __name__ == "__main__":
    unittest.main()
