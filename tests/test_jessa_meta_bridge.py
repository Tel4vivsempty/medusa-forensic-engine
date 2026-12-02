import sys
import json
import hashlib
import sqlite3
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from medusa_pipeline import analizar
from meta_audit_store import registrar
from jessa_meta_bridge import consultar


class TestJessaBridge(unittest.TestCase):

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "test.sqlite3"

        case = ROOT / "modules/meta_audit/case_redacted.json"

        registrar(self.db, analizar(case, meta=True))

    def mutate(self, sql, params=()):
        with closing(sqlite3.connect(self.db)) as con:
            with con:
                con.execute(sql, params)

    def rewrite_payload(self, key, value):
        with closing(sqlite3.connect(self.db)) as con:
            payload = con.execute(
                "SELECT payload FROM meta_audits"
            ).fetchone()[0]

        data = json.loads(payload)
        data[key] = value

        payload = json.dumps(
            data, sort_keys=True, separators=(",", ":")
        )

        rid = hashlib.sha256(payload.encode()).hexdigest()

        self.mutate(
            "UPDATE meta_audits SET payload=?, record_id=?",
            (payload, rid)
        )

    def test_read_only(self):
        before = self.db.read_bytes()
        result = consultar(self.db)

        self.assertEqual(result["records"], 1)
        self.assertEqual(result["mode"], "READ_ONLY")
        self.assertFalse(result["automatic_verdict"])
        self.assertEqual(before, self.db.read_bytes())

    def test_missing_database(self):
        with self.assertRaises(ValueError):
            consultar(self.root / "missing.db")

    def test_symlink(self):
        link = self.root / "link.db"
        link.symlink_to(self.db)

        with self.assertRaises(ValueError):
            consultar(link)

    def test_payload_tampering(self):
        self.mutate(
            "UPDATE meta_audits SET payload='{}'"
        )

        with self.assertRaisesRegex(
            ValueError, "RECORD_HASH_MISMATCH"
        ):
            consultar(self.db)

    def test_input_hash_mismatch(self):
        self.mutate(
            "UPDATE meta_audits SET input_sha256=?",
            ("0"*64,)
        )

        with self.assertRaisesRegex(
            ValueError, "INPUT_HASH_MISMATCH"
        ):
            consultar(self.db)

    def test_state_mismatch(self):
        self.mutate(
            "UPDATE meta_audits SET state='UNKNOWN'"
        )

        with self.assertRaisesRegex(
            ValueError, "STATE_MISMATCH"
        ):
            consultar(self.db)

    def test_automatic_verdict_rehashed(self):
        self.rewrite_payload("decision", "AUTOMATIC")

        with self.assertRaisesRegex(
            ValueError, "HUMAN_REVIEW_REQUIRED"
        ):
            consultar(self.db)

    def test_invalid_code_rehashed(self):
        self.rewrite_payload("internal_code", "INVALID")

        with self.assertRaisesRegex(
            ValueError, "CODE_STATE_MISMATCH"
        ):
            consultar(self.db)


if __name__ == "__main__":
    unittest.main()
