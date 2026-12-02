import sys
import sqlite3
import unittest

from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from medusa_pipeline import analizar
from meta_audit_store import registrar


class TestMetaStore(unittest.TestCase):

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)

        self.db = Path(tmp.name) / "test.db"

        case = ROOT / (
            "modules/meta_audit/case_redacted.json"
        )

        self.result = analizar(case, meta=True)

    def test_insert(self):
        r = registrar(self.db, self.result)
        self.assertTrue(r["inserted"])

    def test_duplicate(self):
        a = registrar(self.db, self.result)
        b = registrar(self.db, self.result)

        self.assertEqual(
            a["record_id"], b["record_id"]
        )
        self.assertFalse(b["inserted"])

    def test_hash_mismatch(self):
        self.result["evidence_gate"]["sha256"] = "0"*64

        with self.assertRaises(ValueError):
            registrar(self.db, self.result)

    def test_human_review(self):
        self.result["meta_audit"][
            "clasificacion"
        ]["decision"] = "AUTOMATIC"

        with self.assertRaises(ValueError):
            registrar(self.db, self.result)

    def test_persistence_and_privacy(self):
        registrar(self.db, self.result)

        with closing(sqlite3.connect(self.db)) as con:
            count, payload = con.execute(
                "SELECT COUNT(*), MIN(payload) "
                "FROM meta_audits"
            ).fetchone()

        self.assertEqual(count, 1)
        self.assertNotIn(str(ROOT), payload)
        self.assertIn("HUMAN_REVIEW", payload)


if __name__ == "__main__":
    unittest.main()
