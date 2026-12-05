import sys
import json
import hashlib
import shutil
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from medusa_pipeline import analizar
from meta_audit_store import registrar
from jessa_meta_bridge import consultar
from evidence_provenance import verificar_procedencia


class TestEvidenceProvenance(unittest.TestCase):

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)

        self.root = Path(tmp.name)
        self.evidence = self.root / "case.json"
        self.db = self.root / "test.sqlite3"

        shutil.copyfile(
            ROOT / "modules/meta_audit/case_redacted.json",
            self.evidence
        )

        registrar(
            self.db,
            analizar(self.evidence, meta=True)
        )

        self.record = consultar(self.db)["memory"][0]

    def check(self):
        return verificar_procedencia(
            self.evidence, self.record
        )

    def test_valid_provenance(self):
        result = self.check()
        self.assertEqual(
            result["provenance"], "DERIVATION_MATCH"
        )
        self.assertFalse(result["automatic_verdict"])

    def test_modified_evidence(self):
        with self.evidence.open("ab") as f:
            f.write(b" ")

        with self.assertRaisesRegex(
            ValueError, "EVIDENCE_HASH_MISMATCH"
        ):
            self.check()

    def test_missing_evidence(self):
        self.evidence.unlink()

        with self.assertRaisesRegex(
            ValueError, "PROVENANCE_NOT_ESTABLISHED"
        ):
            self.check()

    def test_fabricated_record(self):
        data = self.record["classification"]

        if data["state"] == "DISABLED":
            data["state"] = "UNKNOWN"
            data["internal_code"] = "META-STATE-UNKNOWN"
        else:
            data["state"] = "DISABLED"
            data["internal_code"] = "META-ACCOUNT-DISABLED-001"

        payload = json.dumps(
            data, sort_keys=True, separators=(",", ":")
        )

        self.record["record_id"] = hashlib.sha256(
            payload.encode()
        ).hexdigest()

        with self.assertRaisesRegex(
            ValueError, "RECORD_PROVENANCE_REJECTED"
        ):
            self.check()

    def test_reproducible_derivation(self):
        before = self.evidence.read_bytes()
        self.assertEqual(self.check(), self.check())
        self.assertEqual(before, self.evidence.read_bytes())


if __name__ == "__main__":
    unittest.main()
