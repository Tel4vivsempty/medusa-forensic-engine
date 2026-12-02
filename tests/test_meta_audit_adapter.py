import sys
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from evidence_gate import inspeccionar
from meta_audit_adapter import clasificar_meta
from medusa_pipeline import analizar


class TestMetaAdapter(unittest.TestCase):

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        self.root = Path(self.tmp.name)
        self.path = self.root / "case.json"

        source = ROOT / (
            "modules/meta_audit/case_redacted.json"
        )

        self.path.write_bytes(source.read_bytes())

    def test_valid_case(self):
        result = clasificar_meta(
            self.path, inspeccionar(self.path)
        )
        self.assertEqual(
            result["integridad"], "HASH_COINCIDENTE"
        )
        self.assertTrue(result["revision_humana"])

    def test_hash_mismatch(self):
        evidence = inspeccionar(self.path)
        self.path.write_text("{}")
        with self.assertRaisesRegex(
            ValueError, "EVIDENCE_HASH_MISMATCH"
        ):
            clasificar_meta(self.path, evidence)

    def test_invalid_json(self):
        self.path.write_text("{invalid")
        with self.assertRaises(json.JSONDecodeError):
            clasificar_meta(
                self.path, inspeccionar(self.path)
            )

    def test_missing_file(self):
        self.path.unlink()
        with self.assertRaises(ValueError):
            clasificar_meta(self.path, {})

    def test_symlink_rejected(self):
        link = self.root / "link.json"
        link.symlink_to(self.path)
        with self.assertRaises(ValueError):
            clasificar_meta(link, inspeccionar(link))

    def test_wrong_extension(self):
        path = self.root / "case.txt"
        path.write_bytes(self.path.read_bytes())
        with self.assertRaises(ValueError):
            clasificar_meta(path, inspeccionar(path))

    def test_pipeline_integration(self):
        result = analizar(self.path, meta=True)
        self.assertEqual(
            result["evidence_gate"]["sha256"],
            result["meta_audit"]["sha256_objetivo"]
        )
        self.assertEqual(
            result["veredicto"], "no_automatico"
        )


if __name__ == "__main__":
    unittest.main()
