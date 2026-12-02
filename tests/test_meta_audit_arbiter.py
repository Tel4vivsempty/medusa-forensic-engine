import sys
import json
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from meta_audit_arbiter import arbitrar

CASE = ROOT / "modules/meta_audit/case_redacted.json"


class TestMetaArbiter(unittest.TestCase):

    def test_no_automatic_verdict(self):
        r = arbitrar(CASE)
        self.assertFalse(r["automatic_verdict"])
        self.assertEqual(r["decision"], "HUMAN_REVIEW")

    def test_single_source(self):
        r = arbitrar(CASE)
        debate = r["dialogo"]["debate"]

        self.assertEqual(
            debate["estado"],
            "CORROBORACION_INSUFICIENTE"
        )

        self.assertIsNone(debate["ganador"])

    def test_no_attribution(self):
        r = arbitrar(CASE)

        self.assertEqual(
            r["attribution"], "NOT_ESTABLISHED"
        )

        self.assertEqual(
            r["disablement_cause"], "UNKNOWN"
        )

    def test_unknown_state(self):
        data = json.loads(CASE.read_text())
        data["observations"]["disabled_notice_visible"] = False

        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "case.json"
            path.write_text(json.dumps(data))

            r = arbitrar(path)

            self.assertEqual(r["reported_state"], "UNKNOWN")
            self.assertIsNone(r["dialogo"])


if __name__ == "__main__":
    unittest.main()
