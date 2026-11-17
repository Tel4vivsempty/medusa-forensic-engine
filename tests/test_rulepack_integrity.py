import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from rulepack_loader import evaluar

PACK = ROOT / "rules/packs/script_python.json"
TARGET = ROOT / "engine/academic_audit.py"


class TestRulepackIntegrity(unittest.TestCase):

    def test_cambio_sin_nueva_version(self):
        original = evaluar(TARGET, PACK)
        bytes_originales = PACK.read_bytes()

        with TemporaryDirectory() as tmp:
            copia = Path(tmp) / "reglas.json"
            datos = json.loads(
                bytes_originales.decode("utf-8")
            )

            datos["checks"][2]["severity"] = "info"
            copia.write_text(
                json.dumps(datos, ensure_ascii=False),
                encoding="utf-8"
            )

            modificado = evaluar(TARGET, copia)

            self.assertEqual(
                original["version"],
                modificado["version"]
            )
            self.assertNotEqual(
                original["rulepack_sha256"],
                modificado["rulepack_sha256"]
            )

        self.assertEqual(
            PACK.read_bytes(),
            bytes_originales
        )


if __name__ == "__main__":
    unittest.main()
