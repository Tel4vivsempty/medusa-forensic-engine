import sys
import json
import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from medusa_pipeline import analizar
from audit_chain import hash_evento


class TestMedusaPipeline(unittest.TestCase):

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_python(self):
        archivo = self.root / "prueba.py"
        archivo.write_text("resultado = 25\n")

        r = analizar(archivo)

        self.assertEqual(
            r["schema"], "medusa.pipeline.v1"
        )
        self.assertEqual(
            r["rulepack"]["rulepack"],
            "MEDUSA-PY-001"
        )
        self.assertEqual(
            r["audit_chain"]["estado"],
            "NO_SOLICITADA"
        )

    def test_otro_formato(self):
        archivo = self.root / "prueba.txt"
        archivo.write_text("Documento sintetico")

        r = analizar(archivo)

        self.assertIsNone(r["rulepack"])
        self.assertEqual(
            r["evidence_gate"]["estado"],
            "TIPO_SIN_ADAPTADOR"
        )

    def test_parametros_incompletos(self):
        archivo = self.root / "prueba.py"
        archivo.write_text("x = 1\n")

        with self.assertRaises(ValueError):
            analizar(archivo, baseline="inexistente")

    def test_cadena_sintetica(self):
        archivo = self.root / "prueba.py"
        archivo.write_text("x = 1\n")

        baseline = self.root / "baseline.json"
        baseline.write_text('{"caso":"PRUEBA"}')

        eventos = self.root / "eventos"
        eventos.mkdir()

        evento = {
            "sequence": 1,
            "baseline_sha256": hashlib.sha256(
                baseline.read_bytes()
            ).hexdigest(),
            "previous_event_sha256": None,
            "results": []
        }
        evento["event_sha256"] = hash_evento(evento)

        (eventos / "000001.json").write_text(
            json.dumps(evento)
        )

        resultado = analizar(
            archivo,
            baseline=baseline,
            eventos=eventos
        )

        self.assertEqual(
            resultado["audit_chain"]["estado"],
            "CADENA_CONSISTENTE"
        )


if __name__ == "__main__":
    unittest.main()
