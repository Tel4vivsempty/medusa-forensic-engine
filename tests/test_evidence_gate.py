import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "engine")
)
from evidence_gate import inspeccionar


class TestEvidenceGate(unittest.TestCase):

    def revisar(self, contenido, nombre="test.py"):
        with TemporaryDirectory() as d:
            ruta = Path(d) / nombre
            ruta.write_text(contenido, encoding="utf-8")
            return inspeccionar(ruta)

    def reglas(self, resultado):
        return {h["regla"] for h in resultado["hallazgos"]}

    def test_ruso(self):
        r = self.revisar("# Проверка\nx = 1\n")
        self.assertEqual(self.reglas(r), set())

    def test_chino(self):
        r = self.revisar("# 文件验证\nx = 1\n")
        self.assertEqual(self.reglas(r), set())

    def test_homoglyph(self):
        r = self.revisar("pаgo = 100\n")
        self.assertIn("PY-MIXED-001", self.reglas(r))

    def test_eval(self):
        r = self.revisar('eval("2+2")\n')
        self.assertIn("PY-SINK-001", self.reglas(r))

    def test_bidi(self):
        r = self.revisar("# \u202e\nx = 1\n")
        self.assertIn("UNICODE-BIDI-001", self.reglas(r))

    def test_sintaxis_invalida(self):
        r = self.revisar("def funcion(:\n")
        self.assertIn("PY-PARSE-001", self.reglas(r))

    def test_archivo_ausente(self):
        with TemporaryDirectory() as d:
            r = inspeccionar(Path(d) / "ausente.py")
        self.assertIn("FILE-MISSING", self.reglas(r))


if __name__ == "__main__":
    unittest.main()
