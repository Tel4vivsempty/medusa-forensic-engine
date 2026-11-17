import unittest
import sys
import json
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))

from academic_audit import analizar, tokens


TEXTO = (
    "El sistema institucional presenta mecanismos de "
    "organizacion politica y administrativa que permiten "
    "estudiar la distribucion historica del poder y las "
    "relaciones entre diferentes autoridades del Estado."
)


class TestAcademicAudit(unittest.TestCase):

    def test_normalizacion(self):
        self.assertEqual(
            tokens("Acción Política"),
            ["accion", "politica"]
        )

    def test_coincidencia(self):
        with TemporaryDirectory() as d:
            a = Path(d) / "a.txt"
            b = Path(d) / "b.txt"

            a.write_text(TEXTO, encoding="utf-8")
            b.write_text(
                TEXTO + "\n\nAnexo adicional.",
                encoding="utf-8"
            )

            resultado = analizar(a, b)
            self.assertEqual(
                len(resultado["coincidencias"]), 1
            )

            self.assertEqual(
                resultado["veredicto"],
                "no_automatico"
            )

            self.assertNotIn(
                TEXTO,
                json.dumps(resultado)
            )

    def test_archivos_identicos(self):
        with TemporaryDirectory() as d:
            a = Path(d) / "a.txt"
            b = Path(d) / "b.txt"

            a.write_text(TEXTO, encoding="utf-8")
            b.write_text(TEXTO, encoding="utf-8")

            with self.assertRaises(ValueError):
                analizar(a, b)

    def test_texto_insuficiente(self):
        with TemporaryDirectory() as d:
            a = Path(d) / "a.txt"
            b = Path(d) / "b.txt"

            a.write_text(TEXTO, encoding="utf-8")
            b.write_text("Texto corto.", encoding="utf-8")

            resultado = analizar(a, b)
            self.assertEqual(
                len(resultado["coincidencias"]), 0
            )


if __name__ == "__main__":
    unittest.main()
