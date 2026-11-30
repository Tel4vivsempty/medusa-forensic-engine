import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

import medusa_note


class TestMedusaNote(unittest.TestCase):

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.nota = Path(self.tmp.name) / "nota.json"
        self.nota.write_bytes(medusa_note.NOTE.read_bytes())

    def cargar(self):
        with patch.object(medusa_note, "NOTE", self.nota):
            return medusa_note.cargar_nota()

    def test_memoria_valida(self):
        nota = self.cargar()
        self.assertEqual(nota["version"], "0.2.0")
        self.assertFalse(
            nota["data_policy"]["automatic_verdict"]
        )

    def test_esquema_desconocido(self):
        datos = json.loads(self.nota.read_text())
        datos["schema"] = "desconocido"
        self.nota.write_text(json.dumps(datos))

        with self.assertRaises(ValueError):
            self.cargar()

    def test_veredicto_automatico_prohibido(self):
        datos = json.loads(self.nota.read_text())
        datos["data_policy"]["automatic_verdict"] = True
        self.nota.write_text(json.dumps(datos))

        with self.assertRaises(ValueError):
            self.cargar()

    def test_nota_demasiado_grande(self):
        self.nota.write_bytes(b"x" * 32769)

        with self.assertRaises(ValueError):
            self.cargar()


if __name__ == "__main__":
    unittest.main()
