import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from rulepack_loader import cargar_paquete, evaluar

PACK = ROOT / "rules/packs/script_python.json"


class TestRulepackLoader(unittest.TestCase):

    def test_paquete_valido(self):
        paquete = cargar_paquete(PACK)
        self.assertEqual(paquete["id"], "MEDUSA-PY-001")

    def test_ejecucion_prohibida(self):
        with TemporaryDirectory() as d:
            p = Path(d) / "reglas.json"
            datos = json.loads(PACK.read_text())
            datos["execution_allowed"] = True
            p.write_text(json.dumps(datos))
            with self.assertRaises(ValueError):
                cargar_paquete(p)

    def test_regla_desconocida(self):
        with TemporaryDirectory() as d:
            p = Path(d) / "reglas.json"
            datos = json.loads(PACK.read_text())
            datos["checks"][0]["type"] = "unknown"
            p.write_text(json.dumps(datos))
            with self.assertRaises(ValueError):
                cargar_paquete(p)

    def test_identificador_duplicado(self):
        with TemporaryDirectory() as d:
            p = Path(d) / "reglas.json"
            datos = json.loads(PACK.read_text())
            datos["checks"][1]["id"] = datos["checks"][0]["id"]
            p.write_text(json.dumps(datos))
            with self.assertRaises(ValueError):
                cargar_paquete(p)

    def test_sintaxis_invalida(self):
        with TemporaryDirectory() as d:
            archivo = Path(d) / "error.py"
            archivo.write_text("def funcion(:\n")
            resultado = evaluar(archivo, PACK)
            estados = {
                r["check"]: r["estado"]
                for r in resultado["evaluaciones"]
            }
            self.assertEqual(estados["ast_parse"], "error")

    def test_archivo_ausente(self):
        with TemporaryDirectory() as d:
            resultado = evaluar(Path(d) / "ausente.py", PACK)
            estados = {
                r["check"]: r["estado"]
                for r in resultado["evaluaciones"]
            }
            self.assertEqual(estados["sha256"], "no_evaluado")


if __name__ == "__main__":
    unittest.main()
