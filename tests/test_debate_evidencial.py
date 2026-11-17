import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from debate import debatir
from jessa_interrogador import dialogar
from medusa_pipeline import analizar


def v(nombre, postura, confianza, fuente="X", claim="C"):
    return {
        "nombre": nombre,
        "veredicto": postura,
        "confianza": confianza,
        "fuente_raiz": fuente,
        "claim_id": claim,
        "evidencia": {"origen": fuente}
    }


class TestDebateEvidencial(unittest.TestCase):

    def test_penalizacion_dependencia(self):
        r = debatir([
            v("A", "si", .92),
            v("B", "si", .85),
            v("C", "no", .61, "Y")
        ])
        self.assertAlmostEqual(
            r["penalizacion_dependencia"], .85
        )
        self.assertAlmostEqual(
            r["apoyo_ajustado"], 1.53
        )
        self.assertEqual(
            r["estado"], "CONTRAEVIDENCIA_PENDIENTE"
        )

    def test_procedencia_incompleta(self):
        r = debatir([
            v("A", "si", .9, None),
            v("B", "si", .8, "X")
        ])
        self.assertEqual(
            r["estado"], "PROCEDENCIA_INCOMPLETA"
        )
        self.assertAlmostEqual(
            r["apoyo_ajustado"], .8
        )

    def test_conflicto_misma_fuente(self):
        r = debatir([
            v("A", "si", .9),
            v("B", "no", .8)
        ])
        self.assertEqual(
            r["estado"], "DISCREPANCIA_DE_ORIGEN"
        )
        self.assertEqual(r["apoyo_ajustado"], 0)

    def test_apoyo_revisable(self):
        r = debatir([
            v("A", "si", .9, "X"),
            v("B", "si", .8, "Y")
        ])
        self.assertEqual(
            r["estado"], "APOYO_CONVERGENTE_REVISABLE"
        )
        self.assertIsNone(r["ganador"])
        self.assertEqual(r["accion"], "revision_humana")

    def test_no_mezcla_afirmaciones(self):
        with self.assertRaises(ValueError):
            debatir([
                v("A", "si", .9, claim="1"),
                v("B", "si", .8, claim="2")
            ])

    def test_confianzas_invalidas(self):
        for valor in (True, -1, 1.1, float("nan")):
            with self.subTest(valor=valor):
                with self.assertRaises(ValueError):
                    debatir([v("A", "si", valor)])

    def test_lista_vacia(self):
        with self.assertRaises(ValueError):
            debatir([])

    def test_interrogacion_bidireccional(self):
        r = dialogar([
            v("A", "si", .9, "X"),
            v("B", "no", .8, "Y")
        ])
        destinos = {
            q["destino"] for q in r["preguntas"]
        }
        self.assertEqual(
            destinos, {"usuario", "medusa"}
        )

    def test_no_modifica_original(self):
        originales = [v("A", "si", .9)]
        copia = str(originales)
        debatir(originales)
        self.assertEqual(str(originales), copia)

    def test_compatibilidad_previa(self):
        anterior = v("A", "si", .9)
        anterior.pop("claim_id")
        anterior.pop("fuente_raiz")
        r = debatir([anterior])
        self.assertEqual(
            r["estado"], "CRITERIO_INCOMPLETO"
        )
        self.assertNotEqual(r["accion"], "ejecutar")

    def test_integracion_pipeline(self):
        with TemporaryDirectory() as carpeta:
            archivo = Path(carpeta) / "ejemplo.py"
            archivo.write_text("valor = 1\n")

            r = analizar(
                archivo,
                variantes=[
                    v("A", "si", .9, "X"),
                    v("B", "si", .8, "Y")
                ]
            )

            dialogo = r["dialogo_forense"]
            self.assertTrue(dialogo["revision_humana"])
            self.assertEqual(
                dialogo["debate"]["accion"],
                "revision_humana"
            )


if __name__ == "__main__":
    unittest.main()
