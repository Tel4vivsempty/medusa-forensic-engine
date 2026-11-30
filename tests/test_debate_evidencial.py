import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from debate import debatir
from jessa_interrogador import dialogar, registrar_respuesta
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
            r["estado"], "INDEPENDENCIA_NO_VERIFICADA"
        )
        self.assertIsNone(r["ganador"])
        self.assertEqual(r["accion"], "solicitar_corroboracion")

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
            self.assertEqual(dialogo["estado"], "VINCULO_NO_VERIFICADO")
            self.assertIsNone(dialogo["debate"])


    def test_confianzas_diminutas_no_demuestran_corrobacion(self):
        r = debatir([
            v("A", "si", .01, "X"),
            v("B", "si", .02, "Y")
        ])
        self.assertEqual(r["estado"], "INDEPENDENCIA_NO_VERIFICADA")
        self.assertEqual(r["calidad_respaldo"], "NO_CALIBRADA")
        self.assertFalse(r["habilita_veredicto"])

    def test_mismo_hash_fuente_dos_aliases(self):
        a = v("A", "si", .9, "Alias-A")
        b = v("B", "si", .8, "Alias-B")
        a["fuente_sha256"] = "a" * 64
        b["fuente_sha256"] = "a" * 64
        r = debatir([a, b])
        self.assertEqual(r["estado"], "CORROBORACION_INSUFICIENTE")
        self.assertAlmostEqual(r["penalizacion_dependencia"], .8)
        self.assertAlmostEqual(r["apoyo_ajustado"], .9)

    def test_fuente_mixta_no_duplica_apoyo(self):
        a = v("Motor-A", "si", .90, "documento-X")
        b = v("Motor-B", "si", .80, "documento-X")
        a["fuente_sha256"] = "a" * 64

        r = debatir([a, b])

        self.assertAlmostEqual(r["apoyo_ajustado"], .90)
        self.assertAlmostEqual(
            r["penalizacion_dependencia"], .80
        )
        self.assertEqual(
            r["estado"], "CORROBORACION_INSUFICIENTE"
        )

    def test_hashes_incompatibles_bloquean_apoyo(self):
        a = v("Motor-A", "si", .90, "documento-X")
        b = v("Motor-B", "si", .80, "documento-X")

        a["fuente_sha256"] = "a" * 64
        b["fuente_sha256"] = "b" * 64

        r = debatir([a, b])

        self.assertEqual(
            r["estado"], "CONFLICTO_IDENTIDAD_FUENTE"
        )
        self.assertEqual(r["apoyo_ajustado"], 0)
        self.assertAlmostEqual(
            r["penalizacion_origen_conflictivo"], 1.70
        )
        self.assertEqual(
            r["fuentes_en_disputa"][0]["tipo"],
            "HASHES_INCOMPATIBLES"
        )
        self.assertIsNone(r["ganador"])

    def test_jessa_identifica_hashes_distintos(self):
        a = v("A", "si", .9, "documento-X")
        b = v("B", "si", .8, "documento-X")

        a["fuente_sha256"] = "a" * 64
        b["fuente_sha256"] = "b" * 64

        resultado = dialogar([a, b])
        preguntas = resultado["preguntas"]

        self.assertEqual(
            resultado["debate"]["estado"],
            "CONFLICTO_IDENTIDAD_FUENTE"
        )

        self.assertTrue(any(
            p["destino"] == "medusa"
            and "SHA-256" in p["pregunta"]
            for p in preguntas
        ))

        self.assertTrue(any(
            p["destino"] == "usuario"
            and "version" in p["pregunta"]
            for p in preguntas
        ))

        self.assertFalse(any(
            "conclusiones opuestas" in p["pregunta"]
            for p in preguntas
        ))

    def test_jessa_conserva_pregunta_contradiccion(self):
        resultado = dialogar([
            v("A", "si", .9, "X"),
            v("B", "no", .8, "X")
        ])

        self.assertTrue(any(
            "conclusiones opuestas" in p["pregunta"]
            for p in resultado["preguntas"]
        ))

    def test_hash_fuente_invalido(self):
        a = v("A", "si", .9)
        a["fuente_sha256"] = "sin_hash"
        with self.assertRaises(ValueError):
            debatir([a])

    def test_pipeline_rechaza_hash_equivocado(self):
        with TemporaryDirectory() as carpeta:
            archivo = Path(carpeta) / "ejemplo.py"
            archivo.write_text("valor = 1\n")
            a = v("A", "si", .9, "X")
            a.update(expediente_id="CASO-1", sha256_objetivo="0" * 64)
            r = analizar(archivo, expediente_id="CASO-1", variantes=[a])
            self.assertEqual(r["dialogo_forense"]["estado"],
                             "VINCULO_NO_VERIFICADO")
            self.assertIn("OBJETIVO_NO_COINCIDE:0",
                          r["dialogo_forense"]["motivos"])

    def test_pipeline_rechaza_otro_expediente(self):
        import hashlib
        with TemporaryDirectory() as carpeta:
            archivo = Path(carpeta) / "ejemplo.py"
            archivo.write_text("valor = 1\n")
            a = v("A", "si", .9, "X")
            a.update(expediente_id="OTRO",
                     sha256_objetivo=hashlib.sha256(archivo.read_bytes()).hexdigest())
            r = analizar(archivo, expediente_id="CASO-1", variantes=[a])
            self.assertIn("EXPEDIENTE_DIFERENTE:0",
                          r["dialogo_forense"]["motivos"])

    def test_pipeline_vinculo_sintetico_correcto(self):
        import hashlib
        with TemporaryDirectory() as carpeta:
            archivo = Path(carpeta) / "ejemplo.py"
            archivo.write_text("valor = 1\n")
            sha = hashlib.sha256(archivo.read_bytes()).hexdigest()
            a = v("A", "si", .9, "X")
            b = v("B", "si", .8, "Y")
            for variante in (a, b):
                variante.update(expediente_id="CASO-1", sha256_objetivo=sha)
            r = analizar(archivo, expediente_id="CASO-1", variantes=[a, b])
            d = r["dialogo_forense"]
            self.assertEqual(d["vinculo"]["estado"],
                             "VINCULO_DECLARADO_COINCIDENTE")
            self.assertEqual(d["debate"]["estado"],
                             "INDEPENDENCIA_NO_VERIFICADA")

    def test_registrar_respuesta_no_es_prueba(self):
        original = dialogar([v("A", "si", .9, "X")])
        q = original["preguntas"][0]
        nuevo = registrar_respuesta(original, q["destino"],
                                   q["pregunta"], "Respuesta no corroborada")
        self.assertNotIn("respuestas", original)
        self.assertEqual(nuevo["respuestas"][0]["estado"],
                         "PENDIENTE_DE_CORROBORACION")
        self.assertEqual(nuevo["estado_respuestas"],
                         "REQUIERE_NUEVA_VERIFICACION")
        self.assertIsNone(nuevo["debate"]["ganador"])


if __name__ == "__main__":
    unittest.main()
