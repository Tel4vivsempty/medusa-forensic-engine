import hashlib
import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from audit_chain import verificar_cadena, hash_evento


class TestAuditChain(unittest.TestCase):

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        root = Path(self.tmp.name)
        self.baseline = root / "baseline.json"
        self.events = root / "events"
        self.events.mkdir()

        self.baseline.write_text(
            '{"caso":"SINTETICO-001"}',
            encoding="utf-8"
        )

        base_hash = hashlib.sha256(
            self.baseline.read_bytes()
        ).hexdigest()

        evento = {
            "schema": "medusa.audit.event.v1",
            "sequence": 1,
            "baseline_sha256": base_hash,
            "previous_event_sha256": None,
            "results": [
                {
                    "id": "TEST-001",
                    "status": "INTEGRIDAD_COINCIDE"
                }
            ]
        }

        evento["event_sha256"] = hash_evento(evento)

        self.evento = self.events / "000001.json"
        self.evento.write_text(
            json.dumps(evento),
            encoding="utf-8"
        )

    def test_cadena_valida(self):
        r = verificar_cadena(
            self.baseline, self.events
        )
        self.assertEqual(r["eventos_verificados"], 1)

    def test_evento_alterado(self):
        data = json.loads(self.evento.read_text())
        data["results"][0]["status"] = "ALTERADO"
        self.evento.write_text(json.dumps(data))

        with self.assertRaises(ValueError):
            verificar_cadena(
                self.baseline, self.events
            )

    def test_manifiesto_alterado(self):
        with self.baseline.open("ab") as f:
            f.write(b"\n")

        with self.assertRaises(ValueError):
            verificar_cadena(
                self.baseline, self.events
            )

    def test_evento_eliminado(self):
        self.evento.unlink()

        with self.assertRaises(ValueError):
            verificar_cadena(
                self.baseline, self.events
            )


if __name__ == "__main__":
    unittest.main()
