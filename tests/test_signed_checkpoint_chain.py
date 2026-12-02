import sys
import json
import hashlib
import subprocess
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from audit_chain import hash_evento
from crypto_trust import fingerprint
from signed_checkpoint_chain import verify_chain


class TestSignedCheckpointChain(unittest.TestCase):

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)

        self.root = Path(tmp.name)
        self.events = self.root / "events"
        self.events.mkdir()

        self.baseline = self.root / "baseline.json"
        self.baseline.write_text('{"synthetic":true}')

        self.private, self.public = self.create_key("test")
        self.trusted = fingerprint(self.public)

        baseline_hash = hashlib.sha256(
            self.baseline.read_bytes()
        ).hexdigest()

        previous = None
        self.heads = []

        for n in range(1, 4):

            event = {
                "schema": "medusa.checkpoint.v1",
                "sequence": n,
                "baseline_sha256": baseline_hash,
                "previous_event_sha256": previous,
                "snapshot_sha256": hashlib.sha256(
                    f"snapshot-{n}".encode()
                ).hexdigest()
            }

            event["event_sha256"] = hash_evento(event)

            path = self.events / f"{n:06d}.json"
            path.write_text(json.dumps(event))

            self.sign(path)

            previous = event["event_sha256"]
            self.heads.append(previous)

        self.head = previous

    def openssl(self, *args):
        subprocess.run(
            ["openssl", *map(str, args)],
            check=True,
            capture_output=True
        )

    def create_key(self, name):
        private = self.root / (name + ".pem")
        public = self.root / (name + ".pub")

        self.openssl(
            "genpkey", "-algorithm", "ED25519",
            "-out", private
        )

        self.openssl(
            "pkey", "-in", private,
            "-pubout", "-out", public
        )

        return private, public

    def sign(self, path):
        self.openssl(
            "pkeyutl", "-sign", "-rawin",
            "-inkey", self.private,
            "-in", path,
            "-out", path.with_suffix(".sig")
        )

    def check(self):
        return verify_chain(
            self.baseline,
            self.events,
            self.public,
            self.trusted,
            self.head
        )

    def remove_event(self, n):
        path = self.events / f"{n:06d}.json"
        path.unlink()
        path.with_suffix(".sig").unlink()

    def test_valid_chain(self):
        result = self.check()

        self.assertEqual(result["checkpoints"], 3)
        self.assertTrue(result["signatures_valid"])
        self.assertEqual(
            result["rollback_control"],
            "EXPECTED_HEAD_MATCH"
        )
        self.assertFalse(result["automatic_verdict"])

    def test_rollback(self):
        self.remove_event(3)

        with self.assertRaisesRegex(
            ValueError, "TRUSTED_HEAD_MISMATCH"
        ):
            self.check()

    def test_missing_middle_event(self):
        self.remove_event(2)

        with self.assertRaises(ValueError):
            self.check()

    def test_rehashed_event(self):
        path = self.events / "000003.json"

        data = json.loads(path.read_text())
        data["snapshot_sha256"] = "a" * 64
        data["event_sha256"] = hash_evento(data)

        path.write_text(json.dumps(data))

        with self.assertRaisesRegex(
            ValueError, "INVALID_EVENT_SIGNATURE"
        ):
            self.check()

    def test_wrong_key(self):
        _, self.public = self.create_key("other")

        with self.assertRaisesRegex(
            ValueError, "UNTRUSTED_PUBLIC_KEY"
        ):
            self.check()

    def test_changed_baseline(self):
        self.baseline.write_text("ALTERED")

        with self.assertRaises(ValueError):
            self.check()

    def test_invalid_signed_schema(self):
        path = self.events / "000003.json"

        data = json.loads(path.read_text())
        data["schema"] = "invalid"
        data["event_sha256"] = hash_evento(data)

        path.write_text(json.dumps(data))
        self.sign(path)

        with self.assertRaisesRegex(
            ValueError, "INVALID_EVENT_SCHEMA"
        ):
            self.check()

    def test_missing_signature(self):
        (self.events / "000003.sig").unlink()

        with self.assertRaises(ValueError):
            self.check()


if __name__ == "__main__":
    unittest.main()
