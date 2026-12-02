import sys
import sqlite3
import subprocess
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from medusa_pipeline import analizar
from meta_audit_store import registrar
from crypto_trust import fingerprint
from jessa_verified_memory import verified_memory


class TestVerifiedMemory(unittest.TestCase):

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)

        self.root = Path(tmp.name)
        self.db = self.root / "memory.sqlite3"
        self.sig = self.root / "memory.sig"

        case = ROOT / "modules/meta_audit/case_redacted.json"

        registrar(self.db, analizar(case, meta=True))

        self.private, self.public = self.create_key("test")
        self.trusted = fingerprint(self.public)

        self.sign()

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

    def sign(self):
        self.openssl(
            "pkeyutl", "-sign", "-rawin",
            "-inkey", self.private,
            "-in", self.db,
            "-out", self.sig
        )

    def check(self):
        return verified_memory(
            self.db, self.sig,
            self.public, self.trusted
        )

    def test_valid_memory(self):
        before = self.db.read_bytes()
        r = self.check()

        self.assertTrue(
            r["cryptographic_trust"]["signature_valid"]
        )

        self.assertEqual(r["memory"]["records"], 1)
        self.assertEqual(before, self.db.read_bytes())

    def test_modified_database(self):
        data = bytearray(self.db.read_bytes())
        data[-1] ^= 1
        self.db.write_bytes(data)

        with self.assertRaisesRegex(
            ValueError, "INVALID_MEMORY_SIGNATURE"
        ):
            self.check()

    def test_modified_signature(self):
        data = bytearray(self.sig.read_bytes())
        data[0] ^= 1
        self.sig.write_bytes(data)

        with self.assertRaisesRegex(
            ValueError, "INVALID_MEMORY_SIGNATURE"
        ):
            self.check()

    def test_substituted_public_key(self):
        _, other = self.create_key("other")

        with self.assertRaisesRegex(
            ValueError, "UNTRUSTED_PUBLIC_KEY"
        ):
            verified_memory(
                self.db, self.sig,
                other, self.trusted
            )

    def test_no_read_before_verification(self):
        data = bytearray(self.sig.read_bytes())
        data[0] ^= 1
        self.sig.write_bytes(data)

        with patch(
            "jessa_verified_memory.consultar"
        ) as reader:
            with self.assertRaises(ValueError):
                self.check()

            reader.assert_not_called()

    def test_snapshot_limit(self):
        with patch(
            "jessa_verified_memory.MAX_SNAPSHOT", 16
        ):
            with self.assertRaisesRegex(
                ValueError, "SNAPSHOT_LIMIT_EXCEEDED"
            ):
                self.check()

    def test_signed_but_inconsistent_record(self):
        with closing(sqlite3.connect(self.db)) as con:
            with con:
                con.execute(
                    "UPDATE meta_audits SET payload='{}'"
                )

        self.sign()

        with self.assertRaisesRegex(
            ValueError, "RECORD_HASH_MISMATCH"
        ):
            self.check()

    def test_human_review_required(self):
        r = self.check()

        self.assertFalse(r["automatic_verdict"])
        self.assertTrue(r["human_review"])


if __name__ == "__main__":
    unittest.main()
