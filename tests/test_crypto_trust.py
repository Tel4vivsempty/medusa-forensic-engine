import sys
import subprocess
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

from crypto_trust import verify, fingerprint


class TestCryptoTrust(unittest.TestCase):

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)

        self.root = Path(tmp.name)
        self.document = self.root / "manifest.json"
        self.signature = self.root / "manifest.sig"

        self.private, self.public = self.create_key("test")

        self.document.write_text(
            '{"case":"SYNTHETIC-001"}\n'
        )

        self.run_openssl(
            "pkeyutl", "-sign", "-rawin",
            "-inkey", self.private,
            "-in", self.document,
            "-out", self.signature
        )

        self.trusted = fingerprint(self.public)

    def run_openssl(self, *args):
        subprocess.run(
            ["openssl", *map(str, args)],
            check=True,
            capture_output=True
        )

    def create_key(self, name):
        private = self.root / (name + ".pem")
        public = self.root / (name + ".pub")

        self.run_openssl(
            "genpkey", "-algorithm", "ED25519",
            "-out", private
        )

        self.run_openssl(
            "pkey", "-in", private,
            "-pubout", "-out", public
        )

        return private, public

    def check(self):
        return verify(
            self.document,
            self.signature,
            self.public,
            self.trusted
        )

    def test_valid_signature(self):
        self.assertTrue(
            self.check()["signature_valid"]
        )

    def test_modified_document(self):
        self.document.write_text("ALTERED")
        self.assertFalse(
            self.check()["signature_valid"]
        )

    def test_modified_signature(self):
        sig = bytearray(self.signature.read_bytes())
        sig[0] ^= 1
        self.signature.write_bytes(sig)

        self.assertFalse(
            self.check()["signature_valid"]
        )

    def test_wrong_public_key(self):
        _, other = self.create_key("other")

        with self.assertRaisesRegex(
            ValueError, "UNTRUSTED_PUBLIC_KEY"
        ):
            verify(
                self.document,
                self.signature,
                other,
                self.trusted
            )

    def test_invalid_signature_length(self):
        self.signature.write_bytes(b"invalid")

        with self.assertRaisesRegex(
            ValueError, "INVALID_SIGNATURE_LENGTH"
        ):
            self.check()

    def test_no_automatic_attribution(self):
        r = self.check()

        self.assertEqual(
            r["source_authenticity"],
            "NOT_ESTABLISHED"
        )

        self.assertEqual(
            r["decision"], "HUMAN_REVIEW"
        )


if __name__ == "__main__":
    unittest.main()
