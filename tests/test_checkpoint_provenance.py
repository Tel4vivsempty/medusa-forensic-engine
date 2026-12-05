import hashlib
import shutil
import unittest

from unittest.mock import patch

import test_checkpoint_memory as fixture

from checkpoint_provenance import consultar_procedencia


class TestCheckpointProvenance(unittest.TestCase):

    setUp = fixture.TestCheckpointMemory.setUp
    openssl = fixture.TestCheckpointMemory.openssl
    sign = fixture.TestCheckpointMemory.sign

    def check(self, evidence_map):
        return consultar_procedencia(
            self.baseline,
            self.events,
            self.db,
            self.sig,
            self.public,
            self.trusted,
            self.head,
            evidence_map
        )

    def evidence(self):
        path = self.root / "evidence.json"

        shutil.copyfile(
            fixture.ROOT /
            "modules/meta_audit/case_redacted.json",
            path
        )

        digest = hashlib.sha256(
            path.read_bytes()
        ).hexdigest()

        return digest, path

    def test_valid_signed_provenance(self):
        digest, path = self.evidence()
        result = self.check({digest: path})

        self.assertEqual(
            result["records_verified"], 1
        )

        self.assertEqual(
            result["records"][0]["provenance"],
            "DERIVATION_MATCH"
        )

        self.assertFalse(result["automatic_verdict"])

    def test_missing_evidence(self):
        with self.assertRaisesRegex(
            ValueError,
            "PROVENANCE_NOT_ESTABLISHED"
        ):
            self.check({})

    def test_altered_evidence(self):
        digest, path = self.evidence()

        with path.open("ab") as f:
            f.write(b" ")

        with self.assertRaisesRegex(
            ValueError,
            "EVIDENCE_HASH_MISMATCH"
        ):
            self.check({digest: path})

    def test_checkpoint_before_provenance(self):
        digest, path = self.evidence()
        self.head = "0" * 64

        with patch(
            "checkpoint_provenance.verificar_procedencia"
        ) as verifier:

            with self.assertRaisesRegex(
                ValueError,
                "TRUSTED_HEAD_MISMATCH"
            ):
                self.check({digest: path})

            verifier.assert_not_called()


if __name__ == "__main__":
    unittest.main()
