import json
import hashlib
import unittest

import test_checkpoint_memory as fixture

from trust_anchor import consultar_anclada
from crypto_trust import fingerprint
from audit_chain import hash_evento


class TestTrustAnchor(unittest.TestCase):

    openssl = fixture.TestCheckpointMemory.openssl
    sign = fixture.TestCheckpointMemory.sign

    def setUp(self):
        fixture.TestCheckpointMemory.setUp(self)

        self.anchor_private = self.root / "anchor.pem"
        self.anchor_public = self.root / "anchor.pub"
        self.anchor = self.root / "anchor.json"
        self.anchor_sig = self.root / "anchor.sig"

        self.openssl(
            "genpkey", "-algorithm", "ED25519",
            "-out", self.anchor_private
        )

        self.openssl(
            "pkey", "-in", self.anchor_private,
            "-pubout", "-out", self.anchor_public
        )

        self.anchor_trusted = fingerprint(
            self.anchor_public
        )

        self.evidence = (
            fixture.ROOT /
            "modules/meta_audit/case_redacted.json"
        )

        digest = hashlib.sha256(
            self.evidence.read_bytes()
        ).hexdigest()

        self.evidence_map = {
            digest: self.evidence
        }

        self.pin = self.issue_anchor(self.head)

    def issue_anchor(self, head):
        data = {
            "schema": "medusa.anchor.v1",
            "scope": "SYNTHETIC-001",
            "head_sha256": head,
            "checkpoint_key_sha256": self.trusted
        }

        self.anchor.write_text(
            json.dumps(data, sort_keys=True)
        )

        self.openssl(
            "pkeyutl", "-sign", "-rawin",
            "-inkey", self.anchor_private,
            "-in", self.anchor,
            "-out", self.anchor_sig
        )

        return hashlib.sha256(
            self.anchor.read_bytes()
        ).hexdigest()

    def advance(self):
        event = json.loads(
            (self.events / "000001.json").read_text()
        )

        event["sequence"] = 2
        event["previous_event_sha256"] = self.head
        event["event_sha256"] = hash_evento(event)

        path = self.events / "000002.json"
        path.write_text(json.dumps(event))
        self.sign(path, path.with_suffix(".sig"))

        self.head = event["event_sha256"]
        self.pin = self.issue_anchor(self.head)

    def check(self):
        return consultar_anclada(
            self.baseline, self.events, self.db,
            self.sig, self.public, self.trusted,
            self.evidence_map,
            self.anchor, self.anchor_sig,
            self.anchor_public,
            self.anchor_trusted, self.pin,
            "SYNTHETIC-001"
        )

    def test_valid_anchor(self):
        result = self.check()

        self.assertEqual(
            result["anchor_signature"], "VERIFIED"
        )
        self.assertTrue(result["anchor_key_separation"])
        self.assertEqual(result["records_verified"], 1)
        self.assertFalse(result["automatic_verdict"])

    def test_old_signed_anchor(self):
        old_head = self.head

        self.advance()
        self.issue_anchor(old_head)

        with self.assertRaisesRegex(
            ValueError, "UNTRUSTED_ANCHOR"
        ):
            self.check()

    def test_rollback_with_current_anchor(self):
        self.advance()

        (self.events / "000002.json").unlink()
        (self.events / "000002.sig").unlink()

        with self.assertRaisesRegex(
            ValueError, "TRUSTED_HEAD_MISMATCH"
        ):
            self.check()

    def test_untrusted_authority(self):
        self.anchor_trusted = self.trusted

        with self.assertRaisesRegex(
            ValueError, "UNTRUSTED_PUBLIC_KEY"
        ):
            self.check()


if __name__ == "__main__":
    unittest.main()
