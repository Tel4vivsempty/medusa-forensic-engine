import json
import hashlib
import unittest

from unittest.mock import patch

import test_trust_anchor as fixture

from verified_arbitration import arbitrar_verificada


class TestVerifiedArbitration(unittest.TestCase):

    setUp = fixture.TestTrustAnchor.setUp
    openssl = fixture.TestTrustAnchor.openssl
    sign = fixture.TestTrustAnchor.sign
    issue_anchor = fixture.TestTrustAnchor.issue_anchor

    def check(self, scope="SYNTHETIC-001"):
        return arbitrar_verificada(
            self.baseline, self.events, self.db,
            self.sig, self.public, self.trusted,
            self.evidence_map,
            self.anchor, self.anchor_sig,
            self.anchor_public,
            self.anchor_trusted, self.pin,
            scope
        )

    def test_verified_arbitration(self):
        result = self.check()

        self.assertEqual(result["records_verified"], 1)
        self.assertEqual(result["case_id"], "SYNTHETIC-001")
        self.assertEqual(
            result["observations"][0]["arbitration"]
            ["reported_state"], "DISABLED"
        )
        self.assertEqual(result["decision"], "HUMAN_REVIEW")
        self.assertFalse(result["automatic_verdict"])

    def test_signed_cross_case_anchor(self):
        data = json.loads(self.anchor.read_text())
        data["scope"] = "OTHER-CASE"

        self.anchor.write_text(
            json.dumps(data, sort_keys=True)
        )

        self.openssl(
            "pkeyutl", "-sign", "-rawin",
            "-inkey", self.anchor_private,
            "-in", self.anchor,
            "-out", self.anchor_sig
        )

        self.pin = hashlib.sha256(
            self.anchor.read_bytes()
        ).hexdigest()

        with self.assertRaisesRegex(
            ValueError, "ANCHOR_EVIDENCE_SCOPE_MISMATCH"
        ):
            self.check("OTHER-CASE")

    def test_missing_evidence_before_arbitration(self):
        self.evidence_map = {}

        with patch(
            "verified_arbitration.arbitrar_observacion"
        ) as arbiter:

            with self.assertRaisesRegex(
                ValueError, "PROVENANCE_NOT_ESTABLISHED"
            ):
                self.check()

            arbiter.assert_not_called()

    def test_invalid_anchor_before_arbitration(self):
        self.anchor_sig.write_bytes(bytes(64))

        with patch(
            "verified_arbitration.arbitrar_observacion"
        ) as arbiter:

            with self.assertRaisesRegex(
                ValueError, "INVALID_ANCHOR_SIGNATURE"
            ):
                self.check()

            arbiter.assert_not_called()


if __name__ == "__main__":
    unittest.main()
