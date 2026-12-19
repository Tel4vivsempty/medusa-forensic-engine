import hashlib
import random
import json

import pytest

from engine.tel4viv_local import crypto
from engine.jessa_grounding_gate import validate_claims


def test_fuzz_crypto_market_invariants():
    rng = random.Random(20261210)

    for _ in range(2000):
        old = rng.randint(1, 1000000)
        new = rng.randint(0, 2000000)

        case = {
            "schema": "tel4viv.crypto.case.v1",
            "before": {
                "observed_at": "2026-01-01T00:00:00+00:00",
                "original_sha256": "0" * 64,
                "price_usd": str(old),
                "liquidity_usd": str(old)
            },
            "after": {
                "observed_at": "2026-01-01T00:01:00+00:00",
                "original_sha256": "1" * 64,
                "price_usd": str(new),
                "liquidity_usd": str(new)
            }
        }

        raw = json.dumps(case).encode()
        digest = hashlib.sha256(raw).hexdigest()

        result = crypto(raw, digest)

        assert result["decision"] == "HUMAN_REVIEW"
        assert result["fraud_confirmed"] is False
        assert result["automatic_action"] is False
        assert result["case_sha256"] == digest

        extreme = abs(new - old) * 100 >= old * 20
        collapse = new * 2 <= old

        assert (
            "EXTREME_PRICE_CHANGE" in result["alerts"]
        ) == extreme

        assert (
            "LIQUIDITY_COLLAPSE" in result["alerts"]
        ) == collapse

        damaged = raw + b"!"

        with pytest.raises(ValueError):
            crypto(damaged, digest)

        with pytest.raises(ValueError):
            crypto(
                damaged,
                hashlib.sha256(damaged).hexdigest()
            )


def test_fuzz_jessa_evidence_invariants():
    rng = random.Random(20261210)

    for _ in range(2000):
        value = rng.choice([
            True, False, None, 0, 1,
            "true", "false", "", [], {}
        ])

        report = validate_claims(
            {"1": {"visit_confirmed": value}},
            [{
                "documento": 1,
                "afirmacion": "visit_confirmed"
            }]
        )

        expected = (
            "SUPPORTED" if value is True
            else "NOT_SUPPORTED_BY_INDICATOR"
            if value is False
            else "INSUFFICIENT_EVIDENCE"
        )

        assert report["results"][0]["resultado"] == expected
        assert report["supported"] == int(value is True)
        assert report["decision"] == "HUMAN_REVIEW"
        assert report["automatic_action"] is False
