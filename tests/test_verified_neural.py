import json
import hashlib
import sqlite3
import subprocess

from contextlib import closing
from unittest.mock import patch

import pytest

from test_neural_temporal_recovery import (
    binaries, ROOT, CORE
)


def digest(path):
    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def openssl(*args):
    subprocess.run(
        ["openssl", *map(str, args)],
        check=True,
        capture_output=True
    )


def keys(root, name):
    private = root / (name + ".key")
    public = root / (name + ".pub")

    openssl(
        "genpkey", "-algorithm", "ED25519",
        "-out", private
    )
    openssl(
        "pkey", "-in", private,
        "-pubout", "-out", public
    )

    return private, public


def sign(document, private, signature):
    openssl(
        "pkeyutl", "-sign", "-rawin",
        "-inkey", private,
        "-in", document,
        "-out", signature
    )


@pytest.fixture
def signed_case(binaries, tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "engine"))

    import jessa_bridge as jessa
    from crypto_trust import fingerprint
    from audit_chain import hash_evento

    monkeypatch.setattr(
        jessa, "BINARY", binaries / "sqlite_engine"
    )

    root = tmp_path
    scope = "SYNTHETIC-NEURAL-001"

    db = root / "evidence.db"

    with closing(sqlite3.connect(db)) as con:
        con.executescript(
            (CORE / "schema.sql").read_text()
        )

        for name, stance in [
            ("A", 1), ("B", 1),
            ("C", 1), ("D", -1)
        ]:
            con.execute(
                "INSERT INTO evidence VALUES (?,?,?,?,?)",
                (
                    name,
                    hashlib.sha256(
                        name.encode()
                    ).hexdigest(),
                    "synthetic-" + name,
                    stance,
                    "2026-12-05T12:00:00+00:00"
                )
            )

        con.executemany(
            "INSERT INTO relations VALUES (?,?,?)",
            [
                ("B","A","depends_on"),
                ("C","A","supports"),
                ("D","A","contradicts")
            ]
        )

        for name, start, end in [
            ("A","10:00","10:10"),
            ("B","11:00","11:10")
        ]:
            con.execute(
                "INSERT INTO temporal_events VALUES (?,?,?,?)",
                (
                    name,
                    f"2026-12-05T{start}:00+00:00",
                    f"2026-12-05T{end}:00+00:00",
                    "2026-12-05T12:00:00+00:00"
                )
            )

        con.commit()

    private, public = keys(root, "checkpoint")
    apriv, apub = keys(root, "anchor")

    trusted = fingerprint(public)

    baseline = root / "baseline.json"
    baseline.write_text(json.dumps({
        "schema": "medusa.neural.baseline.v1",
        "scope": scope
    }))

    events = root / "events"
    events.mkdir()

    previous = None

    for n in (1, 2):
        event = {
            "schema": "medusa.checkpoint.v1",
            "sequence": n,
            "baseline_sha256": digest(baseline),
            "previous_event_sha256": previous,
            "snapshot_sha256": digest(db)
        }

        event["event_sha256"] = hash_evento(event)

        path = events / f"{n:06d}.json"
        path.write_text(json.dumps(event))

        sign(path, private, path.with_suffix(".sig"))

        previous = event["event_sha256"]

    anchor = root / "anchor.json"
    anchor_sig = root / "anchor.sig"

    anchor.write_text(json.dumps({
        "schema": "medusa.anchor.v1",
        "scope": scope,
        "head_sha256": previous,
        "checkpoint_key_sha256": trusted
    }))

    sign(anchor, apriv, anchor_sig)

    return dict(
        database=db,
        baseline=baseline,
        events=events,
        checkpoint_key=public,
        trusted_checkpoint_key=trusted,
        anchor=anchor,
        anchor_sig=anchor_sig,
        anchor_key=apub,
        trusted_anchor_key=fingerprint(apub),
        trusted_anchor_digest=digest(anchor),
        expected_scope=scope,
        first="A",
        second="B"
    )


def test_verified_neural(signed_case):
    from verified_neural import verified_report

    before = digest(signed_case["database"])
    result = verified_report(**signed_case)

    assert result["cryptographic_integrity"] == "VERIFIED"
    assert result["report"]["neural"]["nodes"] == 4
    assert result["report"]["neural"]["relations"] == 3
    assert result["report"]["neural"]["groups"] == 3
    assert result["report"]["neural"]["contradictions"] == 1
    assert result["report"]["temporal"]["relation"] == "BEFORE"
    assert result["decision"] == "HUMAN_REVIEW"
    assert result["automatic_action"] is False
    assert result["source_authenticity"] == "NOT_ESTABLISHED"
    assert before == digest(signed_case["database"])


@pytest.mark.parametrize("attack,error", [
    ("database", "SNAPSHOT_HASH_MISMATCH"),
    ("signature", "INVALID_EVENT_SIGNATURE"),
    ("anchor", "UNTRUSTED_ANCHOR"),
    ("scope", "ANCHOR_SCOPE_MISMATCH"),
    ("key", "CHECKPOINT_KEY_MISMATCH"),
    ("rollback", "TRUSTED_HEAD_MISMATCH"),
])
def test_reject_before_analysis(
    signed_case, attack, error
):
    from verified_neural import verified_report

    c = signed_case

    if attack == "database":
        with closing(sqlite3.connect(
            c["database"]
        )) as db:
            db.execute(
                "UPDATE evidence SET stance=1 WHERE id='D'"
            )
            db.commit()

    elif attack == "signature":
        (c["events"] / "000002.sig").write_bytes(
            bytes(64)
        )

    elif attack == "anchor":
        c["anchor"].write_text("{}")

    elif attack == "scope":
        c["expected_scope"] = "OTHER-CASE"

    elif attack == "key":
        c["trusted_checkpoint_key"] = "a" * 64

    elif attack == "rollback":
        (c["events"] / "000002.json").unlink()
        (c["events"] / "000002.sig").unlink()

    with patch("verified_neural.build_report") as engine:
        with pytest.raises(ValueError, match=error):
            verified_report(**c)

        engine.assert_not_called()


@pytest.mark.parametrize("statement", [
    "DELETE FROM relations",
    "UPDATE temporal_events SET event_start="
    "'2026-12-05T09:00:00+00:00' WHERE evidence_id='A'",
    "UPDATE evidence SET source='altered' WHERE id='A'",
    "UPDATE evidence SET sha256='" + "a"*64 + "' WHERE id='A'",
])
def test_signed_dimensions(signed_case, statement):
    from verified_neural import verified_report

    with closing(sqlite3.connect(
        signed_case["database"]
    )) as db:
        db.execute(statement)
        db.commit()

        assert db.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

    with patch("verified_neural.build_report") as engine:
        with pytest.raises(
            ValueError,
            match="SNAPSHOT_HASH_MISMATCH"
        ):
            verified_report(**signed_case)

        engine.assert_not_called()
