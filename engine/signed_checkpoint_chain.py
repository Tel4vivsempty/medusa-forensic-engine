"""MEDUSA signed checkpoint verification v0.6."""

import argparse
import json
import re

from pathlib import Path
from tempfile import TemporaryDirectory

from audit_chain import verificar_cadena
from crypto_trust import verify

MAX_EVENTS = 1024
MAX_EVENT_BYTES = 65536

FIELDS = {
    "schema",
    "sequence",
    "baseline_sha256",
    "previous_event_sha256",
    "snapshot_sha256",
    "event_sha256"
}


def valid_hash(value):
    return isinstance(value, str) and bool(
        re.fullmatch(r"[a-f0-9]{64}", value)
    )


def read_limited(path, limit):
    path = Path(path)

    if path.is_symlink() or not path.is_file():
        raise ValueError("INVALID_FILE")

    with path.open("rb") as f:
        data = f.read(limit + 1)

    if len(data) > limit:
        raise ValueError("FILE_LIMIT_EXCEEDED")

    return data


def unique_fields(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_JSON_FIELD")

        result[key] = value

    return result


def verify_chain(
    baseline, directory, key,
    trusted_key, expected_head
):
    if not valid_hash(expected_head):
        raise ValueError("TRUSTED_HEAD_REQUIRED")

    directory = Path(directory)

    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("INVALID_DIRECTORY")

    events = sorted(directory.glob("*.json"))

    if not events or len(events) > MAX_EVENTS:
        raise ValueError("INVALID_EVENT_COUNT")

    with TemporaryDirectory() as tmp:
        root = Path(tmp)

        base = root / "baseline"
        base.write_bytes(
            read_limited(baseline, 1048576)
        )

        public = root / "public.pem"
        public.write_bytes(
            read_limited(key, 16384)
        )

        event_dir = root / "events"
        event_dir.mkdir()

        latest = None

        for number, path in enumerate(events, 1):

            if path.name != f"{number:06d}.json":
                raise ValueError("SEQUENCE_MISMATCH")

            data = read_limited(path, MAX_EVENT_BYTES)

            target = event_dir / path.name
            target.write_bytes(data)

            sig = root / "event.sig"
            sig.write_bytes(
                read_limited(path.with_suffix(".sig"), 64)
            )

            trust = verify(
                target, sig, public, trusted_key
            )

            if not trust["signature_valid"]:
                raise ValueError("INVALID_EVENT_SIGNATURE")

            event = json.loads(
                data,
                object_pairs_hook=unique_fields
            )

            if not isinstance(event, dict):
                raise ValueError("INVALID_EVENT_SCHEMA")

            if set(event) != FIELDS:
                raise ValueError("INVALID_EVENT_SCHEMA")

            if event["schema"] != "medusa.checkpoint.v1":
                raise ValueError("INVALID_EVENT_SCHEMA")

            if type(event["sequence"]) is not int:
                raise ValueError("INVALID_SEQUENCE")

            for field in (
                "baseline_sha256",
                "snapshot_sha256",
                "event_sha256"
            ):
                if not valid_hash(event[field]):
                    raise ValueError("INVALID_HASH")

            latest = event

        chain = verificar_cadena(base, event_dir)

        if chain["ultimo_evento_sha256"] != expected_head:
            raise ValueError("TRUSTED_HEAD_MISMATCH")

    return {
        "schema": "medusa.signed.chain.v1",
        "integrity": "CHAIN_VERIFIED",
        "signatures_valid": True,
        "checkpoints": len(events),
        "head_sha256": expected_head,
        "snapshot_sha256": latest["snapshot_sha256"],
        "rollback_control": "EXPECTED_HEAD_MATCH",
        "anchor_origin": "CALLER_SUPPLIED",
        "independent_timestamp": "NOT_ESTABLISHED",
        "automatic_verdict": False,
        "decision": "HUMAN_REVIEW"
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    parser.add_argument("baseline")
    parser.add_argument("events")
    parser.add_argument("public_key")
    parser.add_argument("--trusted-sha256", required=True)
    parser.add_argument("--expected-head", required=True)

    args = parser.parse_args()

    result = verify_chain(
        args.baseline,
        args.events,
        args.public_key,
        args.trusted_sha256,
        args.expected_head
    )

    print(json.dumps(result, indent=2))
