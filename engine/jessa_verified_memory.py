"""MEDUSA-JESSA signed memory verification."""

import argparse
import json

from pathlib import Path
from tempfile import TemporaryDirectory

from crypto_trust import verify
from jessa_meta_bridge import consultar

MAX_SNAPSHOT = 64 * 1024 * 1024


def verified_memory(db, signature, key, trusted):
    source = Path(db).expanduser()

    if source.is_symlink() or not source.is_file():
        raise ValueError("INVALID_SNAPSHOT")

    with source.open("rb") as f:
        data = f.read(MAX_SNAPSHOT + 1)

    if len(data) > MAX_SNAPSHOT:
        raise ValueError("SNAPSHOT_LIMIT_EXCEEDED")

    with TemporaryDirectory() as tmp:
        snapshot = Path(tmp) / "memory.sqlite3"
        snapshot.write_bytes(data)

        trust = verify(
            snapshot, signature, key, trusted
        )

        if not trust["signature_valid"]:
            raise ValueError("INVALID_MEMORY_SIGNATURE")

        memory = consultar(snapshot)

    return {
        "schema": "medusa.jessa.verified.v1",
        "cryptographic_trust": trust,
        "memory": memory,
        "automatic_verdict": False,
        "human_review": True
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    parser.add_argument("snapshot")
    parser.add_argument("signature")
    parser.add_argument("public_key")
    parser.add_argument(
        "--trusted-sha256", required=True
    )

    args = parser.parse_args()

    result = verified_memory(
        args.snapshot,
        args.signature,
        args.public_key,
        args.trusted_sha256
    )

    print(json.dumps(result, indent=2))
