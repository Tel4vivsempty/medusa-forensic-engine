"""MEDUSA checkpoint-bound forensic memory."""

import argparse
import hashlib
import json

from pathlib import Path
from tempfile import TemporaryDirectory

from signed_checkpoint_chain import (
    verify_chain,
    read_limited
)

from jessa_verified_memory import (
    verified_memory,
    MAX_SNAPSHOT
)


def consultar_checkpoint(
    baseline, events, snapshot,
    signature, key, trusted_key,
    expected_head
):
    with TemporaryDirectory() as tmp:
        root = Path(tmp)

        public = root / "public.pem"
        public.write_bytes(
            read_limited(key, 16384)
        )

        chain = verify_chain(
            baseline,
            events,
            public,
            trusted_key,
            expected_head
        )

        data = read_limited(
            snapshot, MAX_SNAPSHOT
        )

        digest = hashlib.sha256(data).hexdigest()

        if digest != chain["snapshot_sha256"]:
            raise ValueError(
                "CHECKPOINT_SNAPSHOT_MISMATCH"
            )

        local_db = root / "memory.sqlite3"
        local_db.write_bytes(data)

        memory = verified_memory(
            local_db,
            signature,
            public,
            trusted_key
        )

    return {
        "schema": "medusa.checkpoint.memory.v1",
        "checkpoint_chain": chain,
        "snapshot_binding": "HASH_MATCH",
        "verified_memory": memory,
        "anchor_origin": "CALLER_SUPPLIED",
        "automatic_verdict": False,
        "human_review": True
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    for arg in (
        "baseline", "events", "snapshot",
        "signature", "public_key"
    ):
        parser.add_argument(arg)

    parser.add_argument(
        "--trusted-sha256", required=True
    )
    parser.add_argument(
        "--expected-head", required=True
    )

    a = parser.parse_args()

    result = consultar_checkpoint(
        a.baseline,
        a.events,
        a.snapshot,
        a.signature,
        a.public_key,
        a.trusted_sha256,
        a.expected_head
    )

    print(json.dumps(result, indent=2))
