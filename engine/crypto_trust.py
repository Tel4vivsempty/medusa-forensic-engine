"""MEDUSA cryptographic trust layer v0.4."""

import argparse
import hashlib
import hmac
import json
import subprocess

from pathlib import Path
from tempfile import TemporaryDirectory


def public_der(key):
    der = subprocess.check_output([
        "openssl", "pkey", "-pubin",
        "-in", str(key), "-outform", "DER"
    ])

    prefix = bytes.fromhex("302a300506032b6570032100")

    if len(der) != 44 or not der.startswith(prefix):
        raise ValueError("ED25519_KEY_REQUIRED")

    return der


def fingerprint(key):
    return hashlib.sha256(public_der(key)).hexdigest()


def verify(document, signature, key, trusted_sha256):
    data = Path(document).read_bytes()
    sig = Path(signature).read_bytes()
    der = public_der(key)

    key_hash = hashlib.sha256(der).hexdigest()

    if not hmac.compare_digest(
        key_hash, trusted_sha256.lower()
    ):
        raise ValueError("UNTRUSTED_PUBLIC_KEY")

    if len(sig) != 64:
        raise ValueError("INVALID_SIGNATURE_LENGTH")

    with TemporaryDirectory() as tmp:
        root = Path(tmp)

        (root / "document").write_bytes(data)
        (root / "signature").write_bytes(sig)
        (root / "public.der").write_bytes(der)

        proc = subprocess.run([
            "openssl", "pkeyutl",
            "-verify", "-rawin", "-pubin",
            "-keyform", "DER",
            "-inkey", str(root / "public.der"),
            "-in", str(root / "document"),
            "-sigfile", str(root / "signature")
        ], capture_output=True)

    valid = proc.returncode == 0

    return {
        "schema": "medusa.crypto.trust.v1",
        "algorithm": "Ed25519",
        "document_sha256": hashlib.sha256(data).hexdigest(),
        "public_key_sha256": key_hash,
        "signature_valid": valid,
        "source_authenticity": "NOT_ESTABLISHED",
        "independent_timestamp": "NOT_ESTABLISHED",
        "decision": "HUMAN_REVIEW"
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("document")
    parser.add_argument("signature")
    parser.add_argument("public_key")
    parser.add_argument("--trusted-sha256", required=True)
    args = parser.parse_args()

    result = verify(
        args.document,
        args.signature,
        args.public_key,
        args.trusted_sha256
    )

    print(json.dumps(result, indent=2))

    raise SystemExit(
        0 if result["signature_valid"] else 1
    )
