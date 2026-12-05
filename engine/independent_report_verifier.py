"""MEDUSA Independent Report Verifier v0.12."""

import argparse
import json
import stat
import subprocess

from io import BytesIO
from zipfile import (
    ZipFile, BadZipFile,
    ZIP_STORED, ZIP_DEFLATED
)

from signed_neural_report import (
    verify_signed_report, MAX_REPORT
)

from signed_checkpoint_chain import unique_fields


MAX_ARCHIVE = 2 * 1024 * 1024

LIMITS = {
    "report.json": MAX_REPORT,
    "report.sig": 64
}


def verify_package(
    package, public_key,
    trusted_key, expected_context
):
    if not 0 < len(package) <= MAX_ARCHIVE:
        raise ValueError("ARCHIVE_SIZE_INVALID")

    try:
        with ZipFile(BytesIO(package)) as archive:

            entries = archive.infolist()
            names = [entry.filename for entry in entries]

            if len(names) != len(set(names)):
                raise ValueError("DUPLICATE_ENTRY")

            if set(names) != set(LIMITS):
                raise ValueError("INVALID_ARCHIVE_CONTENTS")

            content = {}

            for entry in entries:

                limit = LIMITS[entry.filename]

                mode = stat.S_IFMT(
                    entry.external_attr >> 16
                )

                if mode not in (0, stat.S_IFREG):
                    raise ValueError("UNSAFE_ENTRY_TYPE")

                if entry.flag_bits & 1:
                    raise ValueError("ENCRYPTED_ENTRY")

                if entry.compress_type not in (
                    ZIP_STORED, ZIP_DEFLATED
                ):
                    raise ValueError("INVALID_COMPRESSION")

                if not 0 < entry.file_size <= limit:
                    raise ValueError("ENTRY_SIZE_INVALID")

                with archive.open(entry) as stream:
                    data = stream.read(limit + 1)

                if len(data) != entry.file_size:
                    raise ValueError("ENTRY_SIZE_MISMATCH")

                content[entry.filename] = data

    except (BadZipFile, RuntimeError, EOFError) as exc:
        raise ValueError("INVALID_ARCHIVE") from exc

    result = verify_signed_report(
        content["report.json"],
        content["report.sig"],
        public_key,
        trusted_key,
        expected_context
    )

    return {
        "schema": "medusa.independent.verification.v1",
        "status": "VERIFIED",
        "verification": result,
        "decision": "HUMAN_REVIEW",
        "automatic_action": False
    }


def read_bounded(path, limit):
    with open(path, "rb") as stream:
        data = stream.read(limit + 1)

    if not 0 < len(data) <= limit:
        raise ValueError("INPUT_SIZE_INVALID")

    return data


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("archive")
    parser.add_argument("--public-key", required=True)
    parser.add_argument("--trusted-key", required=True)
    parser.add_argument("--context", required=True)

    args = parser.parse_args()

    try:
        context = json.loads(
            read_bounded(args.context, 65536),
            object_pairs_hook=unique_fields
        )

        result = verify_package(
            read_bounded(args.archive, MAX_ARCHIVE),
            args.public_key,
            args.trusted_key,
            context
        )

        print(json.dumps(result, indent=2))
        return 0

    except (
        ValueError, OSError, TypeError,
        KeyError, subprocess.SubprocessError
    ):
        print(json.dumps({
            "status": "REJECTED",
            "automatic_action": False
        }))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
