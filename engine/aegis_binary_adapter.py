"""MEDUSA AEGIS - Static binary inspection."""

import math
import hashlib
import subprocess
from collections import Counter

def inspect_binary(data):
    counts = Counter(data)
    size = len(data)

    entropy = -sum(
        (n / size) * math.log2(n / size)
        for n in counts.values()
    ) if size else 0.0

    histogram = b"".join(
        counts.get(i, 0).to_bytes(8, "big")
        for i in range(256)
    )

    try:
        signature = subprocess.run(
            ["file", "-b", "-"],
            input=data,
            capture_output=True,
            timeout=10,
            check=True
        ).stdout.decode(
            "utf-8", errors="replace"
        ).strip()
    except (OSError, subprocess.SubprocessError):
        signature = "UNAVAILABLE"

    return {
        "schema": "medusa.binary.v1",
        "bytes": size,
        "entropy": round(entropy, 5),
        "null_percent": round(
            counts.get(0, 0) * 100 / size, 5
        ) if size else 0.0,
        "histogram_sha256": hashlib.sha256(
            histogram
        ).hexdigest(),
        "signature": signature,
        "potential_sensitive": (
            "openpgp" in signature.lower()
        ),
        "malware": "NOT_ASSESSED",
        "human_review": True
    }
