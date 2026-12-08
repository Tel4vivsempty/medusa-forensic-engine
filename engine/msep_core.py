"""MSEP: decision policy over previously reviewed findings."""

import re


def evaluate_sufficiency(
    required, findings, *,
    authorized, exhausted=False
):
    if authorized is not True:
        return {
            "decision": "ACCESS_DENIED",
            "action": "STOP"
        }

    required = set(required)

    if not required or any(
        not isinstance(x, str) or not x
        for x in required
    ):
        raise ValueError("INVALID_CRITERIA")

    states = {k: set() for k in sorted(required)}
    seen = set()
    duplicates = 0

    for row in findings:

        if row.get("reviewed") is not True:
            continue

        key = row["criterion"]
        digest = row["sha256"]
        outcome = row["outcome"]

        if key not in states:
            raise ValueError("OUT_OF_SCOPE")

        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("INVALID_SHA256")

        if outcome not in {"SUPPORT", "REFUTE"}:
            raise ValueError("INVALID_OUTCOME")

        signature = (key, digest, outcome)

        if signature in seen:
            duplicates += 1
            continue

        seen.add(signature)
        states[key].add(outcome)

    if any(len(s) == 2 for s in states.values()):
        decision = "HUMAN_REVIEW"
        action = "STOP_AUTOMATION"

    elif any("REFUTE" in s for s in states.values()):
        decision = "HYPOTHESIS_REFUTED"
        action = "STOP"

    elif all("SUPPORT" in s for s in states.values()):
        decision = "CLOSE_SUFFICIENT"
        action = "STOP"

    else:
        decision = "INDETERMINATE"
        action = "STOP" if exhausted is True else "CONTINUE"

    return {
        "decision": decision,
        "action": action,
        "missing": [
            k for k, s in states.items() if not s
        ],
        "duplicates": duplicates,
        "human_review_required": True
    }
