import os
import sys
import json
import argparse

from medusa_config import resolve

parser = argparse.ArgumentParser(
    description="MEDUSA MUTE Universal Interface"
)

parser.add_argument(
    "command", choices=["resolve"]
)

parser.add_argument("name")
parser.add_argument("--demo")
parser.add_argument(
    "--private", action="store_true"
)

args = parser.parse_args()

os.environ["MEDUSA_MODE"] = (
    "private" if args.private else "demo"
)

try:
    if not args.private and args.demo is None:
        raise ValueError()

    value = resolve(args.name, args.demo)

    print(json.dumps({
        "ok": True,
        "value": value
    }, ensure_ascii=False))

except Exception:
    print(json.dumps({
        "ok": False,
        "error": "RESOLUTION_BLOCKED"
    }))

    sys.exit(1)
