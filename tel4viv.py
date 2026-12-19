"""TEL4VIV Unified Runtime v0.4."""

import json
import os
import sys
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VERSION = "0.4.0-dev"

ROUTES = {
    "medusa": "medusa_cli",
    "projects": "engine.project0_cli",
    "nexus": "engine.project0_cli",
    "perennis": "engine.project0_cli",
    "jessa": "engine.project0_cli",
}

def status():
    manifest = json.loads(
        (ROOT / "project0/manifest.json").read_text()
    )

    projects = manifest["projects"]

    report = {
        "runtime": "TEL4VIV",
        "version": VERSION,
        "projects": len(projects),
        "components_found": sum(
            p["status"] == "COMPONENTS_FOUND"
            for p in projects
        ),
        "enabled": sum(
            p["enabled"] for p in projects
        ),
        "runtime_verified": sum(
            p["runtime_verified"] for p in projects
        ),
        "policy": manifest["policy"],
        "decision": "HUMAN_REVIEW"
    }

    print(json.dumps(report, indent=2))
    return 0

def main():
    args = sys.argv[1:]

    if not args or args == ["--help"]:
        print("TEL4VIV", VERSION)
        print("  status")
        print("  projects list")
        print("  medusa hash FILE")
        print("  medusa audit FILE")
        print("  nexus verify --audit DIR")
        print("  perennis verify --audit DIR")
        print("  jessa explain --audit DIR")
        print("  jessa ground --input JSON")
        print("  crypto verify --case JSON --sha256 HASH")
        print("  privacy check")
        print("  offline smoke")
        return 0

    if args == ["--version"]:
        print(VERSION)
        return 0

    if args == ["status"]:
        return status()

    if args[0] == "finance":
        if len(args) < 2:
            print("TEL4VIV FINANCE: crypto | credit")
            return 0

        if args[1] == "crypto":
            from engine.tel4viv_local import main as local_main
            return local_main(["crypto", *args[2:]])

        if args[1] == "credit":
            from engine.credit_audit import main as credit_main
            return credit_main(args[2:])

        print("UNKNOWN_FINANCE_COMMAND")
        return 2

    if args[0] in ("crypto", "privacy", "offline") or args[:2] == ["jessa", "ground"]:
        from engine.tel4viv_local import main as local_main
        return local_main(args)

    route = args[0]

    if route not in ROUTES:
        print("UNKNOWN_COMMAND", file=sys.stderr)
        return 2

    forwarded = args[1:] if route == "medusa" else args

    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT), str(ROOT / "engine")])

    return subprocess.run(
        [
            sys.executable,
            "-m",
            ROUTES[route],
            *forwarded
        ],
        env=env,
        check=False
    ).returncode

if __name__ == "__main__":
    raise SystemExit(main())
