import os
import socketserver
import tempfile
import threading
from pathlib import Path

from mute_authorization import Gate, query, POLICY

AGENTS = {
    "JESSA": {
        "capabilities": {"memory", "context"},
        "parameter": "CLIENT_NAME"
    },
    "MEDUSA": {
        "capabilities": {"network", "forensics"},
        "parameter": "NETWORK_HOST"
    },
    "HTTL4VIV": {
        "capabilities": {"document", "integrity"},
        "parameter": "ACCOUNT_HOLDER"
    }
}

def route(task, available):
    if task in {"publication", "conflict"}:
        return "HUMAN_REVIEW"

    candidates = [
        agent for agent, profile in AGENTS.items()
        if task in profile["capabilities"]
        and agent in available
    ]

    if len(candidates) != 1:
        return "HUMAN_REVIEW"

    return candidates[0]

def dispatch(path, task, available):
    agent = route(task, available)

    if agent == "HUMAN_REVIEW":
        return agent, "PENDING"

    parameter = AGENTS[agent]["parameter"]

    if parameter not in POLICY.get(agent, set()):
        return agent, "BLOCKED"

    response = query(path, agent, parameter)

    return agent, (
        "DEMO_AUTHORIZED"
        if response.get("ok") is True
        else "BLOCKED"
    )

if __name__ == "__main__":
    available = set(AGENTS)

    tests = [
        ("memory", available, "JESSA"),
        ("context", available, "JESSA"),
        ("network", available, "MEDUSA"),
        ("forensics", available, "MEDUSA"),
        ("document", available, "HTTL4VIV"),
        ("integrity", available, "HTTL4VIV"),
        ("publication", available, "HUMAN_REVIEW"),
        ("conflict", available, "HUMAN_REVIEW"),
        ("unknown", available, "HUMAN_REVIEW"),
        ("network", {"JESSA"}, "HUMAN_REVIEW")
    ]

    root = Path.home() / ".medusa"

    with tempfile.TemporaryDirectory(
        prefix="trinity_", dir=root
    ) as tmp:

        path = str(Path(tmp) / "mute.sock")

        with socketserver.UnixStreamServer(
            path, Gate
        ) as server:

            os.chmod(path, 0o600)

            worker = threading.Thread(
                target=server.serve_forever
            )
            worker.start()

            passed = 0

            print("=== TRINITY ORCHESTRATOR ===")

            try:
                for task, active, expected in tests:

                    agent, state = dispatch(
                        path, task, active
                    )

                    expected_state = (
                        "PENDING"
                        if expected == "HUMAN_REVIEW"
                        else "DEMO_AUTHORIZED"
                    )

                    valid = (
                        agent == expected
                        and state == expected_state
                    )

                    passed += int(valid)

                    print(
                        f"{task:15} -> {agent:15} "
                        f"{state:16} "
                        f"{'OK' if valid else 'ERROR'}"
                    )

            finally:
                server.shutdown()
                worker.join()

    print("\n=== TRINITY RESULTADO ===")
    print("AGENTES REGISTRADOS:", len(AGENTS))
    print("PRUEBAS:", len(tests))
    print("SUPERADAS:", passed)
    print("FALLIDAS:", len(tests) - passed)
    print("DATOS REALES UTILIZADOS: 0")
    print("PUBLICACION: BLOQUEADA")

    raise SystemExit(
        0 if passed == len(tests) else 1
    )
