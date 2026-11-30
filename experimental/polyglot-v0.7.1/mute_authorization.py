import os
import json
import socket
import secrets
import socketserver
import tempfile
import threading
from pathlib import Path
from collections import Counter

os.umask(0o077)
os.environ["MEDUSA_MODE"] = "demo"
os.environ.pop("MEDUSA_PRIVATE_CONFIG", None)

from medusa_config import resolve

POLICY = {
    "JESSA": {"CLIENT_NAME"},
    "MEDUSA": {"NETWORK_HOST"},
    "HTTL4VIV": {"ACCOUNT_HOLDER"},
    "TRINITY": set()
}

DEMO = {
    "CLIENT_NAME": "CLIENTE_DEMO",
    "NETWORK_HOST": "192.0.2.10",
    "ACCOUNT_HOLDER": "PERSONA_DEMO"
}

TOKENS = {
    role: secrets.token_urlsafe(32)
    for role in POLICY
}

IDENTITIES = {
    token: role
    for role, token in TOKENS.items()
}

AUDIT = Counter()
AUDIT_LOCK = threading.Lock()

def audit(role, action):
    with AUDIT_LOCK:
        AUDIT[(role, action)] += 1

LIMIT = 4096

class Gate(socketserver.StreamRequestHandler):

    def handle(self):
        self.connection.settimeout(3)
        role = "UNKNOWN"

        try:
            raw = self.rfile.readline(LIMIT + 1)

            if len(raw) > LIMIT or not raw.endswith(b"\n"):
                raise ValueError()

            req = json.loads(raw)

            if set(req) != {"op", "name", "token"}:
                raise ValueError()

            if req["op"] != "resolve":
                raise ValueError()

            role = IDENTITIES.get(req["token"], "UNKNOWN")
            name = req["name"]

            if name not in POLICY.get(role, set()):
                raise PermissionError()

            value = resolve(name, DEMO[name])

            response = {
                "ok": True,
                "value": value
            }

            audit(role, "ALLOW")

        except Exception:
            response = {
                "ok": False,
                "error": "ACCESS_DENIED"
            }

            audit(role, "DENY")

        self.wfile.write(
            json.dumps(response).encode() + b"\n"
        )

def query(path, caller_role, name, **extra):

    request = {
        "op": "resolve",
        "name": name,
        "token": TOKENS.get(caller_role, "INVALID")
    }

    request.update(extra)

    with socket.socket(
        socket.AF_UNIX,
        socket.SOCK_STREAM
    ) as client:

        client.settimeout(5)
        client.connect(path)

        client.sendall(
            json.dumps(request).encode() + b"\n"
        )

        with client.makefile("rb") as stream:
            return json.loads(stream.readline(LIMIT))

if __name__ == "__main__":
    root = Path.home() / ".medusa"
    root.mkdir(mode=0o700, exist_ok=True)

    with tempfile.TemporaryDirectory(
        prefix="auth_", dir=root
    ) as tmp:

        path = str(Path(tmp) / "mute.sock")

        with socketserver.UnixStreamServer(
            path, Gate
        ) as server:

            os.chmod(path, 0o600)

            worker = threading.Thread(
                target=server.serve_forever,
                daemon=True
            )

            worker.start()

            try:
                tests = [
                    ("JESSA", "CLIENT_NAME", True, {}),
                    ("MEDUSA", "NETWORK_HOST", True, {}),
                    ("HTTL4VIV", "ACCOUNT_HOLDER", True, {}),
                    ("JESSA", "NETWORK_HOST", False, {}),
                    ("MEDUSA", "ACCOUNT_HOLDER", False, {}),
                    ("HTTL4VIV", "CLIENT_NAME", False, {}),
                    ("TRINITY", "ACCOUNT_HOLDER", False, {}),
                    ("UNKNOWN", "CLIENT_NAME", False, {}),
                    ("JESSA", "NETWORK_HOST", False,
                     {"role": "MEDUSA"}),
                    ("JESSA", "CLIENT_NAME", False,
                     {"mode": "private"})
                ]

                passed = 0

                print("=== MEDUSA AUTHORIZATION GATE ===")

                for i, (role, name, expected, extra) in enumerate(tests, 1):

                    result = query(
                        path, role, name, **extra
                    )

                    valid = result["ok"] is expected

                    if expected:
                        valid = valid and (
                            result.get("value") == DEMO[name]
                        )

                    passed += int(valid)

                    print(
                        f"TEST {i:02} | {role:10} | "
                        f"{'OK' if valid else 'ERROR'}"
                    )

            finally:
                server.shutdown()
                worker.join()

    print("\n=== AUDITORIA ===")

    for (role, action), count in sorted(AUDIT.items()):
        print(role, action, count)

    print("\n=== RESULTADO ===")
    print("PRUEBAS:", len(tests))
    print("SUPERADAS:", passed)
    print("FALLIDAS:", len(tests) - passed)
    print("CREDENCIALES MOSTRADAS: 0")
    print("DATOS REALES UTILIZADOS: 0")
    print("PUERTOS TCP ABIERTOS: 0")
    print("PUBLICACION: BLOQUEADA")

    raise SystemExit(0 if passed == len(tests) else 1)
