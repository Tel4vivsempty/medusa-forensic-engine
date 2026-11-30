import os
import sys
import json
import socket
import socketserver
import tempfile
import threading
import subprocess
from pathlib import Path

os.umask(0o077)
os.environ["MEDUSA_MODE"] = "demo"
os.environ.pop("MEDUSA_PRIVATE_CONFIG", None)

from medusa_config import resolve

LIMIT = 4096

ALLOWED = {
    "ACCOUNT_HOLDER": "PERSONA_DEMO",
    "CLIENT_NAME": "CLIENTE_DEMO",
    "NETWORK_HOST": "192.0.2.10",
    "CONTACT_EMAIL": "user@example.invalid"
}

class Handler(socketserver.StreamRequestHandler):

    def handle(self):
        self.connection.settimeout(3)

        try:
            raw = self.rfile.readline(LIMIT + 1)

            if len(raw) > LIMIT:
                raise ValueError()

            if not raw.endswith(b"\n"):
                raise ValueError()

            request = json.loads(raw)

            if set(request) != {"op", "name"}:
                raise ValueError()

            if request["op"] != "resolve":
                raise ValueError()

            name = request["name"]

            if name not in ALLOWED:
                raise KeyError()

            result = {
                "ok": True,
                "value": resolve(name, ALLOWED[name])
            }

        except Exception:
            result = {
                "ok": False,
                "error": "REQUEST_BLOCKED"
            }

        try:
            self.wfile.write(
                json.dumps(result).encode() + b"\n"
            )
        except OSError:
            pass

def query(path, payload):

    with socket.socket(
        socket.AF_UNIX,
        socket.SOCK_STREAM
    ) as client:

        client.settimeout(5)
        client.connect(path)
        client.sendall(payload + b"\n")

        with client.makefile("rb") as stream:
            return json.loads(stream.readline(LIMIT))

def request(path, data):
    return query(path, json.dumps(data).encode())

def test(path):

    count = 0

    result = request(path, {
        "op": "resolve",
        "name": "ACCOUNT_HOLDER"
    })

    assert result["value"] == "PERSONA_DEMO"
    print("PYTHON IPC: OK")
    count += 1

    js = """
    const net = require("net");
    const s = net.createConnection(process.argv[1]);
    let output = "";

    s.on("connect", () => {
        s.write(JSON.stringify({
            op: "resolve",
            name: "CLIENT_NAME"
        }) + "\\n");
    });

    s.on("data", d => output += d);

    s.on("end", () => {
        const r = JSON.parse(output);
        if (!r.ok || r.value !== "CLIENTE_DEMO")
            process.exit(1);
        console.log("JAVASCRIPT IPC: OK");
    });

    s.on("error", () => process.exit(1));
    """

    subprocess.run(
        ["node", "-e", js, path],
        check=True,
        timeout=10
    )

    count += 1

    assert not request(path, {
        "op": "resolve",
        "name": "UNKNOWN"
    })["ok"]

    print("VARIABLE DESCONOCIDA: BLOQUEADA")
    count += 1

    assert not request(path, {
        "op": "resolve",
        "name": "ACCOUNT_HOLDER",
        "mode": "private"
    })["ok"]

    print("SOLICITUD PRIVADA: BLOQUEADA")
    count += 1

    assert not query(path, b"INVALID_JSON")["ok"]

    print("JSON INVALIDO: BLOQUEADO")
    count += 1

    assert not query(path, b"A" * 4097)["ok"]

    print("PETICION SOBREDIMENSIONADA: BLOQUEADA")
    count += 1

    print("\n=== MEDUSA LOCAL IPC ===")
    print("PRUEBAS SUPERADAS:", count, "/ 6")
    print("PROTOCOLO: JSON")
    print("TRANSPORTE: AF_UNIX")
    print("PUERTOS TCP ABIERTOS: 0")
    print("DATOS REALES UTILIZADOS: 0")
    print("PUBLICACION: BLOQUEADA")

root = Path.home() / ".medusa"
root.mkdir(mode=0o700, exist_ok=True)

with tempfile.TemporaryDirectory(
    prefix="ipc_", dir=root
) as directory:

    path = str(Path(directory) / "mute.sock")

    with socketserver.UnixStreamServer(
        path, Handler
    ) as server:

        os.chmod(path, 0o600)

        if "--serve" in sys.argv:
            print("MUTE IPC: ACTIVO", flush=True)
            print("SOCKET:", path, flush=True)

            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass

        else:
            thread = threading.Thread(
                target=server.serve_forever,
                daemon=True
            )

            thread.start()

            try:
                test(path)
            finally:
                server.shutdown()
                thread.join()
