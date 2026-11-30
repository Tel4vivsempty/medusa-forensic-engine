import os
import time
import socketserver
import tempfile
import threading
from pathlib import Path
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from mute_authorization import (
    Gate, query, AUDIT, DEMO
)

class ConcurrentServer(
    socketserver.ThreadingMixIn,
    socketserver.UnixStreamServer
):
    daemon_threads = False
    request_queue_size = 32

cases = [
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

tasks = cases * 10

root = Path.home() / ".medusa"
root.mkdir(mode=0o700, exist_ok=True)

expected_audit = Counter()

for role, name, allowed, extra in tasks:
    identity = "UNKNOWN" if extra else role
    action = "ALLOW" if allowed else "DENY"
    expected_audit[(identity, action)] += 1

with tempfile.TemporaryDirectory(
    prefix="concurrent_", dir=root
) as tmp:

    path = str(Path(tmp) / "mute.sock")

    with ConcurrentServer(path, Gate) as server:

        os.chmod(path, 0o600)

        worker = threading.Thread(
            target=server.serve_forever
        )
        worker.start()

        def execute(task):
            role, name, allowed, extra = task

            try:
                result = query(
                    path, role, name, **extra
                )

                valid = result["ok"] is allowed

                if allowed:
                    valid = valid and (
                        result.get("value") == DEMO[name]
                    )
                else:
                    valid = valid and (
                        "value" not in result
                    )

                return bool(valid)

            except Exception:
                return False

        start = time.perf_counter()

        try:
            with ThreadPoolExecutor(
                max_workers=8
            ) as pool:

                results = list(
                    pool.map(execute, tasks)
                )

        finally:
            server.shutdown()
            worker.join()

        elapsed = time.perf_counter() - start

passed = sum(results)
consistent = AUDIT == expected_audit

print("\n=== MEDUSA CONCURRENT ENGINE ===")
print("CLIENTES CONCURRENTES: 8")
print("SOLICITUDES:", len(tasks))
print("SUPERADAS:", passed)
print("FALLIDAS:", len(tasks) - passed)
print("ACCESOS PERMITIDOS:",
      sum(v for (r,a),v in AUDIT.items()
          if a == "ALLOW"))
print("ACCESOS RECHAZADOS:",
      sum(v for (r,a),v in AUDIT.items()
          if a == "DENY"))
print("AUDITORIA CONSISTENTE:",
      "OK" if consistent else "ERROR")
print("TIEMPO TOTAL:", round(elapsed, 4), "s")
print("SOLICITUDES/SEGUNDO:",
      round(len(tasks) / elapsed, 2))
print("DATOS REALES UTILIZADOS: 0")
print("PUBLICACION: BLOQUEADA")

raise SystemExit(
    0 if passed == len(tasks) and consistent else 1
)
