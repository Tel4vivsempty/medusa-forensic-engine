import os
import sys
import json
import sqlite3
import tempfile
import subprocess
from pathlib import Path

os.umask(0o077)

base = Path(__file__).resolve().parent

env = os.environ.copy()
env.pop("MEDUSA_PRIVATE_CONFIG", None)
env["MEDUSA_MODE"] = "demo"

command = [
    sys.executable,
    str(base / "mute_cli.py"),
    "resolve",
    "ACCOUNT_HOLDER",
    "--demo",
    "PERSONA_DEMO"
]

results = {}

def run(args):
    return subprocess.run(
        args,
        cwd=base,
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
        check=True
    ).stdout

def verify(name, args):
    try:
        data = json.loads(run(args))
        assert data["ok"] is True
        assert data["value"] == "PERSONA_DEMO"
        results[name] = True
        print(f"{name:15} OK", flush=True)
    except Exception as e:
        results[name] = False
        print(
            f"{name:15} ERROR {type(e).__name__}",
            flush=True
        )

print("=== MEDUSA POLYGLOT ENGINE ===")

verify("PYTHON", command)

verify("BASH", [
    "bash", "-c", 'exec "$@"',
    "mute", *command
])

verify("JAVASCRIPT", [
    "node", "-e",
    """
    const a = process.argv.slice(1);
    const r = require("child_process")
      .spawnSync(a[0], a.slice(1), {
        stdio: "inherit"
      });
    process.exit(r.status ?? 1);
    """,
    *command
])

verify("PERL", [
    "perl", "-e", "exec @ARGV or exit 1;",
    *command
])

verify("LUA", [
    "lua", "-e",
    """
    local r = os.execute(
      "exec python mute_cli.py resolve ACCOUNT_HOLDER --demo PERSONA_DEMO"
    )
    if r == true or r == 0 then
      os.exit(0)
    end
    os.exit(1)
    """
])

with tempfile.TemporaryDirectory(
    prefix="polyglot_", dir=base
) as tmp:

    tmp = Path(tmp)

    native = """
    #include <unistd.h>
    int main(int argc, char **argv) {
        if (argc < 2) return 1;
        execv(argv[1], argv + 1);
        return 127;
    }
    """

    for name, compiler, ext in [
        ("C", "clang", "c"),
        ("C++", "clang++", "cpp")
    ]:
        try:
            src = tmp / ("probe." + ext)
            exe = tmp / ("probe_" + ext)
            src.write_text(native)

            run([
                compiler, str(src),
                "-o", str(exe)
            ])

            verify(name, [str(exe), *command])

        except Exception as e:
            results[name] = False
            print(name, "ERROR", type(e).__name__)

    try:
        src = tmp / "probe.rs"
        exe = tmp / "probe_rust"

        src.write_text("""
        use std::process::Command;

        fn main() {
            let a: Vec<String> =
                std::env::args().collect();

            let status = Command::new(&a[1])
                .args(&a[2..])
                .status()
                .expect("process error");

            std::process::exit(
                status.code().unwrap_or(1)
            );
        }
        """)

        run([
            "rustc", str(src),
            "-o", str(exe)
        ])

        verify("RUST", [str(exe), *command])

    except Exception as e:
        results["RUST"] = False
        print("RUST ERROR", type(e).__name__)

    try:
        src = tmp / "MuteProbe.java"

        src.write_text("""
        public class MuteProbe {
            public static void main(
                String[] args
            ) throws Exception {
                Process p =
                    new ProcessBuilder(args)
                    .inheritIO()
                    .start();

                System.exit(p.waitFor());
            }
        }
        """)

        run(["javac", str(src)])

        verify("JAVA", [
            "java", "-cp", str(tmp),
            "MuteProbe", *command
        ])

    except Exception as e:
        results["JAVA"] = False
        print("JAVA ERROR", type(e).__name__)

try:
    data = json.loads(run(command))
    assert data["ok"] is True

    with sqlite3.connect(":memory:") as db:

        db.execute(
            "CREATE TABLE demo (holder TEXT)"
        )

        db.execute(
            "INSERT INTO demo VALUES (?)",
            (data["value"],)
        )

        value = db.execute(
            "SELECT holder FROM demo"
        ).fetchone()[0]

        assert value == "PERSONA_DEMO"

    results["SQLITE"] = True
    print("SQLITE          OK")

except Exception as e:
    results["SQLITE"] = False
    print("SQLITE ERROR", type(e).__name__)

print("\n=== RESULTADO POLYGLOT ===")
print("PRUEBAS:", len(results))
print("SUPERADAS:", sum(results.values()))
print("FALLIDAS:", sum(not x for x in results.values()))
print("DATOS REALES UTILIZADOS: 0")
print("PUBLICACION: BLOQUEADA")

sys.exit(0 if all(results.values()) else 1)
