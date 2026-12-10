import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def run(*args, cwd=ROOT):
    return subprocess.run(
        [
            sys.executable,
            str(ROOT / "tel4viv.py"),
            *args
        ],
        cwd=cwd,
        capture_output=True,
        text=True
    )

def test_help():
    r = run("--help")
    assert r.returncode == 0
    assert "TEL4VIV" in r.stdout

def test_version():
    assert run("--version").stdout.strip() == "0.3.0-dev"

def test_status():
    r = run("status")
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert data["projects"] == 26
    assert data["enabled"] == 0
    assert data["runtime_verified"] == 0
    assert data["policy"]["automatic_publication"] is False
    assert data["decision"] == "HUMAN_REVIEW"

def test_registry():
    r = run("projects", "list")
    assert r.returncode == 0
    assert "TOTAL: 26" in r.stdout

def test_unknown_command():
    assert run("invalid").returncode == 2

def test_absolute_hash(tmp_path):
    p = tmp_path / "sample.txt"
    p.write_bytes(b"TEL4VIV")
    r = run("medusa", "hash", str(p))
    assert r.returncode == 0
    assert hashlib.sha256(b"TEL4VIV").hexdigest() in r.stdout

def test_relative_hash(tmp_path):
    p = tmp_path / "sample.txt"
    p.write_bytes(b"TEL4VIV")
    r = run("medusa", "hash", "sample.txt", cwd=tmp_path)
    assert r.returncode == 0
    assert hashlib.sha256(b"TEL4VIV").hexdigest() in r.stdout

def test_nexus_requires_audit():
    assert run("nexus", "verify").returncode != 0
