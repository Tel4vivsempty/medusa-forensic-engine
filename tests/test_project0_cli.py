import shutil
import hashlib
import subprocess
import pytest

from engine.project0_cli import projects, verify_seal

def test_registry(capsys):
    projects()
    out = capsys.readouterr().out
    assert "TOTAL: 26" in out
    assert "HABILITADOS: 0" in out

@pytest.fixture
def sealed(tmp_path, monkeypatch):
    for tool in ("ssh-keygen", "sha256sum"):
        if not shutil.which(tool):
            pytest.skip(f"Missing {tool}")

    monkeypatch.setenv("HOME", str(tmp_path))

    ssh = tmp_path / ".ssh"
    ssh.mkdir()
    key = ssh / "id_ed25519"

    subprocess.run([
        "ssh-keygen", "-q", "-t", "ed25519",
        "-N", "", "-f", str(key)
    ], check=True)

    evidence = tmp_path / "evidence.txt"
    evidence.write_text("Synthetic evidence")

    digest = hashlib.sha256(
        evidence.read_bytes()
    ).hexdigest()

    manifest = tmp_path / "TEST.sha256"
    manifest.write_text(
        f"{digest}  evidence.txt\n"
    )

    subprocess.run([
        "ssh-keygen", "-Y", "sign",
        "-f", str(key),
        "-n", "medusa-test",
        str(manifest)
    ], check=True)

    return tmp_path

def test_valid_signature(sealed):
    verify_seal(
        sealed, "TEST.sha256", "medusa-test"
    )

def test_modified_evidence(sealed):
    (sealed / "evidence.txt").write_text("Modified")

    with pytest.raises(subprocess.CalledProcessError):
        verify_seal(
            sealed, "TEST.sha256", "medusa-test"
        )

def test_wrong_namespace(sealed):
    with pytest.raises(subprocess.CalledProcessError):
        verify_seal(
            sealed, "TEST.sha256", "wrong-namespace"
        )
