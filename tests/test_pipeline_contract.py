import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_full_pipeline_from_clean_process(tmp_path):
    p = tmp_path / "synthetic.py"
    p.write_text("resultado = 25\n")

    r = subprocess.run(
        [
            sys.executable,
            str(ROOT / "tel4viv.py"),
            "medusa", "audit", str(p)
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30
    )

    assert r.returncode == 0, r.stderr
    assert "uso modo basico" not in r.stdout

    report, _ = json.JSONDecoder().raw_decode(
        r.stdout.lstrip()
    )

    assert report["schema"] == "medusa.pipeline.v1"

    assert report["evidence_gate"]["sha256"] == (
        hashlib.sha256(p.read_bytes()).hexdigest()
    )

    assert report["rulepack"]["rulepack"] == "MEDUSA-PY-001"
    assert report["revision_humana"] == "PENDIENTE"
    assert report["veredicto"] == "no_automatico"
