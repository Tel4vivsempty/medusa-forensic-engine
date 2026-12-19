import json
import hashlib
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import medusa_cli

from engine import jessa_interpreter as j

ROOT = Path(__file__).resolve().parents[1]


def report():
    return {
        "schema": "medusa.jessa.v1",
        "database_integrity": "OK",
        "automatic_action": False,
        "neural": {
            "nodes": 4,
            "relations": 3,
            "groups": 2,
            "support": 1,
            "oppose": 1,
            "mixed": 0,
            "unresolved": 0,
            "contradictions": 1
        },
        "temporal": {"relation": "BEFORE"}
    }


@pytest.mark.parametrize("relation,label", [
    ("BEFORE", "Anterior"),
    ("AFTER", "Posterior"),
    ("UNKNOWN", "Desconocida"),
    ("OVERLAP_OR_UNCERTAIN",
     "Solapamiento o incertidumbre")
])
def test_interpreter_temporal(relation, label):
    r = report()
    r["temporal"]["relation"] = relation

    out = j.interpret(r)

    assert out["cronologia"] == label
    assert out["decision"] == "REVISION_HUMANA"
    assert out["autenticidad"] == "No establecida"
    assert out["contradicciones"] == 1


@pytest.mark.parametrize("field,value,error", [
    ("schema", "invalid", "Invalid schema"),
    ("database_integrity", "FAIL", "Invalid database"),
    ("automatic_action", True, "Unexpected action"),
    ("nodes", -1, "Invalid count"),
    ("support", True, "Invalid count"),
    ("groups", 3, "Invalid groups"),
    ("nodes", 1, "Invalid nodes")
])
def test_interpreter_rejects(field, value, error):
    r = report()

    if field in r:
        r[field] = value
    else:
        r["neural"][field] = value

    with pytest.raises(ValueError, match=error):
        j.interpret(r)


def test_invalid_temporal_relation():
    r = report()
    r["temporal"]["relation"] = "INVALID"

    with pytest.raises(KeyError):
        j.interpret(r)


@pytest.mark.parametrize("status,lines,error", [
    (200, [b'{"response":"synthetic","done":true}'], None),
    (503, [], "Ollama HTTP 503"),
    (200, [b'{"error":"synthetic failure"}'], "synthetic failure"),
    (200, [b'{"response":"partial"}'], "Incomplete generation")
])
def test_ollama_transport(
    monkeypatch, capsys, status, lines, error
):
    conn = MagicMock()
    response = MagicMock()

    response.status = status
    response.__iter__.return_value = iter(lines)
    conn.getresponse.return_value = response

    monkeypatch.setattr(
        j.http.client,
        "HTTPConnection",
        lambda *a, **kw: conn
    )

    if error:
        with pytest.raises(RuntimeError, match=error):
            j.cognitive(j.interpret(report()))
    else:
        assert j.cognitive(j.interpret(report())) == ""
        assert capsys.readouterr().out == "synthetic"

    conn.close.assert_called_once()


@pytest.mark.parametrize("action", ["hash", "audit"])
def test_medusa_missing_file(tmp_path, action):
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "tel4viv.py"),
            "medusa", action,
            str(tmp_path / "missing.txt")
        ],
        capture_output=True,
        text=True,
        timeout=15
    )

    assert result.returncode == 1
    assert "No existe" in result.stdout


def test_medusa_basic_fallback(
    tmp_path, monkeypatch, capsys
):
    from engine import medusa_pipeline

    def unavailable(*args, **kwargs):
        raise RuntimeError("Synthetic failure")

    monkeypatch.setattr(
        medusa_pipeline, "analizar", unavailable
    )

    p = tmp_path / "synthetic.txt"
    p.write_bytes(b"TEL4VIV QUALITY")

    args = SimpleNamespace(
        archivo=str(p),
        baseline=None,
        eventos=None
    )

    assert medusa_cli.cmd_audit(args) == 0

    text = capsys.readouterr().out
    data = json.loads(text[text.index("{"):])

    assert data["sha256"] == hashlib.sha256(
        p.read_bytes()
    ).hexdigest()

    assert data["revision_humana"] == "PENDIENTE"
    assert data["veredicto"] == "no_automatico"


def test_medusa_status():
    r = subprocess.run(
        [
            sys.executable,
            str(ROOT / "tel4viv.py"),
            "medusa", "status"
        ],
        capture_output=True,
        text=True,
        timeout=15
    )

    assert r.returncode == 0
    assert "MEDUSA STATUS" in r.stdout
    assert "OK engine/evidence_gate.py" in r.stdout
