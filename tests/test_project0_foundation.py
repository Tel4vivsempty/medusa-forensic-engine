
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
M = json.loads(
    (ROOT / "project0/manifest.json").read_text()
)

def test_identity():
    assert M["name"] == "PROYECTO 0"

def test_master_registry():
    assert len(M["projects"]) == 26

def test_unique_identifiers():
    assert sorted(p["id"] for p in M["projects"]) == list(range(1, 27))

def test_unique_names():
    assert len({p["name"] for p in M["projects"]}) == 26

def test_layers():
    assert set(M["layers"]) == {"PERENNIS", "AEGIS"}

def test_engines():
    assert set(M["engines"]) == {"JESSA", "MEDUSA"}

def test_read_only():
    assert M["policy"]["read_only_default"] is True

def test_authorization():
    assert M["policy"]["authorization_required"] is True

def test_private_default():
    assert M["policy"]["automatic_publication"] is False

def test_human_review():
    assert M["policy"]["human_review"] is True

def test_disabled_by_default():
    assert all(not p["enabled"] for p in M["projects"])

def test_evidence_paths():
    for p in M["projects"]:
        for evidence in p["evidence"]:
            path = (ROOT / evidence).resolve()
            assert path.is_relative_to(ROOT)
            assert path.is_file()

def test_runtime_not_assumed():
    assert all(not p["runtime_verified"] for p in M["projects"])

def test_traffic_baseline():
    t = M["traffic_baseline"]
    assert t["clones"] >= t["unique_cloners"] >= 0
    assert t["views"] >= t["unique_visitors"] >= 0
