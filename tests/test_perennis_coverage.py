import pytest

from engine.perennis_coverage import (
    validate_coverage, REQUIRED
)

def entry(name):
    return "a" * 64 + "  " + name + "\n"

def test_complete_coverage():
    name = "PROVENANCE.sha256"
    files = REQUIRED[name]
    text = "".join(entry(f) for f in sorted(files))
    assert validate_coverage(name, text) == files

def test_missing_file():
    with pytest.raises(ValueError):
        validate_coverage(
            "PROVENANCE.sha256",
            entry("RESUMEN.json")
        )

def test_extra_file():
    with pytest.raises(ValueError):
        validate_coverage(
            "NEXUS.sha256",
            entry("PROYECTO0_NEXUS_REAL.json")
            + entry("extra.txt")
        )

def test_duplicate_file():
    with pytest.raises(ValueError):
        validate_coverage(
            "TEST.sha256",
            entry("test.txt") * 2
        )

def test_path_traversal():
    with pytest.raises(ValueError):
        validate_coverage(
            "TEST.sha256",
            entry("../test.txt")
        )
