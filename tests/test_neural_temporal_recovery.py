import hashlib
import os
import sqlite3
import shutil
import subprocess
from pathlib import Path
from contextlib import closing

import pytest

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "core/neural"


@pytest.fixture(scope="module")
def binaries(tmp_path_factory):
    build = tmp_path_factory.mktemp("neural")
    cxx = shutil.which("clang++") or shutil.which("g++")
    assert cxx, "C++ compiler required"

    flags = ["-O2"]

    if os.environ.get("MEDUSA_SANITIZE") == "1":
        flags = [
            "-O1", "-g",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            "-fno-sanitize-recover=all"
        ]

    for source in sorted(CORE.glob("*.cpp")):
        subprocess.run(
            [cxx, "-std=c++17", *flags,
             str(source), "-lsqlite3",
             "-o", str(build / source.stem)],
            check=True,
            timeout=120
        )
    return build


@pytest.mark.parametrize("name,expected", [
    ("evidence_graph", "SELFTEST OK"),
    ("trust_engine", "SELFTEST OK"),
    ("neural_engine", "Integration: OK"),
])
def test_native_engines(binaries, name, expected):
    result = subprocess.run(
        [str(binaries / name)],
        capture_output=True,
        text=True,
        check=True,
        timeout=15
    )
    assert expected in result.stdout


@pytest.mark.parametrize("a,b,expected", [
    ("A", "B", "BEFORE"),
    ("B", "A", "AFTER"),
    ("A", "C", "OVERLAP_OR_UNCERTAIN"),
    ("A", "D", "UNKNOWN"),
])
def test_temporal_bridge(
    binaries, tmp_path, monkeypatch, a, b, expected
):
    monkeypatch.syspath_prepend(str(ROOT / "engine"))
    import jessa_bridge as jessa

    monkeypatch.setattr(
        jessa, "BINARY", binaries / "sqlite_engine"
    )

    db = tmp_path / "synthetic.db"

    with closing(sqlite3.connect(db)) as con:
        con.execute("PRAGMA foreign_keys=ON")
        con.executescript(
            (CORE / "schema.sql").read_text()
        )

        for name in "ABCD":
            con.execute(
                """INSERT INTO evidence
                (id,sha256,source,stance,registered_at)
                VALUES (?,?,?,?,?)""",
                (name,
                 hashlib.sha256(name.encode()).hexdigest(),
                 "synthetic-" + name,
                 1 if name == "A" else -1,
                 "2026-12-05T12:00:00+00:00")
            )

        for name,start,end in [
            ("A","10:00","10:10"),
            ("B","11:00","11:10"),
            ("C","10:05","10:15")
        ]:
            con.execute(
                "INSERT INTO temporal_events VALUES (?,?,?,?)",
                (name,
                 f"2026-12-05T{start}:00+00:00",
                 f"2026-12-05T{end}:00+00:00",
                 "2026-12-05T12:00:00+00:00")
            )
        con.commit()

    before = hashlib.sha256(db.read_bytes()).hexdigest()
    report = jessa.build_report(db, a, b)

    assert report["temporal"]["relation"] == expected
    assert report["database_integrity"] == "OK"
    assert report["decision"] == "HUMAN_REVIEW"
    assert report["automatic_action"] is False
    assert before == hashlib.sha256(db.read_bytes()).hexdigest()
