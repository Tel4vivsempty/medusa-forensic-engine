import os
import json
import hashlib

from pathlib import Path
from collections import Counter, defaultdict
from datetime import datetime, timezone

os.umask(0o077)

ROOT = Path.home() / ".medusa/threat_detection"

graphs = sorted(ROOT.glob("evidence_graph_*.json"))

if not graphs:
    raise SystemExit("GRAFO NO ENCONTRADO")

raw = graphs[-1].read_bytes()
graph = json.loads(raw)

assert graph["schema"] == 1

nodes = {n["id"]: n for n in graph["nodes"]}
edges = graph["edges"]

assert len(nodes) == len(graph["nodes"])

for e in edges:
    assert e["source"] in nodes
    assert e["target"] in nodes

unique_signals = defaultdict(list)
groups = defaultdict(set)

stats = Counter()
uncertain = []

STRUCTURAL = {
    "UNICODE",
    "BIDI",
    "SYNTAX"
}

for e in edges:

    relation = e["relation"]
    stats[relation] += 1

    if relation != "CONTAINS_INDICATOR":
        continue

    obs = nodes[e["source"]]
    indicator = nodes[e["target"]]

    assert obs["type"] == "observation"
    assert indicator["type"] == "indicator"

    fid = obs["file_id"]
    expected = obs.get("expected_sha256")
    original = obs.get("original_sha256")
    current = obs.get("current_sha256")

    category = indicator["category"]

    if not current or not expected or original != expected:
        uncertain.append(indicator["id"])
        continue

    version = (fid, expected, current)

    key = (*version, category)

    unique_signals[key].append(
        indicator["id"]
    )

    family = (
        "STRUCTURAL_REVIEW"
        if category in STRUCTURAL
        else category
    )

    groups[(*version, family)].add(category)

total_signals = stats["CONTAINS_INDICATOR"]

repeated = sum(
    len(items) - 1
    for items in unique_signals.values()
)

possible_dependencies = [
    {
        "file_id": key[0],
        "version_sha256": key[2],
        "family": key[3],
        "indicators": sorted(categories),
        "dependency": "POSSIBLE",
        "causality": "NOT_ESTABLISHED"
    }
    for key, categories in groups.items()
    if len(categories) > 1
]

sources = [
    n for n in nodes.values()
    if n["type"] == "source"
]

available = sum(
    n["status"] == "OK" for n in sources
)

limited = len(sources) - available

stamp = datetime.now(timezone.utc).strftime(
    "%Y%m%dT%H%M%S_%fZ"
)

report = {
    "schema": 1,
    "source_graph_sha256": hashlib.sha256(raw).hexdigest(),
    "indicator_nodes": total_signals,
    "distinct_signals_by_version": len(unique_signals),
    "repeated_observations": repeated,
    "provisional_groups": len(groups),
    "possible_dependencies": possible_dependencies,
    "non_comparable_indicators": len(uncertain),
    "sources_available": available,
    "sources_limited": limited,
    "independent_evidence_count": None,
    "causality_established": False,
    "malicious_activity": "NOT_DETERMINED",
    "decision": "HUMAN_REVIEW"
}

target = ROOT / f"independence_{stamp}.json"

with target.open("x") as f:
    json.dump(report, f, indent=2)

target.chmod(0o600)

print("=== TRINITY INDEPENDENCE ENGINE V0.5 ===")
print("NODOS DEL GRAFO:", len(nodes))
print("INDICADORES OBSERVADOS:", total_signals)
print("INDICADORES DISTINTOS:", len(unique_signals))
print("OBSERVACIONES REPETIDAS:", repeated)
print("GRUPOS PROVISIONALES:", len(groups))
print("DEPENDENCIAS POSIBLES:", len(possible_dependencies))
print("NO COMPARABLES:", len(uncertain))

print("\n=== CORRELACIONES ===")

for item in possible_dependencies:
    print(
        item["file_id"],
        ",".join(item["indicators"]),
        "DEPENDENCIA_POSIBLE"
    )

print("\n=== EVIDENCE GATE ===")
print("FUENTES DISPONIBLES:", available)
print("FUENTES LIMITADAS:", limited)
print("INDEPENDENCIA CONFIRMADA: NO DETERMINADA")
print("CAUSALIDAD DEMOSTRADA: NO")
print("ACTIVIDAD MALICIOSA: NO DETERMINADA")
print("DECISION: HUMAN_REVIEW")
print("REPORTE PRIVADO: GUARDADO")
print("CONEXIONES EXTERNAS: 0")
print("PUBLICACION: BLOQUEADA")
