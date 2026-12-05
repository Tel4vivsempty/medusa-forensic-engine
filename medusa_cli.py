# medusa_cli.py
# Medusa CLI - auditor defensivo local
# Solo audita archivos que tu ya tienes. No intercepta, no envia nada.
# Todo veredicto queda en PENDIENTE para revision humana.

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CORE_BIN = ROOT / "medusa_core"

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

def cmd_hash(args):
    p = Path(args.archivo)
    if not p.exists():
        print(f"[ERROR] No existe: {p}")
        return 1
    print(f"FILE: {p}")
    print(f"SHA256: {sha256_file(p)}")
    return 0

def cmd_audit(args):
    p = Path(args.archivo)
    if not p.exists():
        print(f"[ERROR] No existe: {p}")
        return 1
    try:
        sys.path.insert(0, str(ROOT))
        from engine.medusa_pipeline import analizar
        resultado = analizar(
            str(p),
            baseline=args.baseline,
            eventos=args.eventos,
        )
        print(json.dumps(resultado, indent=2, ensure_ascii=False))
        print("\n[OK] Auditoria terminada. Veredicto: no automatico, revision humana PENDIENTE")
        return 0
    except Exception as e:
        print(f"[INFO] Pipeline completo no disponible, uso modo basico: {e}")
    resultado = {
        "schema": "medusa_pipeline_v1",
        "archivo": str(p),
        "sha256": sha256_file(p),
        "size": p.stat().st_size,
        "revision_humana": "PENDIENTE",
        "veredicto": "no_automatico",
    }
    print(json.dumps(resultado, indent=2, ensure_ascii=False))
    return 0

def cmd_debate(args):
    try:
        sys.path.insert(0, str(ROOT))
        from engine.debate import debatir
        ejemplo = [
            {"nombre": "A_strict", "veredicto": "smishing", "confianza": 0.92, "evidencia": {"link_sin_http": True}},
            {"nombre": "B_permissive", "veredicto": "limpio", "confianza": 0.61, "evidencia": {"link_sin_http": False}},
            {"nombre": "C_offline", "veredicto": "smishing", "confianza": 0.85, "evidencia": {"link_sin_http": True}},
        ]
        print(json.dumps(debatir(ejemplo), indent=2, ensure_ascii=False))
    except Exception as e:
        print(f"[ERROR] No pude cargar engine/debate.py: {e}")
        return 1
    return 0

def cmd_status(args):
    print("=== MEDUSA STATUS ===")
    print(f"ROOT: {ROOT}")
    print(f"Core C++ compilado: {'SI' if CORE_BIN.exists() else 'NO, compila con: g++ -std=c++17 core/medusa_core.cpp -lcrypto -o medusa_core'}")
    for f in ["engine/debate.py", "engine/medusa_pipeline.py", "engine/audit_chain.py", "engine/evidence_gate.py", "engine/medusa_note.py", "engine/rulepack_loader.py", "engine/academic_audit.py"]:
        print(f"{'OK' if (ROOT / f).exists() else 'FALTA'} {f}")
    print("\nRecuerda: cada variante es una hipotesis. Solo gana la que tiene evidencia + hash.")
    return 0

def main():
    parser = argparse.ArgumentParser(prog="medusa", description="Medusa - auditor forense defensivo local")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_hash = sub.add_parser("hash", help="Solo calcula SHA256 de un archivo")
    p_hash.add_argument("archivo")
    p_hash.set_defaults(func=cmd_hash)

    p_audit = sub.add_parser("audit", help="Audita un archivo con tu pipeline")
    p_audit.add_argument("archivo")
    p_audit.add_argument("--baseline", default=None, help="Archivo baseline para comparar cadena")
    p_audit.add_argument("--eventos", default=None, help="Archivo de eventos para verificar cadena")
    p_audit.set_defaults(func=cmd_audit)

    p_debate = sub.add_parser("debate", help="Corre el ejemplo de debate de 3 variantes")
    p_debate.set_defaults(func=cmd_debate)

    p_status = sub.add_parser("status", help="Ve que modulos tienes y si el core esta compilado")
    p_status.set_defaults(func=cmd_status)

    args = parser.parse_args()
    return args.func(args)

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except EOFError:
        print("\n[Medusa] EOF detectado, cerrando limpio")
    except KeyboardInterrupt:
        print("\n[Medusa] Cancelado por ti")
