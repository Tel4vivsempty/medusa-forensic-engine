"""Adaptador financiero local de TEL4VIV."""

import argparse
import hashlib
import json
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path

D = Decimal
CENT = D("0.01")


def money(value):
    n = D(str(value))
    if not n.is_finite():
        raise ValueError("INVALID_AMOUNT")
    if n != n.quantize(CENT):
        raise ValueError("INVALID_PRECISION")
    return n.quantize(CENT)


def reconcile(data):
    if data.get("schema") != "tel4viv.finance.audit.v1":
        raise ValueError("UNKNOWN_SCHEMA")

    fields = [
        "saldo_anterior",
        "saldo_reportado",
        "compras",
        "pagos",
        "intereses",
        "comisiones",
        "iva"
    ]

    v = {k: money(data[k]) for k in fields}

    for k in fields[2:]:
        if v[k] < 0:
            raise ValueError("NEGATIVE_MOVEMENT")

    costs = (
        v["intereses"]
        + v["comisiones"]
        + v["iva"]
    )

    expected = (
        v["saldo_anterior"]
        + v["compras"]
        + costs
        - v["pagos"]
    )

    delta = v["saldo_reportado"] - expected
    growth = v["saldo_reportado"] - v["saldo_anterior"]

    alerts = []

    if delta != 0:
        alerts.append("BALANCE_MISMATCH")

    if costs > v["pagos"]:
        alerts.append("COSTS_EXCEED_PAYMENTS")

    if v["compras"] == 0 and growth > 0:
        alerts.append("DEBT_GROWTH_WITHOUT_PURCHASES")

    return {
        "schema": "tel4viv.finance.result.v1",
        "domain": "CREDIT",
        "currency": "MXN",
        "reported_balance": str(v["saldo_reportado"]),
        "expected_balance": str(expected),
        "difference": str(delta),
        "financial_costs": str(costs),
        "debt_growth": str(growth),
        "alerts": alerts,
        "scope": "BASIC_STATEMENT_RECONCILIATION",
        "contract_verified": False,
        "fraud_confirmed": False,
        "decision": "HUMAN_REVIEW",
        "automatic_action": False
    }


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--case", type=Path, required=True)
    p.add_argument("--document", type=Path, required=True)
    p.add_argument("--sha256", required=True)
    p.add_argument("--case-sha256", required=True)
    a = p.parse_args(argv)

    try:
        from .tel4viv_local import read_bytes

        raw = read_bytes(a.case)
        case_digest = hashlib.sha256(raw).hexdigest()
        if case_digest != a.case_sha256.lower():
            raise ValueError("CASE_HASH_MISMATCH")
        data = json.loads(raw)
        h = hashlib.sha256()

        with a.document.open("rb") as f:
            for block in iter(lambda: f.read(1048576), b""):
                h.update(block)

        digest = h.hexdigest()

        if digest != a.sha256.lower():
            raise ValueError("DOCUMENT_HASH_MISMATCH")

        if data["sha256"] != digest:
            raise ValueError("CASE_DOCUMENT_MISMATCH")

        report = reconcile(data)
        report["case_integrity"] = "MATCH"
        report["case_sha256"] = case_digest
        report["document_integrity"] = "MATCH"
        report["source_authenticity_verified"] = False

        print(json.dumps(report, indent=2))
        return 0

    except (ValueError, KeyError, TypeError,
            ArithmeticError, OSError):
        print("FINANCIAL_VALIDATION_FAILED")
        return 2
