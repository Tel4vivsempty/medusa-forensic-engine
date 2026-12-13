import hashlib
import json
import pytest

from engine.credit_audit import reconcile, main

def sample():
    return {
        "schema": "tel4viv.finance.audit.v1",
        "saldo_anterior": "1000.00",
        "saldo_reportado": "1050.00",
        "compras": "0.00",
        "pagos": "100.00",
        "intereses": "120.00",
        "comisiones": "20.00",
        "iva": "10.00"
    }

def test_reconciliation():
    r = reconcile(sample())
    assert r["difference"] == "0.00"
    assert r["expected_balance"] == "1050.00"

def test_cost_alert():
    r = reconcile(sample())
    assert "COSTS_EXCEED_PAYMENTS" in r["alerts"]

def test_debt_growth():
    r = reconcile(sample())
    assert "DEBT_GROWTH_WITHOUT_PURCHASES" in r["alerts"]

def test_balance_mismatch():
    data = sample()
    data["saldo_reportado"] = "1100.00"
    r = reconcile(data)
    assert r["difference"] == "50.00"
    assert "BALANCE_MISMATCH" in r["alerts"]

@pytest.mark.parametrize(
    "value",
    ["NaN", "Infinity", "-100", "0.001"]
)
def test_invalid_amount(value):
    data = sample()
    data["pagos"] = value
    with pytest.raises(ValueError):
        reconcile(data)

def test_human_review():
    r = reconcile(sample())
    assert r["decision"] == "HUMAN_REVIEW"
    assert r["fraud_confirmed"] is False
    assert r["automatic_action"] is False

@pytest.mark.parametrize(
    "alteration",
    ["none", "document", "case"]
)
def test_integrity(tmp_path, alteration):
    doc = tmp_path / "synthetic.txt"
    doc.write_bytes(b"SYNTHETIC EVIDENCE")

    digest = hashlib.sha256(doc.read_bytes()).hexdigest()

    data = sample()
    data["sha256"] = digest

    case = tmp_path / "case.json"
    case.write_text(json.dumps(data))

    case_digest = hashlib.sha256(
        case.read_bytes()
    ).hexdigest()

    if alteration == "document":
        doc.write_bytes(b"ALTERED")

    if alteration == "case":
        data["pagos"] = "50.00"
        case.write_text(json.dumps(data))

    result = main([
        "--case", str(case),
        "--document", str(doc),
        "--sha256", digest,
        "--case-sha256", case_digest
    ])

    assert result == (0 if alteration == "none" else 2)
