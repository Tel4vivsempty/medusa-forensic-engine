import hmac
import os

from flask import Flask, jsonify, request, send_from_directory
import pathlib, hashlib, sqlite3, glob
app=Flask(__name__)
VAULT=pathlib.Path("../.sys_core_vault")

@app.before_request
def enforce_authentication():
    protected = {
        "internal_audit", "evidence",
        "audit_sms", "knowledge"
    }

    if request.endpoint not in protected:
        return None

    expected = os.environ.get("MEDUSA_AUTH_TOKEN", "")
    supplied = request.headers.get("X-Medusa-Auth", "")

    if not expected or not supplied:
        return jsonify({"error": "unauthorized"}), 401

    if not hmac.compare_digest(
        supplied.encode("utf-8"),
        expected.encode("utf-8")
    ):
        return jsonify({"error": "unauthorized"}), 401


@app.route("/")
def index():
    return send_from_directory(".","index.html")

@app.route("/api/stockdata")
def stockdata():
    # Backend de stockdata - legitimo
    return jsonify({"source":"stockdata","status":"ok"})

@app.route("/api/internal/audit", methods=["POST"])
def internal_audit():
    data=request.json or {}
    # Audita cabeceras y flujos Tor recibidos
    from scripts.header_auditor import audit_headers
    from scripts.tor_flow_auditor import audit_tor_flow
    headers_raw=data.get("headers","")
    findings=audit_headers(headers_raw)
    return jsonify({"audit":"headers_tor","findings":findings,"vault_sealed":True})

@app.route("/api/evidence")
def evidence():
    files=glob.glob("../.sys_core_vault/*.sha256")
    return jsonify([pathlib.Path(f).read_text()[:200] for f in files[-20:]])


@app.route("/api/audit/sms", methods=["POST"])
def audit_sms():
    data = request.json or {}
    sender = data.get("sender","").strip()
    content = data.get("content","").strip()
    if not sender or not content:
        return jsonify({"error":"Falta sender y content"}), 400
    # importa detector
    import sys
    sys.path.append("../scripts")
    from smishing_detector import audit_sms as do_audit
    result = do_audit(sender, content)
    return jsonify(result)

if __name__=="__main__":
    app.run(host="127.0.0.1",port=5000,debug=False)
