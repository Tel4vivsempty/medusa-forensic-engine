"""MEDUSA Citizen Web v0.11."""

import secrets
from io import BytesIO

from flask import (
    Flask, request, Response,
    render_template_string, send_file, abort
)

from citizen_signed_report import prepare_citizen_report


def create_app(report_loader, access_token):

    if len(access_token) < 32:
        raise ValueError("WEAK_ACCESS_TOKEN")

    app = Flask(__name__)
    app.config["TRUSTED_HOSTS"] = [
        "localhost", "127.0.0.1"
    ]

    @app.before_request
    def authenticate():
        auth = request.authorization

        if (
            auth is None
            or auth.type != "basic"
            or auth.username != "medusa"
            or not secrets.compare_digest(
                (auth.password or "").encode(),
                access_token.encode()
            )
        ):
            return Response(
                "Acceso restringido",
                401,
                {"WWW-Authenticate":
                 'Basic realm="MEDUSA"'}
            )

    @app.after_request
    def protect(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; "
            "base-uri 'none'; frame-ancestors 'none'"
        )
        return response

    def verified():
        try:
            return prepare_citizen_report(
                *report_loader()
            )
        except (ValueError, OSError, KeyError, TypeError):
            abort(422, "Informe no verificable")

    @app.get("/")
    def dashboard():
        summary, _ = verified()

        return render_template_string("""
        <!doctype html>
        <html lang="es">
        <meta charset="utf-8">
        <meta name="viewport"
              content="width=device-width, initial-scale=1">
        <title>MEDUSA Ciudadano</title>
        <body style="background:#172D49;color:white;
                     font-family:sans-serif;padding:24px">
        <h1>MEDUSA Ciudadano</h1>
        <h2 style="color:#89B4E7">JESSA</h2>
        <p style="color:#58D68D">
            Firma e integridad verificadas
        </p>
        <p>{{ summary.message }}</p>
        <p style="overflow-wrap:anywhere">
            SHA-256: {{ summary.report_sha256 }}
        </p>
        <p>Decision: HUMAN_REVIEW</p>
        <a style="color:#89B4E7" href="/download">
            Descargar informe firmado
        </a>
        </body>
        </html>
        """, summary=summary)

    @app.get("/download")
    def download():
        _, package = verified()

        return send_file(
            BytesIO(package),
            mimetype="application/zip",
            as_attachment=True,
            download_name="MEDUSA-report.zip"
        )

    return app
