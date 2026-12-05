from io import BytesIO
from zipfile import ZipFile

import pytest

from test_signed_neural_report import report_case
from test_verified_neural import signed_case, binaries

TOKEN = "test-token-" + "a" * 40
AUTH = ("medusa", TOKEN)


@pytest.fixture
def client(report_case):
    from citizen_report_web import create_app

    app = create_app(lambda: report_case, TOKEN)
    app.testing = True
    return app.test_client()


def test_dashboard(client):
    r = client.get("/", auth=AUTH)
    assert r.status_code == 200
    assert b"HUMAN_REVIEW" in r.data
    assert b"JESSA" in r.data


def test_download(client, report_case):
    r = client.get("/download", auth=AUTH)
    assert r.status_code == 200
    assert r.mimetype == "application/zip"

    with ZipFile(BytesIO(r.data)) as z:
        assert z.read("report.json") == report_case[0]
        assert z.read("report.sig") == report_case[1]


@pytest.mark.parametrize("route", ["/", "/download"])
def test_unauthorized(client, route):
    assert client.get(route).status_code == 401


def test_wrong_password(client):
    r = client.get("/", auth=("medusa", "wrong"))
    assert r.status_code == 401


def test_security_headers(client):
    r = client.get("/", auth=AUTH)
    assert r.headers["Cache-Control"] == "no-store"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'none'" in r.headers[
        "Content-Security-Policy"
    ]


@pytest.mark.parametrize("route", ["/", "/download"])
def test_tampered_report(report_case, route):
    from citizen_report_web import create_app

    doc, sig, pub, trusted, context = report_case
    altered = (doc + b"ALTERED", sig, pub, trusted, context)

    app = create_app(lambda: altered, TOKEN)
    r = app.test_client().get(route, auth=AUTH)

    assert r.status_code == 422


def test_weak_token():
    from citizen_report_web import create_app

    with pytest.raises(ValueError, match="WEAK_ACCESS_TOKEN"):
        create_app(lambda: None, "1234")


def test_external_host(client):
    r = client.get("/", auth=AUTH,
                   headers={"Host": "external.example"})
    assert r.status_code == 400


def test_no_access_before_authentication():
    from citizen_report_web import create_app

    def forbidden_loader():
        pytest.fail("Unauthorized report access")

    app = create_app(forbidden_loader, TOKEN)
    assert app.test_client().get("/").status_code == 401
