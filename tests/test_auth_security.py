import os
import unittest
import importlib.util

from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]

class AuthenticationTests(unittest.TestCase):

    def test_variants(self):
        for path in sorted(
            (ROOT / "engine/variants").glob("app_*.py")
        ):
            with self.subTest(variant=path.name):

                spec = importlib.util.spec_from_file_location(
                    path.stem, path
                )
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)

                client = module.app.test_client()

                endpoints = [
                    ("GET", "/api/evidence"),
                    ("POST", "/api/internal/audit")
                ]

                for rule in module.app.url_map.iter_rules():
                    if rule.endpoint == "knowledge":
                        endpoints.append(("GET", rule.rule))
                    if rule.endpoint == "audit_sms":
                        endpoints.append(("POST", rule.rule))

                for method, endpoint in endpoints:
                    with patch.dict(os.environ, {
                        "MEDUSA_AUTH_TOKEN": ""
                    }):
                        response = client.open(
                            endpoint, method=method
                        )
                        self.assertEqual(response.status_code, 401)

                    with patch.dict(os.environ, {
                        "MEDUSA_AUTH_TOKEN": "test-only-token"
                    }):
                        for headers in (
                            {},
                            {"X-Medusa-Auth": "incorrect"}
                        ):
                            response = client.open(
                                endpoint, method=method,
                                headers=headers
                            )
                            self.assertEqual(
                                response.status_code, 401
                            )

                with patch.dict(os.environ, {
                    "MEDUSA_AUTH_TOKEN": "test-only-token"
                }):
                    response = client.get("/api/stockdata")
                    self.assertEqual(response.status_code, 200)
                    self.assertNotIn(
                        b"test-only-token", response.data
                    )

                    with patch.object(
                        module.glob, "glob", return_value=[]
                    ):
                        response = client.get(
                            "/api/evidence",
                            headers={
                                "X-Medusa-Auth": "test-only-token"
                            }
                        )
                        self.assertEqual(response.status_code, 200)

if __name__ == "__main__":
    unittest.main()
