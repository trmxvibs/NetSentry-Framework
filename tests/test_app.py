import os
import tempfile
import unittest

import app as netsentry_app


class TestAppSecurityAndRoutes(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_app.db")
        netsentry_app.app.config["TESTING"] = True
        netsentry_app.app.config["DB_NAME"] = self.db_path
        netsentry_app.init_db_secure(self.db_path)
        self.client = netsentry_app.app.test_client()

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_protected_routes_require_login(self):
        for route in ["/", "/api/scans", "/api/me"]:
            resp = self.client.get(route)
            self.assertEqual(resp.status_code, 302)
            self.assertIn("/login", resp.headers.get("Location", ""))

    def test_login_and_access_scans(self):
        resp = self.client.post(
            "/login",
            data={"username": "lokesh", "password": "lokesh"},
            follow_redirects=False,
        )
        self.assertEqual(resp.status_code, 302)

        scans_resp = self.client.get("/api/scans")
        self.assertEqual(scans_resp.status_code, 200)
        self.assertEqual(scans_resp.get_json(), [])

    def test_execute_blocks_non_allowlisted_commands(self):
        self.client.post("/login", data={"username": "lokesh", "password": "lokesh"})
        resp = self.client.post("/execute", json={"cmd": "python -c 'print(1)'"})
        self.assertEqual(resp.status_code, 403)
        self.assertIn("COMMAND BLOCKED", resp.get_json()["output"])

    def test_execute_rejects_empty_command(self):
        self.client.post("/login", data={"username": "lokesh", "password": "lokesh"})
        resp = self.client.post("/execute", json={"cmd": "   "})
        self.assertEqual(resp.status_code, 400)


if __name__ == "__main__":
    unittest.main()
