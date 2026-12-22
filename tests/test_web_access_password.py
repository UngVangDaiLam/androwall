"""Đăng nhập tùy chọn của web: tắt mặc định, bật khi có APP_ACCESS_PASSWORD."""
import base64
import os
import tempfile
import unittest
from unittest.mock import patch


def basic(password, user="x"):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


class AccessPasswordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.boot = tempfile.TemporaryDirectory()
        cls.env = patch.dict(os.environ, {"SCAN_FOLDER": cls.boot.name, "MOBSF_API_KEY": ""})
        cls.env.start()
        from web.app import app
        cls.client = app.test_client()

    @classmethod
    def tearDownClass(cls):
        cls.env.stop()
        cls.boot.cleanup()

    def test_off_by_default(self):
        with patch.dict(os.environ, {"APP_ACCESS_PASSWORD": ""}):
            self.assertEqual(self.client.get("/about").status_code, 200)

    def test_requires_password_when_set(self):
        with patch.dict(os.environ, {"APP_ACCESS_PASSWORD": "mat-khau-thu"}):
            denied = self.client.get("/about")
            self.assertEqual(denied.status_code, 401)
            self.assertIn("Basic", denied.headers["WWW-Authenticate"])
            self.assertEqual(self.client.get("/about", headers=basic("sai")).status_code, 401)
            self.assertEqual(self.client.get("/about", headers=basic("mat-khau-thu")).status_code, 200)

    def test_write_routes_protected(self):
        with patch.dict(os.environ, {"APP_ACCESS_PASSWORD": "mat-khau-thu"}):
            self.assertEqual(self.client.post("/scan/apk").status_code, 401)
            self.assertEqual(self.client.delete("/file-manager/delete/apk/a.apk").status_code, 401)

    def test_health_stays_open(self):
        with patch.dict(os.environ, {"APP_ACCESS_PASSWORD": "mat-khau-thu"}):
            self.assertEqual(self.client.get("/api/health").status_code, 200)


if __name__ == "__main__":
    unittest.main()
