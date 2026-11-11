"""Kiểm thử đăng nhập, phân quyền, CSRF, khoá tài khoản và header bảo mật (không cần Elasticsearch).

  python test_security.py
"""
import json
import tempfile
import unittest
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

import security as S


def make_app(tmp: Path):
    users = {"view": {"role": "viewer", **S.hash_password("viewer-pass-1")},
             "ana": {"role": "analyst", **S.hash_password("analyst-pass-1")},
             "boss": {"role": "admin", **S.hash_password("admin-pass-1")}}
    (tmp / "users.json").write_text(json.dumps(users), encoding="utf-8")
    sec = S.Security(tmp / "users.json", tmp / "access.log")
    app = FastAPI()
    sec.install(app, [("POST", "/api/alerts/status", "analyst"), ("POST", "/api/admin", "admin")])

    @app.get("/api/data")
    def data(request: Request):
        return {"user": request.state.user}

    @app.post("/api/alerts/status")
    def status(request: Request):
        return {"actor": request.state.user}

    @app.post("/api/admin")
    def admin():
        return {"ok": True}

    @app.get("/")
    def index():
        return {"page": True}
    return app, sec


class TestSecurity(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.app, self.sec = make_app(self.tmp)
        self.c = TestClient(self.app)

    def login(self, user, pw):
        return self.c.post("/api/login", json={"username": user, "password": pw})

    def test_password_hash_is_salted(self):
        a, b = S.hash_password("same"), S.hash_password("same")
        self.assertNotEqual(a["hash"], b["hash"])
        self.assertTrue(S.verify_password("same", a))
        self.assertFalse(S.verify_password("other", a))

    def test_api_requires_login(self):
        self.assertEqual(self.c.get("/api/data").status_code, 401)
        self.assertEqual(self.c.get("/api/session").status_code, 401)

    def test_static_page_is_public_with_headers(self):
        r = self.c.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("script-src 'self'", r.headers["content-security-policy"])
        self.assertEqual(r.headers["x-frame-options"], "DENY")

    def test_wrong_password(self):
        self.assertEqual(self.login("ana", "nope").status_code, 401)
        self.assertEqual(self.login("ghost", "nope").status_code, 401)

    def test_login_sets_httponly_cookie_and_session(self):
        r = self.login("ana", "analyst-pass-1")
        self.assertEqual(r.status_code, 200)
        self.assertIn("httponly", r.headers["set-cookie"].lower())
        self.assertIn("samesite=strict", r.headers["set-cookie"].lower())
        self.assertEqual(self.c.get("/api/data").json()["user"], "ana")
        self.assertEqual(self.c.get("/api/session").json()["role"], "analyst")

    def test_post_needs_csrf(self):
        csrf = self.login("ana", "analyst-pass-1").json()["csrf"]
        self.assertEqual(self.c.post("/api/alerts/status").status_code, 403)
        self.assertEqual(self.c.post("/api/alerts/status", headers={"X-CSRF-Token": "wrong"}).status_code, 403)
        r = self.c.post("/api/alerts/status", headers={"X-CSRF-Token": csrf})
        self.assertEqual(r.json()["actor"], "ana")

    def test_roles(self):
        csrf = self.login("view", "viewer-pass-1").json()["csrf"]
        self.assertEqual(self.c.get("/api/data").status_code, 200)
        self.assertEqual(self.c.post("/api/alerts/status", headers={"X-CSRF-Token": csrf}).status_code, 403)
        csrf = self.login("ana", "analyst-pass-1").json()["csrf"]
        self.assertEqual(self.c.post("/api/admin", headers={"X-CSRF-Token": csrf}).status_code, 403)
        csrf = self.login("boss", "admin-pass-1").json()["csrf"]
        self.assertEqual(self.c.post("/api/admin", headers={"X-CSRF-Token": csrf}).status_code, 200)

    def test_lockout_after_failures(self):
        for _ in range(S.MAX_FAIL):
            self.login("ana", "bad")
        self.assertEqual(self.login("ana", "analyst-pass-1").status_code, 429)

    def test_logout_ends_session(self):
        csrf = self.login("ana", "analyst-pass-1").json()["csrf"]
        self.c.post("/api/logout", headers={"X-CSRF-Token": csrf})
        self.assertEqual(self.c.get("/api/data").status_code, 401)

    def test_access_log_is_written_without_passwords(self):
        self.login("ana", "bad")
        self.login("ana", "analyst-pass-1")
        text = (self.tmp / "access.log").read_text(encoding="utf-8")
        events = [json.loads(x)["event"] for x in text.splitlines()]
        self.assertEqual(events, ["login_failed", "login"])
        self.assertNotIn("analyst-pass-1", text)


if __name__ == "__main__":
    unittest.main()
