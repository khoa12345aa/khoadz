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

    def test_session_fixation(self):
        """Mã phiên có trước khi đăng nhập (kể cả mã của phiên hợp lệ khác) không dùng được sau khi đăng nhập."""
        first = self.login("ana", "analyst-pass-1")
        old_tok, old_csrf = self.c.cookies.get(S.COOKIE), first.json()["csrf"]
        second = self.login("ana", "analyst-pass-1")
        new_tok = self.c.cookies.get(S.COOKIE)
        self.assertNotEqual(old_tok, new_tok)
        self.assertNotEqual(old_csrf, second.json()["csrf"])
        self.assertNotIn(old_tok, self.sec.sessions)
        other = TestClient(self.app, cookies={S.COOKIE: old_tok})
        self.assertEqual(other.get("/api/data").status_code, 401)

    def test_lockout_lasts_15_minutes(self):
        self.assertEqual((S.MAX_FAIL, S.LOCK_SECONDS), (5, 900))
        for _ in range(S.MAX_FAIL):
            self.login("ana", "bad")
        until = self.sec.locked["ana"]
        self.assertAlmostEqual(until - __import__("time").time(), 900, delta=5)
        self.sec.locked["ana"] = until - 899.0 - 60  # đã qua 15 phút
        self.assertEqual(self.login("ana", "analyst-pass-1").status_code, 200)

    def test_csp_has_no_unsafe_inline(self):
        csp = self.c.get("/").headers["content-security-policy"]
        self.assertNotIn("unsafe-inline", csp)
        self.assertNotIn("unsafe-eval", csp)
        self.assertIn("frame-ancestors 'none'", csp)

    def test_web_has_no_inline_style_or_script(self):
        """CSP chặn style/script inline: giao diện không được dùng thuộc tính style, thẻ <style>, <script> inline hay onclick=."""
        web = Path(__file__).resolve().parents[1] / "web"
        import re
        for f in ("index.html", "app.js"):
            text = (web / f).read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"\sstyle\s*=", text), f)
            self.assertIsNone(re.search(r"<style[\s>]", text), f)
            self.assertIsNone(re.search(r"\son[a-z]+\s*=\s*[\"']", text), f)
        self.assertIsNone(re.search(r"<script(?![^>]*\ssrc=)[^>]*>", (web / "index.html").read_text(encoding="utf-8")))
        self.assertNotIn("setAttribute('style'", (web / "app.js").read_text(encoding="utf-8"))

    def test_lead_role_ranks(self):
        self.assertEqual(S.ROLES, ("viewer", "analyst", "lead", "admin"))
        self.assertTrue(S.RANK["analyst"] < S.RANK["lead"] < S.RANK["admin"])


if __name__ == "__main__":
    unittest.main()
