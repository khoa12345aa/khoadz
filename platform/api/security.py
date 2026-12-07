"""Đăng nhập, phân quyền, chống CSRF, header bảo mật và nhật ký truy cập cho API.

Tài khoản lưu ở platform/api/users.json (không commit), mật khẩu băm bằng scrypt có salt riêng.
Bốn vai trò, vai trò sau có mọi quyền của vai trò trước:
  viewer   chỉ xem
  analyst  đổi trạng thái alert, chạy Agent (khi alert chưa có kết quả), kết luận incident, đề xuất và gửi duyệt hành động
  lead     duyệt/từ chối hành động có tác động (không duyệt hành động do chính mình đề xuất/gửi), quản lý IOC, xem nhật ký kiểm toán
  admin    như lead, thêm chạy lại Agent dù đã có kết quả (tốn phí API)

Phiên đăng nhập giữ trong bộ nhớ, cookie HttpOnly + SameSite=Strict. Mọi request ghi (POST) phải kèm
header X-CSRF-Token khớp với phiên. Sai mật khẩu 5 lần trong 15 phút thì khoá tài khoản đó 15 phút.
Mỗi lần đăng nhập cấp mã phiên và mã CSRF mới, huỷ mã phiên cũ trình duyệt đang giữ (chống session fixation).
Sự kiện đăng nhập, đăng xuất, từ chối quyền được ghi vào nhật ký kiểm toán chỉ ghi thêm, nối chuỗi băm
(platform/siem/audit.py: index soc-audit hoặc file), hoặc access.log nếu không cấu hình nhật ký kiểm toán.

Tạo tài khoản:
  python security.py add <tên> <viewer|analyst|lead|admin>     # hỏi mật khẩu, không hiện trên màn hình
  python security.py list
"""
from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import secrets
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

HERE = Path(__file__).resolve().parent
USERS_FILE = HERE / "users.json"
ACCESS_LOG = HERE / "access.log"
ROLES = ("viewer", "analyst", "lead", "admin")
RANK = {r: i for i, r in enumerate(ROLES)}
COOKIE = "ueba_session"
SESSION_TTL = 8 * 3600
MAX_FAIL, FAIL_WINDOW, LOCK_SECONDS = 5, 900, 900  # 5 lần sai trong 15 phút -> khoá 15 phút
PUBLIC = {"/api/login", "/api/session"}
MIN_PASSWORD = 10
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; "
       "font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
       "base-uri 'none'; form-action 'self'")
HEADERS = {"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
           "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}


class Login(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


def hash_password(password: str, salt: bytes | None = None) -> dict:
    salt = salt or secrets.token_bytes(16)
    h = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return {"salt": salt.hex(), "hash": h.hex()}


def verify_password(password: str, rec: dict) -> bool:
    h = hash_password(password, bytes.fromhex(rec["salt"]))["hash"]
    return hmac.compare_digest(h, rec["hash"])


class Security:
    def __init__(self, users_file: Path = USERS_FILE, access_log: Path = ACCESS_LOG, secure_cookie: bool = False, audit=None):
        self.users_file, self.access_log, self.secure_cookie = Path(users_file), Path(access_log), secure_cookie
        self.audit = audit  # AuditLog (platform/siem/audit.py) hoặc None
        self.sessions: dict[str, dict] = {}
        self.fails: dict[str, list[float]] = {}
        self.locked: dict[str, float] = {}
        self.lock = threading.Lock()
        # Băm giả để thời gian trả lời như nhau khi tên đăng nhập không tồn tại
        self._dummy = hash_password(secrets.token_hex(8))

    def users(self) -> dict:
        return json.loads(self.users_file.read_text(encoding="utf-8")) if self.users_file.exists() else {}

    def log(self, event: str, user: str, request: Request | None = None, **extra):
        ip = request.client.host if request and request.client else None
        if self.audit is not None:
            outcome = "failure" if event in ("login_failed", "login_locked", "forbidden", "csrf_rejected") else "success"
            self.audit.write(event, user, role=extra.pop("role", None), target=extra.pop("path", None), outcome=outcome, ip=ip, **extra)
            return
        rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": event, "user": user,
               "ip": request.client.host if request and request.client else None, **extra}
        with self.lock, self.access_log.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def session(self, request: Request) -> dict | None:
        tok = request.cookies.get(COOKIE)
        s = self.sessions.get(tok) if tok else None
        if s and s["exp"] < time.time():
            self.sessions.pop(tok, None)
            return None
        return s

    def login(self, name: str, password: str, request: Request) -> tuple[str, dict]:
        now = time.time()
        old = request.cookies.get(COOKIE) if request is not None else None
        if old:  # chống session fixation: mã phiên có sẵn trước khi đăng nhập không bao giờ được dùng tiếp
            with self.lock:
                self.sessions.pop(old, None)
        with self.lock:
            if self.locked.get(name, 0) > now:
                locked = True
            else:
                locked = False
                self.locked.pop(name, None)
        if locked:
            self.log("login_locked", name, request)
            raise HTTPException(429, "Too many failed attempts, try again in a few minutes")
        rec = self.users().get(name)
        ok = verify_password(password, rec) if rec else (verify_password(password, self._dummy) and False)
        if not ok:
            with self.lock:
                f = [t for t in self.fails.get(name, []) if t > now - FAIL_WINDOW] + [now]
                self.fails[name] = f
                if len(f) >= MAX_FAIL:
                    self.locked[name], self.fails[name] = now + LOCK_SECONDS, []
            self.log("login_failed", name, request)
            raise HTTPException(401, "Wrong username or password")
        tok = secrets.token_urlsafe(32)
        s = {"user": name, "role": rec["role"], "csrf": secrets.token_urlsafe(32), "exp": now + SESSION_TTL}
        with self.lock:
            self.fails.pop(name, None)
            self.sessions[tok] = s
        self.log("login", name, request, role=rec["role"])
        return tok, s

    def install(self, app: FastAPI, permissions: list[tuple[str, str, str]]):
        """permissions: danh sách (method, tiền tố đường dẫn, vai trò tối thiểu), xét theo thứ tự, khớp đầu tiên thắng.
        Mọi /api/* không khớp quy tắc nào cần ít nhất viewer."""
        sec = self

        @app.middleware("http")
        async def guard(request: Request, call_next):
            path, method = request.url.path, request.method
            if path.startswith("/api/") and path not in PUBLIC:
                s = sec.session(request)
                if s is None:
                    resp = JSONResponse({"detail": "Login required"}, status_code=401)
                else:
                    need = next((r for m, p, r in permissions if m == method and path.startswith(p)), "viewer")
                    if RANK[s["role"]] < RANK[need]:
                        sec.log("forbidden", s["user"], request, path=path, need=need)
                        resp = JSONResponse({"detail": f"Requires role {need}"}, status_code=403)
                    elif method not in ("GET", "HEAD") and not hmac.compare_digest(request.headers.get("x-csrf-token", ""), s["csrf"]):
                        sec.log("csrf_rejected", s["user"], request, path=path)
                        resp = JSONResponse({"detail": "Invalid CSRF token"}, status_code=403)
                    else:
                        request.state.user, request.state.role = s["user"], s["role"]
                        resp = await call_next(request)
            else:
                resp = await call_next(request)
            for k, v in HEADERS.items():
                resp.headers.setdefault(k, v)
            return resp

        @app.post("/api/login")
        def login(body: Login, request: Request):
            tok, s = sec.login(body.username.strip(), body.password, request)
            resp = JSONResponse({"user": s["user"], "role": s["role"], "csrf": s["csrf"]})
            resp.set_cookie(COOKIE, tok, httponly=True, samesite="strict", secure=sec.secure_cookie, max_age=SESSION_TTL, path="/")
            return resp

        @app.get("/api/session")
        def session(request: Request):
            s = sec.session(request)
            if s is None:
                raise HTTPException(401, "Login required")
            return {"user": s["user"], "role": s["role"], "csrf": s["csrf"]}

        @app.post("/api/logout")
        def logout(request: Request):
            tok = request.cookies.get(COOKIE)
            s = sec.sessions.pop(tok, None) if tok else None
            if s:
                sec.log("logout", s["user"], request)
            resp = JSONResponse({"ok": True})
            resp.delete_cookie(COOKIE, path="/")
            return resp


def _cli():
    sys.stdout.reconfigure(encoding="utf-8")
    if len(sys.argv) >= 2 and sys.argv[1] == "list":
        for n, r in Security().users().items():
            print(n, r["role"])
        return
    if len(sys.argv) != 4 or sys.argv[1] != "add" or sys.argv[3] not in ROLES:
        sys.exit(__doc__)
    name, role = sys.argv[2].strip(), sys.argv[3]
    if not name or len(name) > 64 or any(c.isspace() for c in name):
        sys.exit("Tên đăng nhập không được trống, không có dấu cách, tối đa 64 ký tự")
    for _ in range(3):  # sai thì hỏi lại, tối đa 3 lần
        pw = getpass.getpass(f"Mật khẩu cho {name} (ít nhất {MIN_PASSWORD} ký tự, không hiện khi gõ): ")
        if len(pw) < MIN_PASSWORD:
            print(f"Mật khẩu mới có {len(pw)} ký tự, cần ít nhất {MIN_PASSWORD}. Nhập lại.")
            continue
        if pw != getpass.getpass("Nhập lại mật khẩu: "):
            print("Hai lần nhập không khớp. Nhập lại.")
            continue
        break
    else:
        sys.exit("Chưa tạo được tài khoản sau 3 lần thử")
    users = Security().users()
    users[name] = {"role": role, **hash_password(pw)}
    USERS_FILE.write_text(json.dumps(users, indent=2), encoding="utf-8")
    print(f"Đã lưu {name} ({role}) vào {USERS_FILE}")


if __name__ == "__main__":
    _cli()
