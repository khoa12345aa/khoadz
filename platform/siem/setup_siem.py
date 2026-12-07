"""Cài nền SIEM trên Elasticsearch: index template, index, vai trò và tài khoản quyền tối thiểu.

Chạy được nhiều lần, không xoá dữ liệu. Dùng tài khoản elastic (chỉ ở bước này).
Mật khẩu lấy từ biến môi trường, không ghi vào file, không in ra:
  ELASTIC_PASSWORD        mật khẩu elastic
  SOC_PIPELINE_PASSWORD   mật khẩu đặt cho tài khoản soc_pipeline (>= 12 ký tự)
  SOC_APP_PASSWORD        mật khẩu đặt cho tài khoản soc_app (>= 12 ký tự)
  ES_URL, ES_CA_CERT      địa chỉ ES và chứng chỉ CA để kiểm tra TLS

  python setup_siem.py --dry-run     # chỉ in các bước
  python setup_siem.py
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from roles import MIN_PASSWORD, ROLES, USERS, problems

HERE = Path(__file__).resolve().parent
TEMPLATES = HERE / "templates"
INDICES = ("soc-events-lanl", "soc-events-cert", "soc-alerts", "soc-incidents", "soc-ioc", "soc-audit")


def templates() -> dict[str, dict]:
    return {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted(TEMPLATES.glob("*.json"))}


def plan(passwords: dict[str, str]) -> list[tuple[str, str, dict | None]]:
    """Danh sách (method, path, body) theo thứ tự: template -> index -> vai trò -> tài khoản."""
    steps = [("PUT", f"/_index_template/{name}", body) for name, body in templates().items()]
    steps += [("PUT", f"/{i}", None) for i in INDICES]
    steps += [("PUT", f"/_security/role/{name}", body) for name, body in ROLES.items()]
    for user, (role, _) in USERS.items():
        steps.append(("PUT", f"/_security/user/{user}", {"password": passwords[user], "roles": [role],
                                                         "full_name": f"SOC {role}", "metadata": {"managed_by": "setup_siem.py"}}))
    return steps


def masked(body: dict | None) -> str:
    if body is None:
        return ""
    return json.dumps({k: ("***" if k == "password" else v) for k, v in body.items()}, ensure_ascii=False)[:160]


def read_passwords(environ=os.environ) -> dict[str, str]:
    out, missing = {}, []
    for user, (_, var) in USERS.items():
        v = environ.get(var, "")
        if len(v) < MIN_PASSWORD:
            missing.append(f"{var} (>= {MIN_PASSWORD} characters)")
        out[user] = v
    if missing:
        raise SystemExit("Set environment variables: " + ", ".join(missing))
    return out


def connect(user: str, password: str):
    from elasticsearch import Elasticsearch

    ca = os.environ.get("ES_CA_CERT")
    tls = {"ca_certs": ca} if ca else {"verify_certs": False, "ssl_show_warn": False}
    if not ca:
        print("WARNING: ES_CA_CERT is not set, TLS certificate is NOT verified", file=sys.stderr)
    return Elasticsearch(os.environ.get("ES_URL", "https://192.168.157.134:9200"), basic_auth=(user, password),
                         request_timeout=60, **tls)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    bad = problems()
    if bad:
        raise SystemExit("Role definitions violate least privilege:\n  " + "\n  ".join(bad))
    pw = {u: "***" for u in USERS} if a.dry_run else read_passwords()
    steps = plan(pw)
    if a.dry_run:
        for m, p, b in steps:
            print(f"{m} {p} {masked(b)}")
        return
    if not os.environ.get("ELASTIC_PASSWORD"):
        raise SystemExit("Set ELASTIC_PASSWORD (elastic superuser, used only for setup)")
    from elasticsearch import ApiError

    es = connect("elastic", os.environ["ELASTIC_PASSWORD"])
    for m, p, b in steps:
        try:
            es.perform_request(m, p, body=b, headers={"content-type": "application/json", "accept": "application/json"})
            print(f"ok    {m} {p}")
        except ApiError as e:
            if e.meta.status == 400 and "resource_already_exists" in str(e):
                print(f"exist {m} {p}")
            else:
                raise SystemExit(f"FAILED {m} {p}: {e}") from None
    print("Done. Next: python verify_siem.py")


if __name__ == "__main__":
    main()
