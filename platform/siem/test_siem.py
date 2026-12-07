"""Test offline cho nền SIEM (không cần Elasticsearch): chuẩn hoá ECS khớp mapping strict, không có nhãn,
bảng trường của API đọc được log ECS, quyền tối thiểu, chuỗi băm kiểm toán, script cài đặt.

  python -m unittest test_siem
Dữ liệu mẫu là giả lập (mã nhân viên AAA0001...), không lấy từ CERT.
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "api"))

import audit as A  # noqa: E402
import ecs  # noqa: E402
import evidence as Ev  # noqa: E402
import logic as L  # noqa: E402
import roles as R  # noqa: E402
import setup_siem as S  # noqa: E402

BASE = datetime(2026, 10, 1, tzinfo=timezone.utc)


def mapping(name: str) -> dict:
    return json.loads((HERE / "templates" / f"{name}.json").read_text(encoding="utf-8"))["template"]["mappings"]["properties"]


def unmapped(doc: dict, props: dict, prefix: str = "") -> list[str]:
    """Các đường dẫn trong doc không có trong mapping (mapping strict sẽ từ chối)."""
    out = []
    for k, v in doc.items():
        if k not in props:
            out.append(prefix + k)
        elif isinstance(v, dict) and "properties" in props[k]:
            out += unmapped(v, props[k]["properties"], prefix + k + ".")
        elif isinstance(v, dict) and props[k].get("type") != "object":
            out.append(prefix + k + " (object into non-object)")
    return out


def lanl_row(**kw) -> dict:
    r = {"time": 9 * 3600 + 5, "user": "U20@DOM1", "dst_user": "U20@DOM1", "src_comp": "C17", "dst_comp": "C42",
         "auth_type": "NTLM", "logon_type": "Network", "auth_orient": "LogOn", "success": True, "day": 0}
    r.update(kw)
    return r


CERT = {
    "logon": {"id": "{A1}", "date": "01/02/2010 06:50:00", "user": "AAA0001", "pc": "PC-0001", "activity": "Logon"},
    "device": {"id": "{A2}", "date": "01/09/2010 22:10:00", "user": "AAA0001", "pc": "PC-0001", "activity": "Connect"},
    "file": {"id": "{A3}", "date": "01/04/2010 10:00:00", "user": "AAA0001", "pc": "PC-0001", "filename": "REPORT.PDF", "content": "x" * 999},
    "email": {"id": "{A4}", "date": "01/04/2010 11:00:00", "user": "AAA0001", "pc": "PC-0001",
              "to": "a.b@dtaa.com;x@example.net", "cc": "", "bcc": "y@example.org", "from": "aaa@dtaa.com",
              "size": "1200", "attachments": "2", "content": "secret words"},
    "http": {"id": "{A5}", "date": "01/04/2010 12:00:00", "user": "AAA0001", "pc": "PC-0001",
             "url": "http://Rare-Site.com:8080/a/b.htm", "content": "words"},
}


class TestECS(unittest.TestCase):
    def test_lanl_fits_strict_mapping(self):
        doc = ecs.lanl_auth(lanl_row(), BASE)
        self.assertEqual(unmapped(doc, mapping("soc-events-lanl")), [])

    def test_lanl_fields(self):
        d = ecs.lanl_auth(lanl_row(), BASE)
        self.assertEqual(d["@timestamp"], "2026-10-01T09:00:05Z")
        self.assertEqual((d["user"]["id"], d["user"]["domain"]), ("U20", "DOM1"))
        self.assertEqual((d["event"]["action"], d["event"]["outcome"]), ("logon", "success"))
        self.assertTrue(d["soc"]["remote"])
        self.assertFalse(d["soc"]["off_hours"])  # 9h nằm trong giờ làm việc (8-18) như ml/src/features.py
        self.assertTrue(ecs.lanl_auth(lanl_row(time=7 * 3600), BASE)["soc"]["off_hours"])
        self.assertTrue(ecs.lanl_auth(lanl_row(time=18 * 3600), BASE)["soc"]["off_hours"])
        f = ecs.lanl_auth(lanl_row(success=False, auth_orient="LogOff"), BASE)
        self.assertEqual((f["event"]["outcome"], f["event"]["type"]), ("failure", ["end"]))

    def test_account_types(self):
        self.assertEqual(ecs.account_type("C101$@DOM1"), "machine")
        self.assertEqual(ecs.account_type("NETWORK SERVICE@C2956"), "service")
        self.assertEqual(ecs.account_type("U20@DOM1"), "user")
        d = ecs.lanl_auth(lanl_row(src_comp="C1", dst_comp="C1", dst_user="SYSTEM@C1"), BASE)
        self.assertFalse(d["soc"]["remote"])
        self.assertTrue(d["soc"]["identity_change"])
        self.assertFalse(ecs.lanl_auth(lanl_row(src_comp="?"), BASE)["soc"]["remote"])

    def test_no_label_even_if_input_has_one(self):
        d = ecs.lanl_auth(lanl_row(redteam=True, is_machine=False), BASE)
        self.assertNotIn("redteam", json.dumps(d))

    def test_cert_all_kinds_fit_mapping_and_drop_content(self):
        props = mapping("soc-events-cert")
        for kind, row in CERT.items():
            d = ecs.cert_event(kind, row, {"rare-site.com": 1} if kind == "http" else None)
            self.assertEqual(unmapped(d, props), [], kind)
            self.assertNotIn("content", json.dumps(d), kind)
            self.assertEqual(d["event"]["dataset"], f"cert.{kind}")

    def test_cert_enrichment(self):
        e = ecs.cert_event("email", CERT["email"])
        self.assertEqual((e["soc"]["recipients"], e["soc"]["external_recipients"]), (3, 2))
        self.assertTrue(e["soc"]["external_with_attachment"])
        self.assertEqual(e["cert"]["email"]["attachment_count"], 2)
        self.assertTrue(ecs.cert_event("logon", CERT["logon"])["soc"]["off_hours"])  # 6:50, trước 7h
        self.assertTrue(ecs.cert_event("device", CERT["device"])["soc"]["off_hours"])  # thứ bảy, 22h
        self.assertFalse(ecs.cert_event("file", CERT["file"])["soc"]["off_hours"])
        self.assertEqual(ecs.cert_event("file", CERT["file"])["file"]["extension"], "pdf")
        h = ecs.cert_event("http", CERT["http"], {"rare-site.com": 1})
        self.assertEqual((h["url"]["domain"], h["soc"]["domain_users_train"]), ("rare-site.com", 1))
        self.assertNotIn("domain_users_train", ecs.cert_event("http", CERT["http"])["soc"])
        with self.assertRaises(ValueError):
            ecs.cert_event("psychometric", CERT["logon"])

    def test_ids_stable(self):
        self.assertEqual(ecs.cert_id("logon", CERT["logon"]), ecs.cert_id("logon", dict(CERT["logon"])))
        self.assertNotEqual(ecs.cert_id("logon", CERT["logon"]), ecs.cert_id("device", CERT["logon"]))
        self.assertEqual(ecs.lanl_id(7), "lanl-7")


class TestFieldMap(unittest.TestCase):
    def tearDown(self):
        L.use_schema("legacy")

    def test_schema_for_index(self):
        self.assertEqual(L.schema_for("soc-events-lanl"), "ecs")
        self.assertEqual(L.schema_for("lanl-auth"), "legacy")

    def test_ecs_paths_exist_in_mapping(self):
        props = mapping("soc-events-lanl")
        for key, path in L.SCHEMAS["ecs"].items():
            node = {"properties": props}
            for part in path.split("."):
                node = node["properties"][part]
            self.assertIn("type", node, key)

    def test_flat_roundtrip_and_label_dropped(self):
        rows = [lanl_row(), lanl_row(time=9 * 3600 + 60, dst_comp="C99", auth_type="Kerberos", success=False),
                lanl_row(time=9 * 3600 + 90, dst_user="U77@DOM1")]
        L.use_schema("legacy")
        legacy = [L.flat({**r, "redteam": True}) for r in rows]
        self.assertTrue(all("redteam" not in x for x in legacy))
        L.use_schema("ecs")
        self.assertNotIn("redteam", L.LOG_FIELDS)
        flat = [L.flat(ecs.lanl_auth(r, BASE)) for r in rows]
        for a, b in zip(legacy, flat):
            self.assertEqual({k: a[k] for k in L.LOG_KEYS}, {k: b[k] for k in L.LOG_KEYS})
        # bằng chứng và dấu vết cho kết quả như nhau trên hai dạng index
        self.assertEqual(Ev.build_evidence(legacy, {}, "U20@DOM1"), Ev.build_evidence(flat, {}, "U20@DOM1"))
        self.assertEqual(L.build_trace(legacy, set(), "U20@DOM1"), L.build_trace(flat, set(), "U20@DOM1"))

    def test_queries_use_ecs_fields(self):
        L.use_schema("ecs")
        must, _ = L.filter_clauses([("src_comp", "C17")], [], L.LOG_FIELDS)
        self.assertEqual(must, [{"terms": {"source.address": ["C17"]}}])
        with self.assertRaises(ValueError):
            L.filter_clauses([("redteam", "true")], [], L.LOG_FIELDS)


class TestRoles(unittest.TestCase):
    def test_least_privilege(self):
        self.assertEqual(R.problems(), [])

    def test_matrix(self):
        self.assertEqual(R.privileges("soc_app", "soc-audit"), {"read", "create_doc"})
        self.assertEqual(R.privileges("soc_pipeline", "soc-audit"), set())
        self.assertEqual(R.privileges("soc_app", "lanl-auth"), set())
        self.assertEqual(R.privileges("soc_app", "soc-events-cert"), {"read"})
        self.assertIn("create_doc", R.privileges("soc_pipeline", "soc-events-cert"))
        self.assertNotIn("index", R.privileges("soc_pipeline", "soc-events-lanl"))

    def test_checker_catches_violations(self):
        old = [dict(g) for g in R.ROLES["soc_app"]["indices"]]
        try:
            R.ROLES["soc_app"]["indices"].append({"names": ["soc-audit"], "privileges": ["delete"]})
            self.assertTrue(any("forbidden" in p for p in R.problems()))
        finally:
            R.ROLES["soc_app"]["indices"][:] = old


class FakeConflictStore(A.FileStore):
    """Lần ghi đầu báo 409 như khi một tiến trình khác vừa ghi cùng seq."""

    def __init__(self, path):
        super().__init__(path)
        self.fail = True

    def create(self, rec):
        if self.fail:
            self.fail = False
            super().create(rec)  # tiến trình kia ghi trước
            e = Exception("conflict")
            e.status_code = 409
            raise e
        super().create(rec)


class TestAudit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "audit.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, n=5):
        log = A.AuditLog(A.FileStore(self.path))
        for i in range(n):
            log.write("alert_status", "khoa", role="analyst", target=f"id-{i}", status="approved")
        return A.FileStore(self.path).all()

    def test_chain_valid(self):
        recs = self.write()
        self.assertEqual([r["seq"] for r in recs], [1, 2, 3, 4, 5])
        self.assertEqual(recs[0]["prev_hash"], A.GENESIS)
        self.assertEqual(A.verify(recs), [])
        self.assertEqual(unmapped(recs[0], mapping("soc-audit")), [])

    def test_detects_modification(self):
        recs = self.write()
        recs[2]["detail"]["status"] = "rejected"
        self.assertTrue(any("modified" in p for p in A.verify(recs)))

    def test_detects_deletion(self):
        recs = self.write()
        del recs[1]
        probs = A.verify(recs)
        self.assertTrue(any("missing" in p for p in probs) and any("prev_hash" in p for p in probs))

    def test_detects_reordering_and_truncated_rehash(self):
        recs = self.write()
        recs[3]["outcome"] = "failure"
        recs[3]["hash"] = A.digest(recs[3])  # sửa và băm lại một bản: bản sau vẫn lộ
        self.assertTrue(any("seq 5" in p for p in A.verify(recs)))

    def test_resumes_after_restart(self):
        self.write(3)
        self.write(2)
        recs = A.FileStore(self.path).all()
        self.assertEqual([r["seq"] for r in recs], [1, 2, 3, 4, 5])
        self.assertEqual(A.verify(recs), [])

    def test_conflict_retry(self):
        store = FakeConflictStore(self.path)
        rec = A.AuditLog(store).write("login", "khoa")
        self.assertEqual(rec["seq"], 2)
        self.assertEqual(A.verify(A.FileStore(self.path).all()), [])

    def test_fallback_when_store_fails(self):
        class Down(A.FileStore):
            def create(self, rec):
                raise ConnectionError("es down")

        fb = Path(self.tmp.name) / "fallback.jsonl"
        A.AuditLog(Down(self.path), fallback=fb).write("login", "khoa")
        self.assertEqual(A.FileStore(fb).all()[0]["fallback_error"], "ConnectionError")
        with self.assertRaises(ConnectionError):
            A.AuditLog(Down(self.path)).write("login", "khoa")


class TestSecurityAudit(unittest.TestCase):
    def test_failed_login_is_audited(self):
        from fastapi import HTTPException

        import security

        with tempfile.TemporaryDirectory() as d:
            users = Path(d) / "users.json"
            users.write_text(json.dumps({"khoa": {**security.hash_password("correct horse 1"), "role": "analyst"}}), encoding="utf-8")
            log = A.AuditLog(A.FileStore(Path(d) / "audit.jsonl"))
            sec = security.Security(users_file=users, access_log=Path(d) / "access.log", audit=log)
            with self.assertRaises(HTTPException):
                sec.login("khoa", "wrong password", None)
            sec.login("khoa", "correct horse 1", None)
            recs = A.FileStore(Path(d) / "audit.jsonl").all()
            self.assertEqual([(r["action"], r["outcome"]) for r in recs], [("login_failed", "failure"), ("login", "success")])
            self.assertEqual(recs[1]["role"], "analyst")
            self.assertFalse((Path(d) / "access.log").exists())
            self.assertNotIn("correct horse", json.dumps(recs))


class TestSetup(unittest.TestCase):
    def test_plan_covers_everything(self):
        steps = S.plan({u: "x" * 12 for u in R.USERS})
        paths = [p for _, p, _ in steps]
        for name in S.INDICES:
            self.assertIn(f"/_index_template/{name}", paths)
            self.assertIn(f"/{name}", paths)
        for role in R.ROLES:
            self.assertIn(f"/_security/role/{role}", paths)
        self.assertLess(paths.index("/_index_template/soc-audit"), paths.index("/soc-audit"))

    def test_passwords_required_and_masked(self):
        with self.assertRaises(SystemExit):
            S.read_passwords({"SOC_APP_PASSWORD": "short", "SOC_PIPELINE_PASSWORD": "y" * 12})
        pw = S.read_passwords({"SOC_APP_PASSWORD": "a" * 12, "SOC_PIPELINE_PASSWORD": "b" * 12})
        body = [b for _, p, b in S.plan(pw) if p == "/_security/user/soc_app"][0]
        self.assertNotIn("a" * 12, S.masked(body))

    def test_templates_are_valid(self):
        for name, t in S.templates().items():
            self.assertEqual(t["template"]["settings"]["number_of_replicas"], 0, name)
            self.assertIn(t["template"]["mappings"]["dynamic"], ("strict", "false"), name)
        self.assertEqual(S.templates()["soc-audit"]["template"]["mappings"]["dynamic"], "strict")


if __name__ == "__main__":
    unittest.main()
