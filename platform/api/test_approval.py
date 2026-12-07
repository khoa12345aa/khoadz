"""Kiểm thử duyệt hai người, IOC và nhật ký kiểm toán (không cần Elasticsearch: ES giả trong bộ nhớ).

  python -m unittest test_approval
"""
import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TMP = Path(tempfile.mkdtemp())
os.environ.update({"ELASTIC_USER": "test", "ELASTIC_PASSWORD": "test-only", "LLM_API_KEY": "", "AUDIT_STORE": "off",
                   "USERS_FILE": str(TMP / "users.json"), "ES_URL": "https://127.0.0.1:9"})

import approval as AP  # noqa: E402
import security as S  # noqa: E402

INC_ID = "11111111-1111-5111-8111-111111111111"
T0 = "2026-12-08T00:00:00Z"


def incident():
    import actions as ACT
    inc = {"incident_id": INC_ID, "event": {"dataset": "lanl"}, "entity": {"type": "host", "id": "C17693"}, "day": 13,
           "visible_at": "2026-10-15T00:00:00Z", "risk": {"score": 69.5, "rank": 1}, "status": "new",
           "playbook": {"kind": "lanl_lateral_movement", "confidence": 0.98, "containment": True}}
    inc["actions"] = [ACT.action(INC_ID, "block_host", "C17693", "x", by="playbook", at=inc["visible_at"]),
                      ACT.action(INC_ID, "monitor_account", "U1@DOM1", "x", by="playbook", at=inc["visible_at"])]
    return inc


class TestWorkflow(unittest.TestCase):
    def setUp(self):
        self.inc = incident()
        self.block = self.inc["actions"][0]["action_id"]
        self.monitor = self.inc["actions"][1]["action_id"]

    def test_two_person_rule(self):
        inc, a = AP.submit(self.inc, self.block, "ana", "analyst", T0)
        self.assertEqual(a["status"], "pending")
        self.assertEqual(self.inc["actions"][0]["status"], "proposed")  # không sửa đối số
        with self.assertRaises(AP.Forbidden):
            AP.decide(inc, self.block, "approved", "ana", "analyst", T0)        # analyst không duyệt được
        inc2, _ = AP.submit(self.inc, self.block, "lead1", "lead", T0)
        with self.assertRaises(AP.Forbidden):
            AP.decide(inc2, self.block, "approved", "lead1", "lead", T0)        # không tự duyệt cái mình gửi
        inc3, a3, ioc = AP.decide(inc, self.block, "approved", "lead1", "lead", T0, "ok")
        self.assertEqual(a3["status"], "approved")
        self.assertEqual(ioc["indicator"], {"type": "host", "value": "C17693"})
        self.assertEqual((ioc["approved_by"], ioc["proposed_by"]), ("lead1", "ana"))
        with self.assertRaises(AP.Conflict):
            AP.decide(inc3, self.block, "rejected", "boss", "admin", T0, "no")  # đã chốt

    def test_own_proposal_cannot_be_approved(self):
        inc, a = AP.add_action(self.inc, "block_host", "C999", "lead1", "lead", T0, "thêm")
        inc, _ = AP.submit(inc, a["action_id"], "ana", "analyst", T0)
        with self.assertRaises(AP.Forbidden):
            AP.decide(inc, a["action_id"], "approved", "lead1", "lead", T0)
        _, _, ioc = AP.decide(inc, a["action_id"], "approved", "boss", "admin", T0)
        self.assertIsNotNone(ioc)

    def test_reject_needs_note_and_no_ioc(self):
        inc, _ = AP.submit(self.inc, self.block, "ana", "analyst", T0)
        with self.assertRaises(ValueError):
            AP.decide(inc, self.block, "rejected", "lead1", "lead", T0, "")
        _, a, ioc = AP.decide(inc, self.block, "rejected", "lead1", "lead", T0, "lành tính")
        self.assertEqual(a["status"], "rejected")
        self.assertIsNone(ioc)

    def test_non_impact_needs_no_lead(self):
        _, a = AP.submit(self.inc, self.monitor, "ana", "analyst", T0)
        self.assertEqual(a["status"], "approved")
        with self.assertRaises(AP.Forbidden):
            AP.submit(self.inc, self.monitor, "v", "viewer", T0)

    def test_ioc_valid_from_replay(self):
        inc, _ = AP.submit(self.inc, self.block, "ana", "analyst", T0)
        _, _, ioc = AP.decide(inc, self.block, "approved", "lead1", "lead", T0, replay_at="2026-10-16T03:00:00Z")
        self.assertEqual(ioc["valid_from"], "2026-10-16T03:00:00Z")
        _, _, ioc = AP.decide(inc, self.block, "approved", "lead1", "lead", T0, replay_at="2026-10-14T00:00:00Z")
        self.assertEqual(ioc["valid_from"], "2026-10-15T00:00:00Z")  # không sớm hơn lúc incident hiện ra

    def test_unknown_action_type_and_d3fend(self):
        with self.assertRaises(ValueError):
            AP.add_action(self.inc, "wipe_disk", "C1", "ana", "analyst", T0)

    def test_verdict(self):
        inc, _ = AP.submit(self.inc, self.block, "ana", "analyst", T0)
        self.assertEqual(AP.set_verdict(inc, "true_positive", "ana", "analyst", T0)["status"], "investigating")
        self.assertEqual(AP.set_verdict(self.inc, "false_positive", "ana", "analyst", T0)["status"], "closed")
        with self.assertRaises(ValueError):
            AP.set_verdict(self.inc, "maybe", "ana", "analyst", T0)

    def test_response_times(self):
        inc, _ = AP.submit(self.inc, self.block, "ana", "analyst", T0, replay_at="2026-10-15T02:00:00Z")
        inc, _, _ = AP.decide(inc, self.block, "approved", "lead1", "lead", T0, replay_at="2026-10-15T05:00:00Z")
        inc = AP.set_verdict(inc, "true_positive", "ana", "analyst", T0, replay_at="2026-10-15T08:00:00Z")
        untouched = incident()
        r = AP.response_times([inc, untouched])
        self.assertEqual((r["mtta"]["n"], r["mtta"]["median_hours"]), (1, 2.0))          # visible_at 00:00 -> 02:00
        self.assertEqual((r["mttr"]["n"], r["mttr"]["median_hours"]), (1, 8.0))
        self.assertEqual((r["approval_wait"]["n"], r["approval_wait"]["median_hours"]), (1, 3.0))
        no_replay, _ = AP.submit(self.inc, self.block, "ana", "analyst", T0)               # làm ngoài chế độ phát lại: không tính
        self.assertEqual(AP.response_times([no_replay])["mtta"]["n"], 0)

    def test_revoke_ioc(self):
        ioc = {"ioc_id": "x", "active": True, "note": None}
        with self.assertRaises(AP.Forbidden):
            AP.revoke_ioc(ioc, "ana", "analyst", T0, "sai")
        self.assertFalse(AP.revoke_ioc(ioc, "lead1", "lead", T0, "nhầm")["active"])


class FakeES:
    """Đủ cho các endpoint /api/soc/*: get, index (có kiểm tra phiên bản), search trả mọi tài liệu của index."""

    def __init__(self):
        self.docs, self.seq = {}, 0

    def get(self, index, id):
        from elasticsearch import NotFoundError
        if (index, id) not in self.docs:
            raise NotFoundError("not found", _meta(404), {})
        src, seq = self.docs[(index, id)]
        return {"_source": copy.deepcopy(src), "_seq_no": seq, "_primary_term": 1}

    def index(self, index, id, document, refresh=None, if_seq_no=None, if_primary_term=None):
        from elasticsearch import ConflictError
        if if_seq_no is not None and self.docs.get((index, id), (None, -1))[1] != if_seq_no:
            raise ConflictError("version conflict", _meta(409), {})
        self.seq += 1
        self.docs[(index, id)] = (copy.deepcopy(document), self.seq)
        return {"result": "updated"}

    def search(self, index, **kw):
        return {"hits": {"total": {"value": 0}, "hits": [{"_source": copy.deepcopy(s)} for (i, _), (s, _) in self.docs.items() if i == index]}}


def _meta(status):
    from elastic_transport import ApiResponseMeta, HttpHeaders
    return ApiResponseMeta(status=status, http_version="1.1", headers=HttpHeaders(), duration=0.0, node=None)


class TestApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        users = {u: {"role": r, **S.hash_password(f"{u}-password-1")} for u, r in
                 (("view", "viewer"), ("ana", "analyst"), ("ana2", "analyst"), ("lead1", "lead"), ("boss", "admin"))}
        (TMP / "users.json").write_text(json.dumps(users), encoding="utf-8")
        import main
        sys.path.insert(0, str(HERE.parent / "siem"))
        import audit as A
        cls.main, cls.A = main, A
        cls.audit_path = TMP / "audit.jsonl"
        main.AUDIT = A.AuditLog(A.FileStore(cls.audit_path))
        main.SEC.audit = main.AUDIT

    def setUp(self):
        from fastapi.testclient import TestClient
        self.es = FakeES()
        self.main.es = self.es
        self.es.index("soc-incidents", INC_ID, incident())
        self.inc = incident()
        self.block = self.inc["actions"][0]["action_id"]
        self.clients = {}
        self.TC = TestClient

    def as_(self, user):
        if user not in self.clients:
            c = self.TC(self.main.app)
            r = c.post("/api/login", json={"username": user, "password": f"{user}-password-1"})
            self.assertEqual(r.status_code, 200, r.text)
            c.headers["X-CSRF-Token"] = r.json()["csrf"]
            self.clients[user] = c
        return self.clients[user]

    def test_flow_and_audit(self):
        url = f"/api/soc/incidents/{INC_ID}/actions/{self.block}/submit"
        self.assertEqual(self.as_("view").post(url, json={}).status_code, 403)
        self.assertEqual(self.as_("ana").post(url, json={"note": "chặn", "asof": 14 * 86400 + 7200}).status_code, 200)
        dec = f"/api/soc/approvals/{INC_ID}/{self.block}"
        self.assertEqual(self.as_("ana2").post(dec, json={"decision": "approved"}).status_code, 403)   # analyst khác: thiếu vai trò
        r = self.as_("lead1").post(dec, json={"decision": "approved", "note": "đồng ý", "asof": 14 * 86400 + 9000})
        self.assertEqual(r.status_code, 200, r.text)
        ioc = r.json()["ioc"]
        self.assertEqual(ioc["valid_from"], "2026-10-15T02:30:00Z")
        self.assertIn(("soc-ioc", ioc["ioc_id"]), self.es.docs)
        self.assertEqual(self.as_("boss").post(dec, json={"decision": "approved"}).status_code, 409)  # đã chốt
        self.assertEqual(self.as_("ana").get("/api/soc/audit").status_code, 403)
        a = self.as_("lead1").get("/api/soc/audit").json()
        self.assertTrue(a["chain_ok"])
        acts = [x["action"] for x in a["rows"]]
        for step in ("action_submitted", "action_approved", "ioc_created", "forbidden"):
            self.assertIn(step, acts)

    def test_self_approval_blocked_and_audited(self):
        self.as_("lead1").post(f"/api/soc/incidents/{INC_ID}/actions/{self.block}/submit", json={})
        r = self.as_("lead1").post(f"/api/soc/approvals/{INC_ID}/{self.block}", json={"decision": "approved"})
        self.assertEqual(r.status_code, 403)
        recs = self.A.FileStore(self.audit_path).all()
        self.assertTrue(any(x["action"] == "action_decided" and x["outcome"] == "failure" for x in recs))
        self.assertEqual(self.as_("boss").post(f"/api/soc/approvals/{INC_ID}/{self.block}", json={"decision": "approved"}).status_code, 200)

    def test_stale_write_rejected(self):
        src, ver = self.main._get_incident(INC_ID)
        self.es.index("soc-incidents", INC_ID, src)  # người khác ghi trước
        from fastapi import HTTPException
        with self.assertRaises(HTTPException) as e:
            self.main._save_incident(src, ver)
        self.assertEqual(e.exception.status_code, 409)

    def test_ioc_revoke_lead_only(self):
        self.as_("ana").post(f"/api/soc/incidents/{INC_ID}/actions/{self.block}/submit", json={})
        ioc = self.as_("lead1").post(f"/api/soc/approvals/{INC_ID}/{self.block}", json={"decision": "approved"}).json()["ioc"]
        url = f"/api/soc/ioc/{ioc['ioc_id']}/revoke"
        self.assertEqual(self.as_("ana").post(url, json={"note": "x"}).status_code, 403)
        self.assertEqual(self.as_("lead1").post(url, json={"note": ""}).status_code, 400)
        r = self.as_("lead1").post(url, json={"note": "nhầm máy"})
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.json()["active"])

    def test_approval_queue_lead_only(self):
        self.assertEqual(self.as_("ana").get("/api/soc/approvals").status_code, 403)
        self.assertEqual(self.as_("view").get("/api/soc/approvals").status_code, 403)
        self.assertEqual(self.as_("lead1").get("/api/soc/approvals").status_code, 200)

    def test_audit_tamper_detected(self):
        self.as_("ana").post(f"/api/soc/incidents/{INC_ID}/actions/{self.block}/submit", json={"note": "gốc"})
        lines = self.audit_path.read_text(encoding="utf-8").splitlines()
        rec = json.loads(lines[-1])
        rec["actor"] = "someone-else"  # sửa trực tiếp file, như người có quyền ghi đè
        self.audit_path.write_text("\n".join(lines[:-1] + [json.dumps(rec, ensure_ascii=False)]) + "\n", encoding="utf-8")
        a = self.as_("lead1").get("/api/soc/audit").json()
        self.assertFalse(a["chain_ok"])
        self.audit_path.unlink()  # các test sau bắt đầu chuỗi mới
        self.main.AUDIT._head = None

    def test_add_action_checks_catalogue(self):
        url = f"/api/soc/incidents/{INC_ID}/actions"
        self.assertEqual(self.as_("ana").post(url, json={"type": "wipe_disk", "target": "C1"}).status_code, 400)
        r = self.as_("ana").post(url, json={"type": "revoke_credentials", "target": "U5@DOM1"})
        self.assertEqual((r.status_code, r.json()["d3fend"]), (200, "D3-CR"))
        self.assertEqual(self.as_("ana").post(url, json={"type": "revoke_credentials", "target": "U5@DOM1"}).status_code, 409)


if __name__ == "__main__":
    unittest.main()
