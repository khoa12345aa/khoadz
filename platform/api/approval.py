"""Quy trình duyệt hai người cho hành động ứng phó trên incident, và IOC sinh ra từ lượt duyệt.

Trạng thái hành động:
  proposed  (playbook hoặc analyst đề xuất)
    -> pending   analyst gửi duyệt (hành động có tác động)
    -> approved  hành động không có tác động (theo dõi): analyst xác nhận, không cần lead
  pending  -> approved | rejected   lead duyệt; người duyệt phải khác người gửi và người đề xuất
Lead duyệt "block_host" -> tạo IOC máy nguồn (index soc-ioc), luật IOC bắt mọi hoạt động sau đó từ máy này.
Không hành động nào được thực thi tự động: "approved" là quyết định, việc thực thi nằm ngoài hệ thống.

Các hàm ở đây không gọi Elasticsearch và không sửa đối số; main.py đọc incident, gọi hàm, ghi lại có kiểm tra phiên bản.
"""
from __future__ import annotations

import copy
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "playbook"))
import actions as ACT  # noqa: E402

RANK = {"viewer": 0, "analyst": 1, "lead": 2, "admin": 3}
VERDICTS = ("true_positive", "false_positive", "benign")
INCIDENT_STATUS = ("new", "investigating", "closed")
IOC_NS = uuid.UUID("7e2d4c1b-9a8f-4b3e-a6d5-c4b3a2918f7e")


class Forbidden(Exception):
    """Đúng vai trò nhưng vi phạm quy tắc (ví dụ tự duyệt)."""


class Conflict(Exception):
    """Hành động không ở trạng thái cho phép bước này."""


def _need(role: str, need: str):
    if RANK.get(role, -1) < RANK[need]:
        raise Forbidden(f"requires role {need}")


def _find(inc: dict, action_id: str) -> dict:
    for a in inc.get("actions") or []:
        if a["action_id"] == action_id:
            return a
    raise KeyError(f"action not found: {action_id}")


def _step(a: dict, step: str, actor: str, at: str, note: str, replay_at: str | None):
    a.setdefault("history", []).append({"step": step, "by": actor, "at": at, "note": note or None, "replay_at": replay_at})


def add_action(inc: dict, kind: str, target: str, actor: str, role: str, at: str, note: str = "", replay_at: str | None = None) -> tuple[dict, dict]:
    """Analyst đề xuất thêm một hành động (loại trong danh mục, D3FEND được kiểm tra)."""
    _need(role, "analyst")
    if not target or len(target) > 128:
        raise ValueError("invalid target")
    inc = copy.deepcopy(inc)
    a = ACT.action(inc["incident_id"], kind, target, note, by=actor, at=at)
    if any(x["action_id"] == a["action_id"] for x in inc.get("actions") or []):
        raise Conflict("this action already exists on the incident")
    _step(a, "proposed", actor, at, note, replay_at)
    inc.setdefault("actions", []).append(a)
    return inc, a


def submit(inc: dict, action_id: str, actor: str, role: str, at: str, note: str = "", replay_at: str | None = None) -> tuple[dict, dict]:
    """Analyst gửi hành động đi duyệt. Hành động không có tác động được xác nhận ngay."""
    _need(role, "analyst")
    inc = copy.deepcopy(inc)
    a = _find(inc, action_id)
    if a["status"] != "proposed":
        raise Conflict(f"action is {a['status']}, expected proposed")
    a["submitted"] = {"by": actor, "at": at, "note": note or None}
    if a.get("impact"):
        a["status"] = "pending"
        _step(a, "submitted", actor, at, note, replay_at)
    else:
        a["status"] = "approved"
        a["decision"] = {"value": "approved", "by": actor, "at": at, "note": "không có tác động, không cần lead duyệt"}
        _step(a, "acknowledged", actor, at, note, replay_at)
    if inc.get("status", "new") == "new":
        inc["status"] = "investigating"
    return inc, a


def decide(inc: dict, action_id: str, decision: str, actor: str, role: str, at: str, note: str = "",
           replay_at: str | None = None) -> tuple[dict, dict, dict | None]:
    """Lead duyệt hoặc từ chối. Trả (incident, hành động, IOC mới hoặc None)."""
    _need(role, "lead")
    if decision not in ("approved", "rejected"):
        raise ValueError("decision must be approved or rejected")
    inc = copy.deepcopy(inc)
    a = _find(inc, action_id)
    if a["status"] != "pending":
        raise Conflict(f"action is {a['status']}, expected pending")
    if actor in {a.get("submitted", {}).get("by"), a.get("proposed", {}).get("by")}:
        raise Forbidden("two-person rule: the approver must differ from the person who proposed or submitted the action")
    if decision == "rejected" and not note.strip():
        raise ValueError("a rejection needs a note")
    a["status"] = decision
    a["decision"] = {"value": decision, "by": actor, "at": at, "note": note or None}
    _step(a, decision, actor, at, note, replay_at)
    ioc = None
    if decision == "approved" and a["type"] == "block_host":
        ioc = ioc_doc(inc, a, actor, at, replay_at)
    return inc, a, ioc


def ioc_doc(inc: dict, a: dict, approver: str, at: str, replay_at: str | None) -> dict:
    """IOC máy nguồn; hiệu lực từ thời điểm duyệt (giờ phát lại nếu có), không sớm hơn lúc incident hiện ra."""
    valid = max(x for x in (replay_at, inc.get("visible_at")) if x) if (replay_at or inc.get("visible_at")) else at
    return {"@timestamp": at, "ioc_id": str(uuid.uuid5(IOC_NS, f"host|{a['target']}|{a['action_id']}")),
            "indicator": {"type": "host", "value": a["target"]}, "incident_id": inc["incident_id"], "action_id": a["action_id"],
            "approved_by": approver, "proposed_by": a.get("submitted", {}).get("by") or a["proposed"]["by"],
            "active": True, "valid_from": valid, "note": (a.get("decision") or {}).get("note")}


def set_verdict(inc: dict, value: str, actor: str, role: str, at: str, note: str = "", replay_at: str | None = None) -> dict:
    """Kết luận của analyst; incident đóng khi không còn hành động đang chờ duyệt."""
    _need(role, "analyst")
    if value not in VERDICTS:
        raise ValueError(f"verdict must be one of {VERDICTS}")
    inc = copy.deepcopy(inc)
    inc["verdict"] = {"value": value, "by": actor, "at": at, "note": note or None, "replay_at": replay_at}
    pending = any(a["status"] == "pending" for a in inc.get("actions") or [])
    inc["status"] = "investigating" if pending else "closed"
    return inc


def _ts(x: str | None) -> float | None:
    from datetime import datetime
    return datetime.fromisoformat(x.replace("Z", "+00:00")).timestamp() if x else None


def response_times(incidents: list[dict]) -> dict:
    """MTTA, MTTR, thời gian chờ lead, theo giờ phát lại (replay_at), mốc là lúc incident hiện ra (visible_at).
    MTTA: tới bước đầu tiên của người (gửi duyệt, xác nhận, đề xuất, kết luận). MTTR: tới lúc kết luận của incident đã đóng.
    Chờ lead: từ lúc analyst gửi duyệt tới lúc lead quyết định. Bước không có replay_at (làm ngoài chế độ phát lại) không được tính."""
    ack, res, wait = [], [], []
    for inc in incidents:
        t0 = _ts(inc.get("visible_at"))
        steps = [_ts(h.get("replay_at")) for a in inc.get("actions") or [] for h in a.get("history") or []
                 if h.get("by") != "playbook" and h.get("replay_at")]
        v = inc.get("verdict") or {}
        if v.get("replay_at"):
            steps.append(_ts(v["replay_at"]))
        if t0 is not None and steps:
            ack.append(max(0.0, min(steps) - t0))
        if t0 is not None and inc.get("status") == "closed" and v.get("replay_at"):
            res.append(max(0.0, _ts(v["replay_at"]) - t0))
        for a in inc.get("actions") or []:
            h = {x["step"]: x for x in a.get("history") or [] if x.get("replay_at")}
            if "submitted" in h and (h.get("approved") or h.get("rejected")):
                d = h.get("approved") or h.get("rejected")
                wait.append(max(0.0, _ts(d["replay_at"]) - _ts(h["submitted"]["replay_at"])))

    def stat(v):
        v = sorted(v)
        return {"n": len(v), "median_hours": round(v[len(v) // 2] / 3600, 2) if v else None}
    return {"mtta": stat(ack), "mttr": stat(res), "approval_wait": stat(wait)}


def revoke_ioc(ioc: dict, actor: str, role: str, at: str, note: str) -> dict:
    _need(role, "lead")
    if not ioc.get("active"):
        raise Conflict("IOC is already inactive")
    if not note.strip():
        raise ValueError("revoking an IOC needs a note")
    return {**ioc, "active": False, "note": f"{ioc.get('note') or ''}\n[thu hồi bởi {actor} lúc {at}] {note}".strip()}
