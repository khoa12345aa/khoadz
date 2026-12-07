"""Danh mục hành động ứng phó, mỗi hành động gắn kỹ thuật MITRE ATT&CK và kỹ thuật MITRE D3FEND.

Dùng chung cho playbook.py (đề xuất) và API web (analyst thêm hành động, lead duyệt). Chỉ dùng thư viện chuẩn.
check_actions() bảo đảm mã D3FEND nằm trong ánh xạ chính thức của kỹ thuật ATT&CK (d3fend_map.json, d3fend_fetch.py).
"""
from __future__ import annotations

import json
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
D3FEND = json.loads((HERE / "d3fend_map.json").read_text(encoding="utf-8"))["map"]
NS = uuid.UUID("5d1c2b3a-4e5f-4a6b-8c7d-9e0f1a2b3c4d")

# loại hành động -> (kỹ thuật ATT&CK, kỹ thuật D3FEND, có tác động, mô tả)
ACTIONS = {
    "block_host": ("T1021", "D3-NTF", True, "Chặn lưu lượng mạng của máy nguồn"),
    "revoke_credentials": ("T1550", "D3-CR", True, "Thu hồi thông tin xác thực (vé Kerberos, hash) của tài khoản"),
    "lock_account": ("T1078", "D3-AL", True, "Khoá tài khoản"),
    "restrict_usb": ("T1052.001", "D3-IOPR", True, "Chặn cổng USB trên máy của nhân viên"),
    "block_outbound": ("T1567", "D3-OTF", True, "Lọc lưu lượng ra ngoài tới domain hiếm"),
    "filter_email": ("T1114", "D3-EF", True, "Lọc email kèm tệp gửi ra ngoài công ty"),
    "monitor_account": ("T1078", "D3-DAM", False, "Theo dõi hoạt động của tài khoản"),
    "monitor_host": ("T1021", "D3-CAA", False, "Theo dõi các kết nối từ máy"),
}
HOST_ACTIONS = {"block_host", "monitor_host"}  # đích là máy; còn lại đích là tài khoản/nhân viên


def check_actions(actions: list[dict]) -> None:
    """Mã D3FEND của mỗi hành động phải nằm trong ánh xạ chính thức của kỹ thuật ATT&CK gắn với nó."""
    for a in actions:
        ids = {d["id"] for d in D3FEND.get(a["attack"], [])}
        if a["d3fend"] not in ids:
            raise ValueError(f"{a['type']}: {a['d3fend']} không nằm trong ánh xạ D3FEND của {a['attack']}")


def action(incident_id: str, kind: str, target: str, note: str, by: str, at: str) -> dict:
    if kind not in ACTIONS:
        raise ValueError(f"unknown action type: {kind}")
    attack, d3, impact, label = ACTIONS[kind]
    a = {"action_id": str(uuid.uuid5(NS, f"{incident_id}|{kind}|{target}")), "type": kind, "target": target,
         "attack": attack, "d3fend": d3, "d3fend_label": next(d["label"] for d in D3FEND[attack] if d["id"] == d3),
         "impact": impact, "status": "proposed", "description": label, "proposed": {"by": by, "at": at, "note": note}}
    check_actions([a])
    return a
