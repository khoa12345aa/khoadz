"""Vai trò và tài khoản Elasticsearch theo nguyên tắc quyền tối thiểu.

- soc_pipeline: nạp log và ghi kết quả phát hiện. Log chỉ được tạo mới (create_doc), không sửa, không xoá.
  Không có quyền gì trên soc-audit.
- soc_app: web và AI Agent. Đọc mọi index SOC; cập nhật trạng thái alert/incident; ghi IOC;
  với soc-audit chỉ được tạo bản ghi mới (create_doc) và đọc. Không có quyền trên index cũ lanl-auth
  (có trường nhãn `redteam`), nên web và Agent chỉ đọc được log ECS không có nhãn. Không dùng field-level
  security vì tính năng này cần giấy phép trả phí.
- elastic (superuser): chỉ dùng khi cài đặt (setup_siem.py).

Không vai trò nào có quyền delete, delete_index, manage hay all trên index.
"""
from __future__ import annotations

EVENTS = "soc-events-*"
LEGACY_LOGS, LEGACY_ALERTS = "lanl-auth", "alerts-ueba"
ALERTS, INCIDENTS, IOC, AUDIT = "soc-alerts", "soc-incidents", "soc-ioc", "soc-audit"

ROLES = {
    "soc_pipeline": {
        "cluster": ["monitor"],
        "indices": [
            {"names": [EVENTS], "privileges": ["read", "create_doc", "view_index_metadata"]},
            {"names": [LEGACY_LOGS], "privileges": ["read", "create_doc", "view_index_metadata"]},
            {"names": [ALERTS, INCIDENTS, LEGACY_ALERTS], "privileges": ["read", "index", "maintenance", "view_index_metadata"]},
            {"names": [IOC], "privileges": ["read"]},
        ],
        "metadata": {"purpose": "load events, write detections"},
    },
    "soc_app": {
        "cluster": ["monitor"],
        "indices": [
            {"names": [EVENTS, ALERTS], "privileges": ["read"]},
            {"names": [LEGACY_ALERTS, INCIDENTS], "privileges": ["read", "index", "maintenance"]},
            {"names": [IOC], "privileges": ["read", "index"]},
            {"names": [AUDIT], "privileges": ["read", "create_doc"]},
        ],
        "metadata": {"purpose": "web SOC and AI Agent"},
    },
}

# tài khoản -> (vai trò, biến môi trường chứa mật khẩu)
USERS = {
    "soc_pipeline": ("soc_pipeline", "SOC_PIPELINE_PASSWORD"),
    "soc_app": ("soc_app", "SOC_APP_PASSWORD"),
}
MIN_PASSWORD = 12
FORBIDDEN = {"all", "write", "delete", "delete_index", "manage", "manage_ilm", "manage_follow_index", "auto_configure"}


def privileges(role: str, index: str) -> set[str]:
    """Quyền của vai trò trên một index cụ thể (khớp tên hoặc mẫu `prefix-*`)."""
    out = set()
    for g in ROLES[role]["indices"]:
        for n in g["names"]:
            if n == index or (n.endswith("*") and index.startswith(n[:-1])):
                out |= set(g["privileges"])
    return out


def problems() -> list[str]:
    """Kiểm tra tĩnh các bất biến quyền tối thiểu; rỗng là đạt."""
    out = []
    for name, r in ROLES.items():
        if set(r["cluster"]) - {"monitor"}:
            out.append(f"{name}: cluster privileges beyond monitor: {r['cluster']}")
        for g in r["indices"]:
            bad = set(g["privileges"]) & FORBIDDEN
            if bad:
                out.append(f"{name}: forbidden privileges {sorted(bad)} on {g['names']}")
    if privileges("soc_app", AUDIT) != {"read", "create_doc"}:
        out.append("soc_app must only read and create_doc on soc-audit")
    if privileges("soc_pipeline", AUDIT):
        out.append("soc_pipeline must have no access to soc-audit")
    for role in ROLES:
        if privileges(role, "soc-events-lanl") - {"read", "create_doc", "view_index_metadata"}:
            out.append(f"{role}: events must be append-only")
    if privileges("soc_app", LEGACY_LOGS):
        out.append("soc_app must not read lanl-auth (contains label fields)")
    return out
