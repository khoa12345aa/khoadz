"""Chuẩn hoá log về Elastic Common Schema (ECS) và làm giàu, dùng chung cho bộ nạp và test.

Trường ECS chuẩn: @timestamp, event.*, user.*, source.address, destination.address, host.name, url.*, file.*, email.*.
Trường riêng của nguồn để trong namespace riêng: `lanl.*`, `cert.*`. Trường làm giàu để trong `soc.*`.

Không bao giờ đưa nhãn (red team, insider) vào sự kiện: nhãn chỉ dùng để đánh giá offline.
Định nghĩa ngoài giờ giống phần ML: LANL theo ml/src/features.py (trước 8h hoặc từ 18h, giờ tương đối của bộ dữ liệu),
CERT theo ml/src/cert_load.py (trước 7h, từ 19h hoặc cuối tuần).
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

ECS_VERSION = "8.11.0"
SERVICE_PREFIXES = ("SYSTEM@", "LOCAL SERVICE@", "NETWORK SERVICE@", "ANONYMOUS LOGON@")
LANL_ACTIONS = {"LogOn": "logon", "LogOff": "logoff", "TGT": "kerberos-tgt", "TGS": "kerberos-tgs",
                "AuthMap": "auth-map", "ScreenLock": "screen-lock", "ScreenUnlock": "screen-unlock"}
LANL_OFF = (8, 18)
CERT_OFF = (7, 19)
CERT_DOMAIN = "dtaa.com"
CERT_KINDS = ("logon", "device", "file", "email", "http")


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def split_account(name: str) -> tuple[str, str | None]:
    """'U20@DOM1' -> ('U20', 'DOM1')."""
    n, sep, d = (name or "").rpartition("@")
    return (n, d) if sep else (name, None)


def account_type(name: str) -> str:
    """machine (tài khoản máy C123$), service (SYSTEM, LOCAL SERVICE...), user."""
    if (name or "").startswith(SERVICE_PREFIXES):
        return "service"
    return "machine" if split_account(name)[0].endswith("$") else "user"


def lanl_auth(r: dict, base: datetime) -> dict:
    """Một dòng auth LANL (time, user, dst_user, src_comp, dst_comp, auth_type, logon_type, auth_orient, success, day)."""
    t = int(r["time"])
    hour = t % 86400 // 3600
    ok = bool(r["success"])
    user, udom = split_account(r["user"])
    tgt, tdom = split_account(r["dst_user"])
    src, dst = r["src_comp"], r["dst_comp"]
    return {
        "@timestamp": iso(base + timedelta(seconds=t)),
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "event", "category": ["authentication"], "type": ["start" if r["auth_orient"] != "LogOff" else "end"],
                  "action": LANL_ACTIONS.get(r["auth_orient"], str(r["auth_orient"]).lower()),
                  "outcome": "success" if ok else "failure", "dataset": "lanl.auth", "module": "lanl"},
        "user": {"name": r["user"], "id": user, "domain": udom,
                 "target": {"name": r["dst_user"], "id": tgt, "domain": tdom}},
        "source": {"address": src},
        "destination": {"address": dst},
        "related": {"user": sorted({r["user"], r["dst_user"]}), "hosts": sorted({src, dst} - {"?"})},
        "lanl": {"time": t, "day": int(r["day"]), "auth_type": r["auth_type"], "logon_type": r["logon_type"],
                 "auth_orient": r["auth_orient"], "success": ok},
        "soc": {"account_type": account_type(r["user"]), "remote": src != dst and "?" not in (src, dst),
                "identity_change": r["user"] != r["dst_user"], "off_hours": hour < LANL_OFF[0] or hour >= LANL_OFF[1],
                "hour": hour},
    }


def lanl_id(row_no: int, prefix: str = "lanl-") -> str:
    """_id cố định theo nguồn và số thứ tự dòng, nạp lại không sinh bản trùng."""
    return f"{prefix}{row_no}"


def cert_time(s: str) -> datetime:
    return datetime.strptime(s, "%m/%d/%Y %H:%M:%S").replace(tzinfo=timezone.utc)


def _addresses(s: str) -> list[str]:
    return [x.strip().lower() for x in (s or "").split(";") if x.strip()]


def url_domain(url: str) -> str:
    rest = url.split("://", 1)[-1]
    return rest.split("/", 1)[0].split(":", 1)[0].lower()


def _off(ts: datetime) -> bool:
    return ts.hour < CERT_OFF[0] or ts.hour >= CERT_OFF[1] or ts.weekday() >= 5


def cert_event(kind: str, r: dict, popularity: dict | None = None) -> dict:
    """Một dòng CSV CERT (logon, device, file, email, http). Bỏ trường `content` (văn bản giả lập, rất lớn).

    `popularity`: domain -> số nhân viên đã truy cập trong giai đoạn train (chỉ dùng cho http)."""
    if kind not in CERT_KINDS:
        raise ValueError(f"unknown CERT kind: {kind}")
    ts = cert_time(r["date"])
    doc = {
        "@timestamp": iso(ts),
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "event", "id": r["id"].strip("{}"), "dataset": f"cert.{kind}", "module": "cert"},
        "user": {"name": r["user"]},
        "host": {"name": r["pc"]},
        "related": {"user": [r["user"]], "hosts": [r["pc"]]},
        "soc": {"off_hours": _off(ts), "hour": ts.hour, "weekday": ts.weekday()},
    }
    e = doc["event"]
    if kind == "logon":
        on = r["activity"] == "Logon"
        e.update(category=["authentication", "session"], type=["start" if on else "end"],
                 action="logon" if on else "logoff", outcome="success")
    elif kind == "device":
        on = r["activity"] == "Connect"
        e.update(category=["host"], type=["connection"], action="usb-connect" if on else "usb-disconnect")
    elif kind == "file":
        name = r["filename"]
        e.update(category=["file"], type=["creation"], action="file-copy-removable")
        doc["file"] = {"name": name, "extension": name.rsplit(".", 1)[-1].lower() if "." in name else None}
    elif kind == "email":
        to, cc, bcc = _addresses(r["to"]), _addresses(r["cc"]), _addresses(r["bcc"])
        rcpt = to + cc + bcc
        external = [x for x in rcpt if not x.endswith("@" + CERT_DOMAIN)]
        n_att = int(r["attachments"] or 0)
        e.update(category=["email"], type=["info"], action="email-send")
        doc["email"] = {"from": {"address": _addresses(r["from"])}, "to": {"address": to}, "cc": {"address": cc},
                        "bcc": {"address": bcc}}
        doc["cert"] = {"email": {"size": int(r["size"] or 0), "attachment_count": n_att}}
        doc["soc"].update(recipients=len(rcpt), external_recipients=len(external),
                          external_with_attachment=bool(external) and n_att > 0)
    else:  # http
        dom = url_domain(r["url"])
        e.update(category=["web"], type=["access"], action="http-request")
        doc["url"] = {"full": r["url"], "domain": dom}
        if popularity is not None:
            # chỉ lưu số đếm; ngưỡng "domain hiếm" do luật chọn ở giai đoạn 2
            doc["soc"]["domain_users_train"] = popularity.get(dom, 0)
    return doc


def cert_id(kind: str, r: dict) -> str:
    return f"cert-{kind}-" + hashlib.sha1(r["id"].encode()).hexdigest()[:20]
