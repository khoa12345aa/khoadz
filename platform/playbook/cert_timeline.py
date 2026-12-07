"""Dòng thời gian nội gián CERT theo pha, dựng từ một incident (nhân viên, ngày), chỉ với log tới hết ngày của incident.

Cửa sổ: 7 ngày tới ngày incident. Mỗi bước là (ngày, pha, khoá):
  Truy cập      đăng nhập ngoài giờ (logon_offhours); đăng nhập máy khác máy chính (máy dùng nhiều nhất ở train) (host:<máy>)
  Chuẩn bị      truy cập domain hiếm, tối đa 1 nhân viên truy cập ở train (domain:<domain>, giống luật cert_rare_domain)
  Cài đặt       cắm USB (usb); chép file thực thi ra USB (file_exe)
  Đưa dữ liệu ra  chép file khác ra USB (file_copy); email kèm tệp ra ngoài công ty (email_ext_attach)
Bước "mới" = khoá chưa xuất hiện ở chính nhân viên trong 30 ngày trước ngày của bước.
Độ tin cậy = số pha có bước mới (0–4). Không đọc nhãn.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
PROC = HERE.parents[1] / "ml" / "data" / "processed"
PHASES = ["Truy cập", "Chuẩn bị", "Cài đặt", "Đưa dữ liệu ra"]
WINDOW, HISTORY = 7, 30
TRAIN_END = (pd.Timestamp("2010-06-30") - pd.Timestamp("2010-01-01")).days  # như platform/rules/datasets.py


@dataclass
class Timeline:
    steps: list[dict]
    new_phases: list[str]
    confidence: int
    channels: set = field(default_factory=set)  # usb / email / web: kênh của các bước mới, để chọn hành động


def steps_table() -> pd.DataFrame:
    """Mọi bước của mọi nhân viên (user, day, phase, key, channel, n), từ các bảng log CERT của giai đoạn 2."""
    parts = []
    lg = pd.read_parquet(PROC / "rules_cert_logon.parquet")
    lg = lg[lg["event.action"] == "logon"]
    own = lg[lg["day"] <= TRAIN_END].groupby(["user.name", "host.name"], observed=True)["n"].sum().reset_index()  # máy chính: chỉ từ train
    own = own.sort_values("n", ascending=False).drop_duplicates("user.name").set_index("user.name")["host.name"]
    off = lg[lg["soc.off_hours"]]
    parts.append(pd.DataFrame({"user": off["user.name"].astype(str), "day": off["day"], "phase": PHASES[0],
                               "key": "logon_offhours", "channel": "logon", "n": off["n"]}))
    other = lg[lg["host.name"].astype(str) != lg["user.name"].map(own).astype(str)]
    parts.append(pd.DataFrame({"user": other["user.name"].astype(str), "day": other["day"], "phase": PHASES[0],
                               "key": "host:" + other["host.name"].astype(str), "channel": "logon", "n": other["n"]}))
    http = pd.read_parquet(PROC / "rules_cert_http.parquet", columns=["user.name", "day", "url.domain", "soc.domain_users_train", "n"])
    http = http[http["soc.domain_users_train"] <= 1]
    parts.append(pd.DataFrame({"user": http["user.name"].astype(str), "day": http["day"], "phase": PHASES[1],
                               "key": "domain:" + http["url.domain"].astype(str), "channel": "web", "n": http["n"]}))
    dev = pd.read_parquet(PROC / "rules_cert_device.parquet")
    dev = dev[dev["event.action"] == "usb-connect"]
    parts.append(pd.DataFrame({"user": dev["user.name"].astype(str), "day": dev["day"], "phase": PHASES[2],
                               "key": "usb", "channel": "usb", "n": dev["n"]}))
    fl = pd.read_parquet(PROC / "rules_cert_file.parquet")
    exe = fl["file.extension"].astype(str) == "exe"
    parts.append(pd.DataFrame({"user": fl["user.name"].astype(str), "day": fl["day"], "phase": [PHASES[2] if x else PHASES[3] for x in exe],
                               "key": ["file_exe" if x else "file_copy" for x in exe], "channel": "usb", "n": fl["n"]}))
    em = pd.read_parquet(PROC / "rules_cert_email.parquet")
    em = em[em["soc.external_with_attachment"]]
    parts.append(pd.DataFrame({"user": em["user.name"].astype(str), "day": em["day"], "phase": PHASES[3],
                               "key": "email_ext_attach", "channel": "email", "n": em["n"]}))
    s = pd.concat(parts, ignore_index=True)
    s["day"] = s["day"].astype(int)
    return s.groupby(["user", "day", "phase", "key", "channel"], as_index=False)["n"].sum()


class CertTimelines:
    def __init__(self, steps: pd.DataFrame):
        self.by_user = {u: x.sort_values("day") for u, x in steps.groupby("user")}

    def for_user(self, user: str, day: int) -> Timeline:
        x = self.by_user.get(user)
        if x is None:
            return Timeline([], [], 0)
        hist = x[x["day"].between(day - WINDOW - HISTORY + 1, day)]
        win = hist[hist["day"] > day - WINDOW]
        out, new_ph, ch = [], [], set()
        for r in win.itertuples(index=False):
            prev = hist[(hist["key"] == r.key) & hist["day"].between(r.day - HISTORY, r.day - 1)]
            is_new = prev.empty
            out.append({"day": int(r.day), "phase": r.phase, "key": r.key, "count": int(r.n), "new": bool(is_new)})
            if is_new:
                ch.add(r.channel)
                if r.phase not in new_ph:
                    new_ph.append(r.phase)
        new_ph = [p for p in PHASES if p in new_ph]
        return Timeline(out, new_ph, len(new_ph), ch)
