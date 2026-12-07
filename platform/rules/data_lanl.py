"""Log LANL (toàn bộ 1,05 tỷ sự kiện, không phải mẫu) cho engine luật, cột theo tên trường ECS.

Nguồn: ml/data/processed/lanl_v2_raw (tạo bởi ml/src/v2_lanl_data.py từ auth.txt.gz):
  g_dNN      sự kiện gộp theo ngày và (user, nguồn, đích, kiểu xác thực, kiểu logon, chiều, kết quả), cột n
  du_dNN     cặp (tài khoản, tài khoản đích) xuất hiện trong ngày
  fail_src_hour_user   (máy nguồn, tài khoản, ngày, giờ) có đăng nhập thất bại
Không đọc nhãn red team. Chỉ dùng ngày 0-29 (ngày 30-57 dành cho test sạch).
"""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RAW = ROOT / "ml" / "data" / "processed" / "lanl_v2_raw"
sys.path.insert(0, str(ROOT / "platform" / "siem"))
from ecs import account_type  # noqa: E402

LAST_DAY = 29
TRAIN, VAL, TEST = (2, 7), (8, 19), (20, 29)  # giống ml/src/risk_incidents.py; ngày 0-1 chỉ làm lịch sử


def _acct(s: pd.Series) -> pd.Series:
    cats = s.astype("category")
    return cats.map({u: account_type(u) for u in cats.cat.categories}).astype("category")


def auth(last: int = LAST_DAY) -> pd.DataFrame:
    parts = []
    for d in range(last + 1):
        g = pd.read_parquet(RAW / f"g_d{d:02d}.parquet")
        g["day"] = d
        parts.append(g)
    g = pd.concat(parts, ignore_index=True)
    out = pd.DataFrame({
        "day": g["day"].astype("int16"),
        "user.name": g["user"].astype("category"),
        "source.address": g["src"].astype("category"),
        "destination.address": g["dst"].astype("category"),
        "lanl.auth_type": g["auth"].astype("category"),
        "lanl.logon_type": g["ltype"].astype("category"),
        "lanl.auth_orient": g["orient"].astype("category"),
        "event.outcome": g["ok"].map({True: "success", False: "failure"}).astype("category"),
        "n": g["n"].astype("int64"),
    })
    out["soc.account_type"] = _acct(out["user.name"])
    out["soc.remote"] = (g["src"] != g["dst"]) & (g["src"] != "?") & (g["dst"] != "?")
    return out


def identity(last: int = LAST_DAY) -> pd.DataFrame:
    parts = []
    for d in range(last + 1):
        x = pd.read_parquet(RAW / f"du_d{d:02d}.parquet")
        x["day"] = d
        parts.append(x)
    x = pd.concat(parts, ignore_index=True)
    out = pd.DataFrame({"day": x["day"].astype("int16"), "user.name": x["user"].astype("category"),
                        "user.target.name": x["duser"].astype("category"), "n": 1})
    out["soc.account_type"] = _acct(out["user.name"])
    out["soc.target_account_type"] = _acct(out["user.target.name"])
    out["soc.identity_change"] = x["user"] != x["duser"]
    return out


def fail_hourly(last: int = LAST_DAY) -> pd.DataFrame:
    x = pd.read_parquet(RAW / "fail_src_hour_user.parquet")
    x = x[x["day"] <= last]
    out = pd.DataFrame({"day": x["day"].astype("int16"), "hour": x["hour"].astype("int8"),
                        "source.address": x["src"].astype("category"), "user.name": x["user"].astype("category"),
                        "event.outcome": "failure", "n": 1})
    out["soc.account_type"] = _acct(out["user.name"])
    return out


SOURCES = {"auth": auth, "identity": identity, "auth_fail_hourly": fail_hourly}


def load(services: set[str]) -> dict[str, pd.DataFrame]:
    return {s: SOURCES[s]() for s in services}
