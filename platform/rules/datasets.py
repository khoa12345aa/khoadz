"""Nạp log cho engine luật theo (product, service) và các khoảng ngày train/validation/test.

Không đọc nhãn (nhãn chỉ ở labels.py, chỉ evaluate.py dùng).
"""
from __future__ import annotations

from pathlib import Path

import pandas as pd

import data_lanl

HERE = Path(__file__).resolve().parent
PROC = HERE.parents[1] / "ml" / "data" / "processed"
EPOCH = pd.Timestamp("2010-01-01")


def _d(s: str) -> int:
    return (pd.Timestamp(s) - EPOCH).days


# Giống phần ML. LANL: ml/src/risk_incidents.py. CERT: ml/src/cert_eval2.py (train trước 2010-07-01,
# validation 07-08/2010, test từ 09/2010); 30 ngày đầu chỉ làm lịch sử cho luật "lần đầu".
SPLITS = {
    "lanl": {"train": data_lanl.TRAIN, "val": data_lanl.VAL, "test": data_lanl.TEST},
    "cert": {"train": (30, _d("2010-06-30")), "val": (_d("2010-07-01"), _d("2010-08-31")), "test": (_d("2010-09-01"), _d("2011-05-31"))},
}


def load(product: str, services: set[str]) -> dict[str, pd.DataFrame]:
    if product == "lanl":
        return data_lanl.load(services)
    out = {}
    for s in services:
        df = pd.read_parquet(PROC / f"rules_cert_{s}.parquet")
        df["day"] = df["day"].astype("int16")
        out[s] = df
    return out


def n_days(span: tuple[int, int]) -> int:
    return span[1] - span[0] + 1
