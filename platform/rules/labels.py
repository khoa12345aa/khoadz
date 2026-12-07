"""Nhãn đánh giá: chỉ evaluate.py dùng. tune.py, engine.py và datasets.py không import file này.

LANL: redteam.txt.gz (thời điểm, tài khoản, máy nguồn, máy đích) -> (tài khoản, ngày) và (máy nguồn, ngày) của red team.
CERT r4.2: answers/r4.2-*/ (từng sự kiện độc hại của insider) -> (nhân viên, ngày) độc hại.
"""
from __future__ import annotations

import csv
import gzip
import os
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
RAW = HERE.parents[1] / "ml" / "data" / "raw"
ANSWERS = Path(os.environ.get("CERT_ANSWERS", "E:/SOC-UEBA/data_cert/answers_x/answers"))
EPOCH = pd.Timestamp("2010-01-01")


def lanl() -> dict[str, set]:
    users, srcs = set(), set()
    with gzip.open(RAW / "redteam.txt.gz", "rt") as f:
        for t, user, src, _dst in csv.reader(f):
            d = int(t) // 86400
            users.add((user, d))
            srcs.add((src, d))
    return {"user.name": users, "source.address": srcs}


def cert() -> dict[str, set]:
    bad = set()
    for p in sorted(ANSWERS.glob("r4.2-*/*.csv")):
        with p.open(encoding="utf-8", errors="replace") as f:
            for row in csv.reader(f):
                if len(row) >= 4:
                    day = (pd.Timestamp(pd.to_datetime(row[2], format="%m/%d/%Y %H:%M:%S")).normalize() - EPOCH).days
                    bad.add((row[3], day))
    return {"user.name": bad}
