"""Chạy rule Sigma-style trên bảng cửa sổ user × giờ (feature của ml/src/features.py).

Chỉ hỗ trợ phần Sigma mà bộ rule này dùng: một khối `selection` (các điều kiện AND) với
modifier gt/gte/lt/lte. Gặp cú pháp khác thì báo lỗi thay vì đánh giá sai.
"""
from __future__ import annotations

import operator
from pathlib import Path

import pandas as pd
import yaml

OPS = {"gt": operator.gt, "gte": operator.ge, "lt": operator.lt, "lte": operator.le, None: operator.eq}


def load_rules(folder) -> dict[str, dict]:
    rules = {}
    for p in sorted(Path(folder).glob("sigma_*.yml")):
        r = yaml.safe_load(p.read_text(encoding="utf-8"))
        if r["detection"].get("condition") != "selection":
            raise ValueError(f"{p.name}: chỉ hỗ trợ condition: selection")
        rules[r["name"]] = r
    return rules


def evaluate(rule: dict, df: pd.DataFrame) -> pd.Series:
    hit = pd.Series(True, index=df.index)
    for key, value in rule["detection"]["selection"].items():
        field, _, mod = key.partition("|")
        if (mod or None) not in OPS:
            raise ValueError(f"{rule['name']}: modifier không hỗ trợ: {mod}")
        hit &= OPS[mod or None](df[field], value)
    return hit
