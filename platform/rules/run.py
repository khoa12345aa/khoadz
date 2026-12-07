"""Chạy mọi luật trên toàn bộ ngày (train, validation, test) với ngưỡng và allowlist đã chọn. Không đọc nhãn."""
from __future__ import annotations

import pandas as pd

import datasets as D
import engine as E


def run_all(rules: dict[str, E.Rule]) -> dict[str, pd.DataFrame]:
    """Cảnh báo của mọi luật trên toàn bộ ngày đánh giá (train, validation, test) theo từng sản phẩm."""
    out = {}
    for product in ("lanl", "cert"):
        rs = [r for r in rules.values() if r.logsource["product"] == product]
        frames = D.load(product, {r.logsource["service"] for r in rs})
        sp = D.SPLITS[product]
        span = (sp["train"][0], sp["test"][1])
        parts = []
        for r in rs:
            a = E.alerts(r, frames[r.logsource["service"]], span, ioc=set())
            a["entity_type"] = r.entity
            parts.append(a)
        out[product] = pd.concat(parts, ignore_index=True)
    return out
