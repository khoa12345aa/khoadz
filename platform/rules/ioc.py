"""Luật IOC: mọi đăng nhập từ máy nguồn đã được lead duyệt là IOC, kể từ ngày IOC có hiệu lực.

IOC lấy từ index soc-ioc (chỉ IOC còn hiệu lực, loại host), do lead tạo khi duyệt hành động "block_host"
(platform/api/approval.py). Ngày bắt đầu = ngày đầy đủ đầu tiên sau valid_from: không cảnh báo hoạt động có thể xảy ra
trước lúc duyệt (log LANL gộp theo ngày). Không đọc nhãn.

  python ioc.py [--push]     # đọc soc-ioc (tài khoản soc_pipeline), chạy luật IOC, --push ghi cảnh báo vào soc-alerts
"""
from __future__ import annotations

import argparse
import math
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

import data_lanl
import engine as E

HERE = Path(__file__).resolve().parent
RULE = "lanl_ioc_source_activity"
LANL_BASE = datetime(2026, 10, 1, tzinfo=timezone.utc)


def start_day(valid_from: str) -> int:
    t = datetime.fromisoformat(valid_from.replace("Z", "+00:00"))
    return math.ceil((t - LANL_BASE).total_seconds() / 86400)


def ioc_alerts(rule: E.Rule, auth: pd.DataFrame, iocs: dict[str, int], last: int = data_lanl.LAST_DAY) -> pd.DataFrame:
    """iocs: máy -> ngày bắt đầu. Gom theo ngày bắt đầu để mỗi máy chỉ bị xét từ ngày đó."""
    by_day: dict[int, set] = {}
    for host, d in iocs.items():
        by_day.setdefault(d, set()).add(host)
    parts = [E.alerts(rule, auth, (d, last), ioc=hosts) for d, hosts in sorted(by_day.items()) if d <= last]
    return pd.concat(parts, ignore_index=True) if parts else pd.DataFrame(columns=["rule", "day", "entity", "value", "group"])


def active_iocs(es) -> dict[str, int]:
    r = es.search(index="soc-ioc", size=10000, query={"bool": {"filter": [{"term": {"active": True}}, {"term": {"indicator.type": "host"}}]}})
    out = {}
    for h in r["hits"]["hits"]:
        s = h["_source"]
        d = start_day(s["valid_from"])
        out[s["indicator"]["value"]] = min(d, out.get(s["indicator"]["value"], d))
    return out


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("--push", action="store_true")
    a = ap.parse_args()
    sys.path.insert(0, str(HERE.parent / "siem"))
    from setup_siem import connect

    es = connect("soc_pipeline", os.environ["SOC_PIPELINE_PASSWORD"])
    iocs = active_iocs(es)
    print(f"{len(iocs)} active host IOCs")
    if not iocs:
        return
    rules = E.load_rules()
    al = ioc_alerts(rules[RULE], data_lanl.auth(), iocs)
    al["entity_type"] = "source.address"
    print(f"{len(al)} IOC alerts")
    if a.push and len(al):
        from evaluate import push
        push({"lanl": al}, rules)


if __name__ == "__main__":
    main()
