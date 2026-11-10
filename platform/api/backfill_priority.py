"""Tính mức ưu tiên từ bước Bằng chứng và lưu vào từng alert, để hàng đợi lọc được mà không phải tính lại.

Chạy lại sau mỗi lần đẩy bộ alert mới (export_alerts.py ghi đè alert):
  ELASTIC_PASSWORD=... python backfill_priority.py
"""
from __future__ import annotations

import sys

import evidence as Ev
import main as M


def main_():
    sys.stdout.reconfigure(encoding="utf-8")
    M.es.indices.put_mapping(index=M.ALERTS, properties={"priority": {"type": "keyword"}, "new_ntlm_edges": {"type": "integer"}})
    hits = M.es.search(index=M.ALERTS, size=10000, query={"match_all": {}})["hits"]["hits"]
    count = {}
    for h in hits:
        e = Ev.fetch_evidence(M.es, M.LOGS, h["_source"], M.BASE)
        M.es.update(index=M.ALERTS, id=h["_id"], doc={"priority": e["priority"], "new_ntlm_edges": e["new_ntlm_edges"]})
        count[e["priority"]] = count.get(e["priority"], 0) + 1
    M.es.indices.refresh(index=M.ALERTS)
    print(len(hits), "alert", count)


if __name__ == "__main__":
    main_()
