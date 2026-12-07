"""So sánh web/Agent chạy trên index cũ (lanl-auth, tài khoản elastic) và index ECS (soc-events-lanl, tài khoản soc_app).

Với mỗi alert, tính cùng các phần mà analyst và Agent thấy, trên hai index, rồi đối chiếu:
bằng chứng theo cặp máy (evidence.py), dấu vết di chuyển (logic.build_trace), số sự kiện trong giờ alert,
lịch sử 14 ngày, và kết quả các công cụ của Agent (tóm tắt cửa sổ, lịch sử user). Không gọi LLM.

  set ELASTIC_PASSWORD=...  (đọc index cũ)   SOC_APP_PASSWORD=...  ES_CA_CERT=...
  python compare_modes.py [--n 80]          # ghi ml/reports/siem_compare.md
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "api"))
sys.path.insert(0, str(HERE.parent / "agent"))

import evidence as Ev  # noqa: E402
import logic as L  # noqa: E402
from setup_siem import connect  # noqa: E402

REPORT = HERE.parents[1] / "ml" / "reports" / "siem_compare.md"
BASE = L.parse_ts(os.environ.get("BASE_DATE", "2026-10-01T00:00:00Z"))


def view(es, index: str, a: dict) -> dict:
    """Những gì analyst/Agent thấy cho một alert, theo bảng trường đang dùng."""
    import ueba_agent as U

    F = L.LF
    start = L.window_start(a["timestamp"], BASE)
    d = start // 86400
    user = {"term": {F["user"]: a["user"]}}
    win = {"bool": {"filter": [user, {"range": {F["time"]: {"gte": start, "lt": start + 3600}}}]}}
    r = es.search(index=index, query=win, sort=[{F[k]: "asc"} for k in ("time", "src_comp", "dst_comp", "dst_user", "auth_type", "auth_orient", "logon_type")], size=10000, track_total_hits=True)
    events = [L.flat(h["_source"]) for h in r["hits"]["hits"]]
    seen = Ev.edge_history(es, index, a["user"], start)
    hist = es.search(index=index, size=0, query=user, aggs={
        "w": {"filter": {"range": {F["day"]: {"gte": max(0, d - 13), "lte": d}}},
              "aggs": {"d": {"terms": {"field": F["day"], "size": 20}}}}})["aggregations"]["w"]["d"]
    inv = U.Investigation(a, es, index, "alerts-ueba", BASE, None, {"behaviors": {}})
    ev = Ev.fetch_evidence(es, index, a, BASE)
    return {
        "window_events": r["hits"]["total"]["value"],
        "evidence": {k: ev[k] for k in ("priority", "basis", "total_edges", "new_edges", "new_ntlm_edges", "ranked_pairs", "iocs")},
        "trace": L.build_trace(events, set(seen), a["user"]),
        "history": sorted((b["key"], b["doc_count"]) for b in hist["buckets"]),
        "agent_window": inv.get_window_summary(),
        "agent_history": inv.get_user_history(7),
    }


def diff(x, y, path="") -> list[str]:
    if isinstance(x, dict) and isinstance(y, dict):
        out = []
        for k in sorted(set(x) | set(y)):
            out += diff(x.get(k), y.get(k), f"{path}.{k}")
        return out
    return [] if json.dumps(x, sort_keys=True, default=str) == json.dumps(y, sort_keys=True, default=str) else [path or "."]


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=80, help="number of alerts (spread over all days and sources)")
    a = ap.parse_args()
    old = connect("elastic", os.environ["ELASTIC_PASSWORD"])
    new = connect("soc_app", os.environ["SOC_APP_PASSWORD"])
    hits = old.search(index="alerts-ueba", size=10000, query={"match_all": {}}, sort=[{"alert_id": "asc"}])["hits"]["hits"]
    alerts = [h["_source"] for h in hits]
    step = max(1, len(alerts) // a.n)
    sample = alerts[::step][: a.n]
    rows, bad = [], 0
    for i, al in enumerate(sample, 1):
        L.use_schema("legacy")
        v_old = view(old, "lanl-auth", al)
        L.use_schema("ecs")
        v_new = view(new, "soc-events-lanl", al)
        d = diff(v_old, v_new)
        bad += bool(d)
        rows.append((al["alert_id"][:8], al.get("source") or "ml", v_old["window_events"], v_new["window_events"], ", ".join(d[:4]) or "giống hệt"))
        print(f"{i}/{len(sample)} {rows[-1]}", flush=True)
    L.use_schema("legacy")
    ok = bad == 0
    REPORT.write_text("\n".join([
        "# So sánh chế độ cũ và nền SIEM (tự sinh bởi platform/siem/compare_modes.py)", "",
        f"Thời điểm: {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S} UTC. {len(sample)} alert, lấy đều trong {len(alerts)} alert của alerts-ueba.",
        "Mỗi alert: bằng chứng theo cặp máy, dấu vết, số sự kiện trong giờ alert, lịch sử 14 ngày, công cụ Agent (tóm tắt cửa sổ, lịch sử 7 ngày).", "",
        f"Kết quả: **{'ĐẠT' if ok else 'CÓ KHÁC BIỆT'}**, {len(sample) - bad}/{len(sample)} alert giống hệt.", "",
        "| alert | nguồn | sự kiện (cũ) | sự kiện (ECS) | khác biệt |", "|---|---|---|---|---|",
        *[f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]} |" for r in rows], ""]), encoding="utf-8")
    print(f"\n{'ALL IDENTICAL' if ok else f'{bad} alerts differ'} -> {REPORT}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
