"""Nạp log xác thực LANL (auth_subset) vào index lanl-auth cho Agent + dashboard.

Mặc định chỉ nạp user có alert hoặc thuộc red team (Agent chỉ cần tra lịch sử các user này);
--all-users để nạp toàn bộ subset. Thời gian quy đổi cùng mốc --base-date với alert.
_id = số thứ tự dòng trong parquet nên chạy lại không sinh bản trùng.

  set ELASTIC_PASSWORD=...
  python src/load_lanl_es.py --es https://192.168.157.134:9200
"""
from __future__ import annotations

import argparse
import time as _t
from datetime import datetime, timezone

import pyarrow.parquet as pq

from common import PROC, REPORTS, env, load_df, load_json

FIELDS = ["time", "user", "dst_user", "src_comp", "dst_comp", "auth_type", "logon_type",
          "auth_orient", "success", "is_machine", "day"]


def connect(url):
    try:
        from elasticsearch import Elasticsearch
    except ImportError:
        raise SystemExit("pip install elasticsearch  (đã có trong requirements.txt)")
    ca = env("ES_CA_CERT")
    tls = {"ca_certs": ca} if ca else {"verify_certs": False, "ssl_show_warn": False}
    return Elasticsearch(url, basic_auth=(env("ELASTIC_USER", "elastic"), env("ELASTIC_PASSWORD", "changeme")),
                         request_timeout=120, retry_on_timeout=True, max_retries=5, **tls)


def iter_docs(path, index, base_s, users, red, limit, stats):
    pf = pq.ParquetFile(path)
    row = -1
    for batch in pf.iter_batches(batch_size=100_000, columns=FIELDS):
        cols = {f: batch.column(f).to_pylist() for f in FIELDS}
        for i in range(batch.num_rows):
            row += 1
            stats["read"] = row + 1
            u = cols["user"][i]
            if users is not None and u not in users:
                continue
            if limit and stats["sent"] >= limit:
                return
            t, src, dst = cols["time"][i], cols["src_comp"][i], cols["dst_comp"][i]
            is_red = (t, u, src, dst) in red
            stats["sent"] += 1
            stats["red"] += is_red
            yield {"_index": index, "_id": str(row), "_source": {
                "@timestamp": (base_s + t) * 1000,  # epoch_millis
                "time": t, "day": cols["day"][i], "user": u, "dst_user": cols["dst_user"][i],
                "src_comp": src, "dst_comp": dst, "auth_type": cols["auth_type"][i],
                "logon_type": cols["logon_type"][i], "auth_orient": cols["auth_orient"][i],
                "success": cols["success"][i], "is_machine": cols["is_machine"][i],
                "redteam": is_red}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--es", required=True)
    ap.add_argument("--index", default="lanl-auth")
    ap.add_argument("--alerts", default=str(REPORTS / "alerts.json"))
    ap.add_argument("--all-users", action="store_true")
    ap.add_argument("--limit", type=int, default=0, help="chỉ nạp N dòng đầu (chạy thử)")
    ap.add_argument("--base-date", default="2026-10-01T00:00:00Z")
    ap.add_argument("--threads", type=int, default=3)
    a = ap.parse_args()

    from elasticsearch import helpers
    from elasticsearch import AuthenticationException, ConnectionError as ESConnectionError

    red_df = load_df("redteam_subset")
    red = set(zip(red_df.time.astype(int).tolist(), red_df.user.astype(str), red_df.src_comp.astype(str),
                  red_df.dst_comp.astype(str)))
    users = None
    if not a.all_users:
        users = {x["user"] for x in load_json(a.alerts)} | set(red_df.user.astype(str))
        print(f"Nạp log của {len(users)} user (có alert hoặc thuộc red team)")
    base = datetime.fromisoformat(a.base_date.replace("Z", "+00:00")).astimezone(timezone.utc)
    base_s = int(base.timestamp())

    es = connect(a.es)
    try:
        es.indices.put_settings(index=a.index, settings={"index": {"refresh_interval": "-1"}})
    except AuthenticationException:
        raise SystemExit("Sai tài khoản/mật khẩu Elasticsearch (ELASTIC_USER, ELASTIC_PASSWORD)")
    except ESConnectionError:
        raise SystemExit(f"Không kết nối được {a.es}")

    stats = {"read": 0, "sent": 0, "red": 0}
    t0 = last = _t.time()
    ok = 0
    try:
        docs = iter_docs(PROC / "auth_subset.parquet", a.index, base_s, users, red, a.limit, stats)
        for done, item in helpers.parallel_bulk(es, docs, thread_count=a.threads, chunk_size=5000,
                                                queue_size=4, raise_on_error=True):
            ok += done
            if _t.time() - last >= 60:
                last = _t.time()
                print(f"  {ok:,} dòng ({ok / (last - t0):,.0f}/s) | đã duyệt {stats['read']:,}", flush=True)
    finally:  # luôn trả lại refresh như template, kể cả khi lỗi giữa chừng
        es.indices.put_settings(index=a.index, settings={"index": {"refresh_interval": "30s"}})
        es.indices.refresh(index=a.index)
    print(f"Xong: {ok:,} dòng -> {a.index} trong {(_t.time() - t0) / 60:.1f} phút; "
          f"{stats['red']:,} dòng khớp red team", flush=True)
    print("  trong index:", es.count(index=a.index)["count"], flush=True)


if __name__ == "__main__":
    main()
