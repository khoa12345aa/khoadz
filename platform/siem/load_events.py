"""Nạp log đã chuẩn hoá ECS vào soc-events-lanl và soc-events-cert, bằng tài khoản soc_pipeline.

Chỉ dùng op_type=create với _id cố định: nạp lại không sinh bản trùng, không ghi đè log đã có
(bản đã tồn tại được đếm là "đã có"). Không đọc nhãn red team hay danh sách insider.

  set SOC_PIPELINE_PASSWORD=...  (và ES_URL, ES_CA_CERT)
  python load_events.py lanl [--limit N]
  python load_events.py cert --cert-dir <thư mục r4.2> [--kinds logon,device,file,email] [--http]

CERT chỉ nạp vào Elasticsearch trên máy local (giấy phép CERT), không xuất ra repo.
http.csv của r4.2 nặng 14,5 GB (~28 triệu dòng) nên chỉ nạp khi có --http. Độ phổ biến domain
(số nhân viên đã truy cập) được đếm trên giai đoạn train (trước --train-end), không dùng nhãn.
"""
from __future__ import annotations

import argparse
import csv
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import ecs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
# giống lanl-auth: log của mẫu + log của các tài khoản trong incident (ml/src/incident_alerts.py)
LANL_PARTS = [(ROOT / "ml" / "data" / "processed" / "auth_subset.parquet", "lanl-"),
              (ROOT / "ml" / "data" / "processed" / "incident_events.parquet", "lanl-inc-")]
LANL_FIELDS = ["time", "user", "dst_user", "src_comp", "dst_comp", "auth_type", "logon_type", "auth_orient", "success", "day"]
csv.field_size_limit(2 ** 31 - 1)


def lanl_actions(path: Path, prefix: str, base: datetime, limit: int | None):
    import pyarrow.parquet as pq

    pf, row = pq.ParquetFile(path), -1
    for batch in pf.iter_batches(batch_size=50_000, columns=LANL_FIELDS):
        cols = {f: batch.column(f).to_pylist() for f in LANL_FIELDS}
        for i in range(batch.num_rows):
            row += 1
            if limit is not None and row >= limit:
                return
            yield {"_op_type": "create", "_index": "soc-events-lanl", "_id": ecs.lanl_id(row, prefix),
                   "_source": ecs.lanl_auth({f: cols[f][i] for f in LANL_FIELDS}, base)}


def domain_popularity(http_csv: Path, train_end: datetime) -> dict[str, int]:
    """domain -> số nhân viên khác nhau đã truy cập trước train_end (một lượt đọc http.csv)."""
    users: dict[str, set] = {}
    with http_csv.open(encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            if ecs.cert_time(r["date"]) >= train_end:
                continue
            users.setdefault(ecs.url_domain(r["url"]), set()).add(r["user"])
    return {d: len(u) for d, u in users.items()}


def cert_actions(cert_dir: Path, kinds: list[str], popularity: dict | None, limit: int | None):
    for kind in kinds:
        n = 0
        with (cert_dir / f"{kind}.csv").open(encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                if limit is not None and n >= limit:
                    break
                n += 1
                yield {"_op_type": "create", "_index": "soc-events-cert", "_id": ecs.cert_id(kind, r),
                       "_source": ecs.cert_event(kind, r, popularity if kind == "http" else None)}


def bulk(es, actions, every: int = 200_000) -> dict:
    from elasticsearch.helpers import parallel_bulk

    stats, t0 = {"created": 0, "existing": 0, "failed": 0}, time.time()
    for ok, item in parallel_bulk(es.options(request_timeout=180, retry_on_timeout=True, max_retries=5), actions,
                                  thread_count=4, chunk_size=2000, raise_on_error=False, raise_on_exception=False):
        res = next(iter(item.values()))
        if ok:
            stats["created"] += 1
        elif res.get("status") == 409:
            stats["existing"] += 1
        else:
            stats["failed"] += 1
            if stats["failed"] <= 5:
                print("error:", res.get("error"), file=sys.stderr)
        done = sum(stats.values())
        if done % every == 0:
            print(f"  {done:,} docs, {done / max(time.time() - t0, 1e-9):,.0f}/s, {stats}", flush=True)
    return stats


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("source", choices=["lanl", "cert"])
    ap.add_argument("--limit", type=int, help="only the first N rows (per file for CERT), for a trial run")
    ap.add_argument("--base-date", default=os.environ.get("BASE_DATE", "2026-10-01T00:00:00Z"))
    ap.add_argument("--cert-dir", type=Path, default=os.environ.get("CERT_DIR"))
    ap.add_argument("--kinds", default="logon,device,file,email")
    ap.add_argument("--http", action="store_true", help="also load http.csv (14.5 GB for r4.2)")
    ap.add_argument("--train-end", default="2010-07-01", help="CERT: domain popularity counted before this date")
    a = ap.parse_args()

    pw = os.environ.get("SOC_PIPELINE_PASSWORD")
    if not pw:
        raise SystemExit("Set SOC_PIPELINE_PASSWORD (account soc_pipeline, created by setup_siem.py)")
    from setup_siem import connect

    es = connect("soc_pipeline", pw)
    t0 = time.time()
    if a.source == "lanl":
        base = datetime.fromisoformat(a.base_date.replace("Z", "+00:00"))
        stats = {}
        for path, prefix in LANL_PARTS:
            print(f"{path.name} ...", flush=True)
            part = bulk(es, lanl_actions(path, prefix, base, a.limit))
            stats = {k: stats.get(k, 0) + v for k, v in part.items()}
    else:
        if not a.cert_dir:
            raise SystemExit("Give --cert-dir or set CERT_DIR (folder containing logon.csv, device.csv, ...)")
        kinds = [k for k in a.kinds.split(",") if k]
        bad = set(kinds) - set(ecs.CERT_KINDS)
        if bad:
            raise SystemExit(f"unknown kinds: {sorted(bad)}")
        pop = None
        if a.http:
            kinds.append("http")
            end = datetime.fromisoformat(a.train_end).replace(tzinfo=timezone.utc)
            print(f"counting domain popularity before {a.train_end} ...", flush=True)
            pop = domain_popularity(a.cert_dir / "http.csv", end)
            print(f"  {len(pop):,} domains", flush=True)
        stats = bulk(es, cert_actions(a.cert_dir, kinds, pop, a.limit))
    print(f"{a.source}: {stats} in {time.time() - t0:,.0f}s")
    if stats["failed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
