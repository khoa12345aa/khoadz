"""Đọc toàn bộ auth.txt.gz và ghi user người ra đĩa theo nhóm, để đo noise mà không cần nhiều RAM.

Giữ user red team và 10% user thường theo hash (5% đầu là nhóm đã có trong mô hình, 5% sau là user mới).
Mỗi user nằm trọn trong một nhóm, nên noise_score.py tính được từng nhóm một.

  python src/noise_load.py
"""
from __future__ import annotations

import argparse
import shutil
import time
import zlib

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from common import AUTH_COLS, PROC, RAW, REDTEAM_COLS
from lanl_load_auth import keep_by_hash

BUCKETS = 16
ROOT = PROC / "noise_parts"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--auth", default=str(RAW / "auth.txt.gz"))
    ap.add_argument("--redteam", default=str(RAW / "redteam.txt.gz"))
    ap.add_argument("--user-sample", type=float, default=0.10)
    ap.add_argument("--end-day", type=int, default=59, help="không bao gồm")
    ap.add_argument("--chunksize", type=int, default=2_000_000)
    a = ap.parse_args()
    if ROOT.exists():
        shutil.rmtree(ROOT)
    red_users = set(pd.read_csv(a.redteam, names=REDTEAM_COLS)["user"])
    limit, decide = a.end_day * 86400, {}

    def keep(u: str) -> bool:
        r = decide.get(u)
        if r is None:
            r = "$@" not in u and not u.startswith("ANONYMOUS") and (u in red_users or keep_by_hash(u, a.user_sample))
            decide[u] = r
        return r

    n, kept, last, t0 = 0, 0, 0, time.time()
    for chunk in pd.read_csv(a.auth, names=AUTH_COLS, chunksize=a.chunksize, dtype={c: "string" for c in AUTH_COLS[1:]}):
        n += len(chunk)
        last = int(chunk.time.iloc[-1])
        chunk = chunk[chunk.time < limit]
        chunk = chunk[chunk["src_user"].isin({u for u in chunk["src_user"].unique() if keep(u)})].copy()
        if len(chunk):
            chunk = chunk.rename(columns={"src_user": "user"})
            chunk["success"] = chunk.pop("outcome").eq("Success")
            chunk["is_machine"] = False
            chunk["day"] = (chunk["time"] // 86400).astype("int32")
            chunk["bucket"] = [zlib.crc32(u.encode()) % BUCKETS for u in chunk["user"].astype(str)]
            for c in AUTH_COLS[1:]:
                if c in chunk:
                    chunk[c] = chunk[c].astype(str)
            pq.write_to_dataset(pa.Table.from_pandas(chunk, preserve_index=False), ROOT, partition_cols=["bucket"])
            kept += len(chunk)
        if n % 20_000_000 == 0:
            print(f"{n:,} dòng đọc, {kept:,} giữ, ngày {last // 86400}, {time.time() - t0:.0f}s", flush=True)
        if last >= limit:
            break
    print(f"Xong: {n:,} dòng đọc, {kept:,} giữ, ngày cuối {last // 86400}, {sum(decide.values()):,} user, {time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    main()
