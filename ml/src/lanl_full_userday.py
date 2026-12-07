"""Bước 1 của LANL theo user-ngày trên TOÀN BỘ dữ liệu.

Một lượt đọc auth.txt.gz cho ngày 0-29, chỉ tài khoản người dạng U... (bỏ tài khoản máy C...$ và tài khoản hệ thống). Mỗi ngày ghi ra:
  data/processed/lanl_full_daily/base_dXX.parquet   feature trong ngày theo user
  data/processed/lanl_full_daily/edge_dXX.parquet   (user, src, dst): số sự kiện, NTLM thành công, thất bại
Bước 2 (lanl_userday_model.py) đi tuần tự theo ngày để tính độ mới lạ và chấm điểm.

  python src/lanl_full_userday.py      # khoảng 10 phút
"""
from __future__ import annotations

import argparse
import sys
import time

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.csv as pcsv

from common import AUTH_COLS, PROC, RAW

OUT = PROC / "lanl_full_daily"
LOGON_TYPES = ["Network", "Interactive", "RemoteInteractive", "Batch", "Service", "Unlock"]
SMOOTH_M = 20  # số sự kiện ảo khi làm mượt tỉ lệ (tài khoản 1-2 sự kiện không thành 0% hay 100%)


def day_features(parts: list[pd.DataFrame], hours: list[pd.DataFrame], dusers: list[pd.DataFrame], day: int):
    g = pd.concat(parts).groupby(["user", "src", "dst", "auth", "ltype", "ok"], sort=False, observed=True).n.sum().reset_index()
    h = pd.concat(hours).groupby(["user", "hour"], sort=False).n.sum().reset_index()
    du = pd.concat(dusers).drop_duplicates()
    g["remote"] = g.src != g.dst
    u = g.groupby("user", sort=False)
    n = u.n.sum()
    f = pd.DataFrame({"n_events": n, "n_fail": g[~g.ok].groupby("user").n.sum().reindex(n.index, fill_value=0),
                      "n_src": g.groupby("user").src.nunique(), "n_dst": g.groupby("user").dst.nunique(),
                      "n_dst_user": du.groupby("user").size().reindex(n.index, fill_value=0)})
    share = {"fail_ratio": ~g.ok, "remote_ratio": g.remote, "ntlm_ratio": g.auth.eq("NTLM"), "kerberos_ratio": g.auth.eq("Kerberos"),
             **{f"lt_{t.lower()}_ratio": g.ltype.eq(t) for t in LOGON_TYPES}}
    for name, m in share.items():
        k = (g.n * m).groupby(g.user).sum().reindex(n.index, fill_value=0)
        prior = float(k.sum() / n.sum())
        f[name] = (k + SMOOTH_M * prior) / (n + SMOOTH_M)
    hg = h.groupby("user")
    f["n_active_hours"] = hg.size()
    f["first_hour"], f["last_hour"] = hg.hour.min(), hg.hour.max()
    p = h.n / h.user.map(hg.n.sum())
    f["hour_entropy"] = (-(p * np.log(p))).groupby(h.user).sum()
    f["offhours_ratio"] = h[(h.hour < 7) | (h.hour >= 19)].groupby("user").n.sum().reindex(n.index, fill_value=0) / n
    f = f.reset_index().assign(day=day)
    e = g[g.remote].assign(ntlm_ok=lambda x: (x.auth == "NTLM") & x.ok, fail=lambda x: ~x.ok)
    e = e.assign(n_ntlm_ok=e.n * e.ntlm_ok, n_fail=e.n * e.fail).groupby(["user", "src", "dst"], sort=False)[["n", "n_ntlm_ok", "n_fail"]].sum().reset_index()
    f.to_parquet(OUT / f"base_d{day:02d}.parquet", index=False)
    e.assign(day=day).to_parquet(OUT / f"edge_d{day:02d}.parquet", index=False)
    return len(f), len(e)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("--auth", default=str(RAW / "auth.txt.gz"))
    ap.add_argument("--end-day", type=int, default=30, help="không bao gồm")
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    limit = a.end_day * 86400
    cols = ["time", "src_user", "dst_user", "src_comp", "dst_comp", "auth_type", "logon_type", "outcome"]
    reader = pcsv.open_csv(pa.input_stream(a.auth, compression="gzip", buffer_size=1 << 24),
                           read_options=pcsv.ReadOptions(column_names=AUTH_COLS, block_size=64 << 20),
                           convert_options=pcsv.ConvertOptions(include_columns=cols, column_types={"time": pa.int64(), **{c: pa.string() for c in AUTH_COLS[1:]}}))
    parts, hours, dusers, cur, t0, nread = [], [], [], 0, time.time(), 0

    def flush(day):
        if parts:
            nu, ne = day_features(parts, hours, dusers, day)
            print(f"ngày {day:2d}: {nu:,} user, {ne:,} cạnh, {nread:,} dòng đọc, {time.time() - t0:.0f}s", flush=True)
            parts.clear(), hours.clear(), dusers.clear()

    for b in reader:
        nread += b.num_rows
        last_t = b.column("time")[-1].as_py()
        u = b.column("src_user")
        m = pc.and_(pc.and_(pc.invert(pc.match_substring(u, "$")), pc.starts_with(u, "U")), pc.less(b.column("time"), limit))  # chỉ tài khoản người dạng U...
        b = b.filter(m)
        if b.num_rows:
            t = b.column("time").to_numpy()
            df = pd.DataFrame({"user": b.column("src_user").to_numpy(zero_copy_only=False), "src": b.column("src_comp").to_numpy(zero_copy_only=False),
                               "dst": b.column("dst_comp").to_numpy(zero_copy_only=False), "auth": b.column("auth_type").to_numpy(zero_copy_only=False),
                               "ltype": b.column("logon_type").to_numpy(zero_copy_only=False), "ok": pc.equal(b.column("outcome"), "Success").to_numpy(zero_copy_only=False),
                               "duser": b.column("dst_user").to_numpy(zero_copy_only=False), "day": t // 86400, "hour": (t % 86400) // 3600, "n": 1})
            for day, d in df.groupby("day", sort=True):
                if day != cur:
                    flush(cur)
                    cur = day
                parts.append(d.groupby(["user", "src", "dst", "auth", "ltype", "ok"], sort=False).n.sum().reset_index())
                hours.append(d.groupby(["user", "hour"], sort=False).n.sum().reset_index())
                dusers.append(d[["user", "duser"]].drop_duplicates())
        if last_t >= limit:
            break
    flush(cur)
    print(f"Xong: {nread:,} dòng đọc, {time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    main()
