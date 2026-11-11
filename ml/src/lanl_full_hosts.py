"""Một lượt đọc TOÀN BỘ auth.txt.gz để lấy thống kê theo máy không bị thiên lệch do lấy mẫu.

Mẫu dùng để train giữ toàn bộ user red team và 5% user thường, nên mọi phép đếm "bao nhiêu user dùng máy này"
trên mẫu đều bị lệch về phía máy mà red team dùng. Ở đây đếm trên mọi tài khoản người (bỏ tài khoản máy C...$
và ANONYMOUS), chỉ đăng nhập từ xa (nguồn khác đích, không có '?'). Không dùng nhãn.

Đầu ra (data/processed/):
  full_user_src_day.parquet   user, src, day, n (số sự kiện), ntlm (số NTLM thành công)
  full_user_dst_first.parquet user, dst, first_win (giờ đầu tiên user vào máy đích)

  python src/lanl_full_hosts.py            # khoảng 30-60 phút
"""
from __future__ import annotations

import argparse
import sys
import time

import pandas as pd
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.csv as pcsv

from common import AUTH_COLS, PROC, RAW


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("--auth", default=str(RAW / "auth.txt.gz"))
    ap.add_argument("--end-day", type=int, default=58, help="không bao gồm")
    a = ap.parse_args()
    limit = a.end_day * 86400
    stream = pa.input_stream(a.auth, compression="gzip", buffer_size=1 << 24)
    reader = pcsv.open_csv(stream, read_options=pcsv.ReadOptions(column_names=AUTH_COLS, block_size=64 << 20),
                           convert_options=pcsv.ConvertOptions(include_columns=["time", "src_user", "src_comp", "dst_comp", "auth_type", "outcome"],
                                                               column_types={"time": pa.int64(), **{c: pa.string() for c in AUTH_COLS[1:]}}))
    src_parts, dst_parts, pend_s, pend_d = [], [], [], []
    n, kept, t0, last_day = 0, 0, time.time(), -1

    def flush():
        if pend_s:
            src_parts.append(pd.concat(pend_s).groupby(["user", "src", "day"], sort=False, observed=True)[["n", "ntlm"]].sum().reset_index())
            dst_parts.append(pd.concat(pend_d).groupby(["user", "dst"], sort=False, observed=True).first_win.min().reset_index())
            pend_s.clear(), pend_d.clear()

    for batch in reader:
        n += batch.num_rows
        t = batch.column("time")
        u, s, d = batch.column("src_user"), batch.column("src_comp"), batch.column("dst_comp")
        m = pc.and_(pc.and_(pc.invert(pc.match_substring(u, "$")), pc.invert(pc.starts_with(u, "ANONYMOUS"))),
                    pc.and_(pc.and_(pc.not_equal(s, d), pc.not_equal(s, "?")), pc.and_(pc.not_equal(d, "?"), pc.less(t, limit))))
        b = batch.filter(m)
        if b.num_rows:
            df = pd.DataFrame({"user": b.column("src_user").to_numpy(zero_copy_only=False), "src": b.column("src_comp").to_numpy(zero_copy_only=False),
                               "dst": b.column("dst_comp").to_numpy(zero_copy_only=False), "time": b.column("time").to_numpy(),
                               "ntlm": pc.and_(pc.equal(b.column("auth_type"), "NTLM"), pc.equal(b.column("outcome"), "Success")).to_numpy(zero_copy_only=False)})
            df["day"], df["n"], df["first_win"] = df.time // 86400, 1, df.time // 3600
            df["ntlm"] = df.ntlm.astype("int32")
            pend_s.append(df.groupby(["user", "src", "day"], sort=False)[["n", "ntlm"]].sum().reset_index())
            pend_d.append(df.groupby(["user", "dst"], sort=False).first_win.min().reset_index())
            kept += len(df)
        day = int(t[-1].as_py()) // 86400
        if day != last_day:
            flush()
            print(f"ngày {day:2d}: {n:,} dòng đọc, {kept:,} giữ, {time.time() - t0:.0f}s", flush=True)
            last_day = day
        if int(t[-1].as_py()) >= limit:
            break
    flush()
    us = pd.concat(src_parts).groupby(["user", "src", "day"], sort=False)[["n", "ntlm"]].sum().reset_index()
    ud = pd.concat(dst_parts).groupby(["user", "dst"], sort=False).first_win.min().reset_index()
    us.to_parquet(PROC / "full_user_src_day.parquet", index=False)
    ud.to_parquet(PROC / "full_user_dst_first.parquet", index=False)
    print(f"Xong: {n:,} dòng, {kept:,} giữ, {us.user.nunique():,} user, {len(us):,} dòng user-nguồn-ngày, {len(ud):,} cặp user-đích, {time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    main()
