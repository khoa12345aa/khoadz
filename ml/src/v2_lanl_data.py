"""v2 - lớp dữ liệu LANL chi tiết hơn v1 (giữ thêm auth_orient: TGS/TGT/LogOn...).

extract : đọc auth.txt.gz MỘT lần cho ngày 0-57 (chỉ tài khoản người U..., như v1), mỗi ngày lưu
          g_dXX  (user, src, dst, auth, ltype, orient, ok) -> n
          h_dXX  (user, hour) -> n
          du_dXX (user, duser)
          vào data/processed/lanl_v2_raw/
verify  : gộp g/h/du bỏ cột orient và tính lại base/edge bằng hàm v1 (lanl_full_userday.day_features);
          phải KHỚP TUYỆT ĐỐI với data/processed/lanl_full_daily_57 cho mọi ngày (kiểm tra tái lập).
derive  : sinh dữ liệu mô hình v2 cho một biến thể (gốc hoặc có chèn: cộng dòng chèn vào g/h/du của ngày tương ứng):
          base_dXX (như v1), edge_dXX (thêm n_ok, n_net_ok, n_tgs, n_tgt), srcfail_dXX (theo máy nguồn), us (full_user_src_day)

  python src/v2_lanl_data.py extract
  python src/v2_lanl_data.py verify
  python src/v2_lanl_data.py derive --name orig
  python src/v2_lanl_data.py derive --name dev --inject E:/SOC-UEBA/data_attack/inject_dev
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.csv as pcsv

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lanl_full_userday as lfu  # noqa: E402
from common import AUTH_COLS, PROC, RAW  # noqa: E402

RAWV2 = PROC / "lanl_v2_raw"
END_DAY = 58  # không bao gồm
DAY = 86400
GKEYS = ["user", "src", "dst", "auth", "ltype", "orient", "ok"]


def to_frame(d: pd.DataFrame):
    return (d.groupby(GKEYS, sort=False).n.sum().reset_index(),
            d.groupby(["user", "hour"], sort=False).n.sum().reset_index(),
            d[["user", "duser"]].drop_duplicates())


def extract(a):
    RAWV2.mkdir(parents=True, exist_ok=True)
    cols = AUTH_COLS
    reader = pcsv.open_csv(pa.input_stream(str(a.auth), compression="gzip", buffer_size=1 << 24),
                           read_options=pcsv.ReadOptions(column_names=AUTH_COLS, block_size=64 << 20),
                           convert_options=pcsv.ConvertOptions(include_columns=cols, column_types={"time": pa.int64(), **{c: pa.string() for c in AUTH_COLS[1:]}}))
    limit = END_DAY * DAY
    G, H, U, cur, t0, nread = [], [], [], None, time.time(), 0

    def flush(day):
        if day is None or not G:
            return
        g = pd.concat(G).groupby(GKEYS, sort=False).n.sum().reset_index()
        h = pd.concat(H).groupby(["user", "hour"], sort=False).n.sum().reset_index()
        u = pd.concat(U).drop_duplicates()
        g.to_parquet(RAWV2 / f"g_d{day:02d}.parquet", index=False)
        h.to_parquet(RAWV2 / f"h_d{day:02d}.parquet", index=False)
        u.to_parquet(RAWV2 / f"du_d{day:02d}.parquet", index=False)
        print(f"ngày {day:2d}: g {len(g):,} dòng, {nread:,} dòng đọc, {time.time() - t0:.0f}s", flush=True)
        G.clear(), H.clear(), U.clear()

    for b in reader:
        nread += b.num_rows
        last_t = b.column("time")[-1].as_py()
        u = b.column("src_user")
        m = pc.and_(pc.and_(pc.invert(pc.match_substring(u, "$")), pc.starts_with(u, "U")), pc.less(b.column("time"), limit))
        b = b.filter(m)
        if b.num_rows:
            t = b.column("time").to_numpy()
            col = lambda c: b.column(c).to_numpy(zero_copy_only=False)  # noqa: E731
            df = pd.DataFrame({"user": col("src_user"), "src": col("src_comp"), "dst": col("dst_comp"), "auth": col("auth_type"),
                               "ltype": col("logon_type"), "orient": col("auth_orient"),
                               "ok": pc.equal(b.column("outcome"), "Success").to_numpy(zero_copy_only=False),
                               "duser": col("dst_user"), "day": t // DAY, "hour": (t % DAY) // 3600, "n": 1})
            for day, d in df.groupby("day", sort=True):
                day = int(day)
                if day != cur:
                    flush(cur)
                    cur = day
                g, h, du = to_frame(d)
                G.append(g), H.append(h), U.append(du)
        if last_t >= limit:
            break
    flush(cur)
    print(f"Xong extract: {nread:,} dòng đọc, {time.time() - t0:.0f}s", flush=True)


def extract_fail(a):
    """Thất bại theo (máy nguồn, giờ, user) cho ngày 0-57 (để đo độ dồn của password spraying trong một giờ)."""
    reader = pcsv.open_csv(pa.input_stream(str(a.auth), compression="gzip", buffer_size=1 << 24),
                           read_options=pcsv.ReadOptions(column_names=AUTH_COLS, block_size=64 << 20),
                           convert_options=pcsv.ConvertOptions(include_columns=["time", "src_user", "src_comp", "outcome"],
                                                               column_types={"time": pa.int64(), **{c: pa.string() for c in ("src_user", "src_comp", "outcome")}}))
    limit, parts, t0 = END_DAY * DAY, [], time.time()
    for b in reader:
        last_t = b.column("time")[-1].as_py()
        u = b.column("src_user")
        m = pc.and_(pc.and_(pc.and_(pc.invert(pc.match_substring(u, "$")), pc.starts_with(u, "U")), pc.less(b.column("time"), limit)),
                    pc.not_equal(b.column("outcome"), "Success"))
        b = b.filter(m)
        if b.num_rows:
            t = b.column("time").to_numpy()
            parts.append(pd.DataFrame({"src": b.column("src_comp").to_numpy(zero_copy_only=False), "user": b.column("src_user").to_numpy(zero_copy_only=False),
                                       "day": t // DAY, "hour": (t % DAY) // 3600}).drop_duplicates())
        if last_t >= limit:
            break
    f = pd.concat(parts, ignore_index=True).drop_duplicates()
    f.to_parquet(RAWV2 / "fail_src_hour_user.parquet", index=False)
    print(f"Xong extract_fail: {len(f):,} dòng, {time.time() - t0:.0f}s", flush=True)


# ---------------------------------------------------------------- đọc 1 ngày (+ dòng chèn)
def read_inject(folder: Path | None) -> pd.DataFrame | None:
    if folder is None:
        return None
    d = pd.read_csv(Path(folder) / "inject_auth.txt", header=None, names=AUTH_COLS)
    return pd.DataFrame({"user": d.src_user, "src": d.src_comp, "dst": d.dst_comp, "auth": d.auth_type, "ltype": d.logon_type,
                         "orient": d.auth_orient, "ok": d.outcome == "Success", "duser": d.dst_user,
                         "day": d.time // DAY, "hour": (d.time % DAY) // 3600, "n": 1})


def load_day(day: int, inj: pd.DataFrame | None):
    g = pd.read_parquet(RAWV2 / f"g_d{day:02d}.parquet")
    h = pd.read_parquet(RAWV2 / f"h_d{day:02d}.parquet")
    du = pd.read_parquet(RAWV2 / f"du_d{day:02d}.parquet")
    if inj is not None and (inj.day == day).any():
        gi, hi, ui = to_frame(inj[inj.day == day])
        g = pd.concat([g, gi]).groupby(GKEYS, sort=False).n.sum().reset_index()
        h = pd.concat([h, hi]).groupby(["user", "hour"], sort=False).n.sum().reset_index()
        du = pd.concat([du, ui]).drop_duplicates()
    return g, h, du


def v1_parts(g: pd.DataFrame):
    return g.groupby(["user", "src", "dst", "auth", "ltype", "ok"], sort=False).n.sum().reset_index()


def verify(a):
    import inject_eval as ie
    tmp = PROC / "v2_verify_tmp"
    tmp.mkdir(exist_ok=True)
    lfu.OUT = tmp
    bad = []
    for day in range(END_DAY):
        g, h, du = load_day(day, None)
        lfu.day_features([v1_parts(g)], [h], [du], day)
        ok_b = ie.same(tmp / f"base_d{day:02d}.parquet", PROC / "lanl_full_daily_57" / f"base_d{day:02d}.parquet", ["user"])
        ok_e = ie.same(tmp / f"edge_d{day:02d}.parquet", PROC / "lanl_full_daily_57" / f"edge_d{day:02d}.parquet", ["user", "src", "dst"])
        print(f"ngày {day:2d}: base {'KHỚP' if ok_b else 'LỆCH'}, edge {'KHỚP' if ok_e else 'LỆCH'}", flush=True)
        if not (ok_b and ok_e):
            bad.append(day)
    print("KẾT QUẢ:", "khớp toàn bộ 58 ngày" if not bad else f"lệch ở ngày {bad}")


# ---------------------------------------------------------------- derive
def edge_v2(g: pd.DataFrame, day: int) -> pd.DataFrame:
    e = g[g.src != g.dst]
    w = lambda m: e.n * m  # noqa: E731
    e = e.assign(n_ntlm_ok=w((e.auth == "NTLM") & e.ok), n_fail=w(~e.ok), n_ok=w(e.ok), n_net_ok=w((e.ltype == "Network") & e.ok),
                 n_tgs=w(e.orient == "TGS"), n_tgt=w(e.orient == "TGT"))
    return e.groupby(["user", "src", "dst"], sort=False)[["n", "n_ntlm_ok", "n_fail", "n_ok", "n_net_ok", "n_tgs", "n_tgt"]].sum().reset_index().assign(day=day)


def srcfail(g: pd.DataFrame, day: int) -> pd.DataFrame:
    """Theo máy nguồn: số tài khoản khác nhau có thất bại (mọi sự kiện, kể cả tại chỗ), và số tài khoản dùng máy."""
    f = g[~g.ok & (g.src != "?")]
    out = pd.DataFrame({"n_fail_users": f.groupby("src").user.nunique(), "n_fail_events": f.groupby("src").n.sum()})
    out["n_users"] = g[g.src != "?"].groupby("src").user.nunique().reindex(out.index)
    # danh sách tài khoản thất bại (để đưa vào phạm vi điều tra), chỉ giữ cho máy có >= 2 tài khoản
    multi = out.index[out.n_fail_users >= 2]
    out["fail_users"] = f[f.src.isin(multi)].groupby("src").user.agg(lambda x: sorted(set(x))).reindex(out.index)
    out["fail_users"] = out.fail_users.apply(lambda x: x if isinstance(x, list) else [])
    return out.reset_index().assign(day=day)


def derive(a):
    out = PROC / f"lanl_v2_{a.name}"
    out.mkdir(parents=True, exist_ok=True)
    inj = read_inject(Path(a.inject) if a.inject else None)
    lfu.OUT = out
    t0 = time.time()
    hmax = None
    fp = RAWV2 / "fail_src_hour_user.parquet"
    if fp.exists():  # số tài khoản thất bại nhiều nhất trong MỘT giờ, theo (máy nguồn, ngày)
        fl = pd.read_parquet(fp)
        if inj is not None:
            fi = inj[~inj.ok][["src", "user", "day", "hour"]]
            fl = pd.concat([fl, fi], ignore_index=True).drop_duplicates()
        fl = fl[fl.src != "?"]
        hmax = fl.groupby(["src", "day", "hour"], sort=False).user.nunique().groupby(["src", "day"]).max().rename("n_fail_users_hmax")
    for day in range(END_DAY):
        g, h, du = load_day(day, inj)
        lfu.day_features([v1_parts(g)], [h], [du], day)
        (out / f"edge_d{day:02d}.parquet").unlink()  # thay bằng edge v2 (cùng các cột v1 + cột mới)
        edge_v2(g, day).to_parquet(out / f"edge_d{day:02d}.parquet", index=False)
        sf = srcfail(g, day)
        if hmax is not None:
            sf = sf.join(hmax.xs(day, level="day") if day in hmax.index.get_level_values("day") else pd.Series(dtype=float, name="n_fail_users_hmax"), on="src")
            sf["n_fail_users_hmax"] = sf.n_fail_users_hmax.fillna(0)
        sf.to_parquet(out / f"srcfail_d{day:02d}.parquet", index=False)
    # full_user_src_day: dùng đúng file v1 (có cả vài tài khoản không phải U...) + dòng chèn, như inject_eval.build
    us = pd.read_parquet(PROC / "full_user_src_day.parquet")
    if inj is not None:
        add = inj.groupby(["user", "src", "dst", "auth", "ok", "day"], sort=False).n.sum().reset_index()
        add = add[(add.src != add.dst) & (add.src != "?") & (add.dst != "?")]
        add = add.assign(ntlm=((add.auth == "NTLM") & add.ok).astype(int) * add.n).groupby(["user", "src", "day"], sort=False)[["n", "ntlm"]].sum().reset_index()
        us = pd.concat([us, add], ignore_index=True).groupby(["user", "src", "day"], sort=False)[["n", "ntlm"]].sum().reset_index()
    us.to_parquet(out / "full_user_src_day.parquet", index=False)
    print(f"Xong derive {a.name}: {out} ({time.time() - t0:.0f}s)")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["extract", "extract_fail", "verify", "derive"])
    ap.add_argument("--auth", default=str(RAW / "auth.txt.gz"))
    ap.add_argument("--name", default="orig")
    ap.add_argument("--inject", default=None)
    a = ap.parse_args()
    {"extract": extract, "extract_fail": extract_fail, "verify": verify, "derive": derive}[a.stage](a)
