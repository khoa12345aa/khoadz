"""Test sạch bằng chèn log OTRF vào LANL: trộn, chạy pipeline ĐÃ ĐÓNG BĂNG, chấm theo mục 4 của giao thức trong FROZEN.md.

Không sửa file nào của pipeline. Script import các hàm đã khoá và chỉ đổi đường dẫn đầu vào/đầu ra:
  lanl_full_userday.day_features  -> gộp lại base/edge cho các ngày có chèn (thư mục mới)
  lanl_pivot.host_days            -> máy bàn đạp trên full_user_src_day đã cộng dòng chèn
  lanl_userday_model.pivot_feature, lanl_userday_v2.run (biến thể B, có cách ly) -> điểm user-ngày ngày 0-57
  risk_incidents.risk / host_queue -> incident 25 user + 5 máy mỗi ngày, tham số lấy từ reports/incidents.json
Thay đổi cấu hình duy nhất: risk_incidents.TEST được nới tới ngày 57 để ma trận rủi ro chạy hết ngày 30-57.
Sửa 2026-11-15 (trước khi chấm, chỉ phần kiểm tra tái lập của build): định nghĩa "remote" bỏ máy '?' như
lanl_full_hosts.py, và phép so với full_user_src_day gốc chỉ xét tài khoản U... (file gốc có thêm NETWORK SERVICE).

Đặt file này trong ml/src rồi chạy bằng python của venv:
  python src/inject_eval.py build  --inject E:\\SOC-UEBA\\data_attack\\inject
  python src/inject_eval.py score  --inject E:\\SOC-UEBA\\data_attack\\inject
build: đọc auth.txt.gz một lượt (khoảng 20-40 phút), kèm 3 phép kiểm tra tái lập.
score: chạy pipeline hai lần (gốc và có chèn), chấm, ghi reports/inject_eval.md.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.csv as pcsv

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402
import lanl_full_userday as lfu  # noqa: E402
from common import AUTH_COLS, PROC, RAW, REPORTS  # noqa: E402

DAY = 86400
D_ORIG = PROC / "lanl_full_daily_57"
D_INJ = PROC / "lanl_full_daily_57_inject"
WORK = PROC / "inject_eval"
US_ORIG = PROC / "full_user_src_day.parquet"
US_INJ = WORK / "full_user_src_day.parquet"


# ---------------------------------------------------------------- đọc dòng chèn
def read_inject(folder: Path) -> pd.DataFrame:
    d = pd.read_csv(folder / "inject_auth.txt", header=None, names=AUTH_COLS)
    d["day"], d["hour"] = d.time // DAY, (d.time % DAY) // 3600
    return d


def as_parts(d: pd.DataFrame):
    """Đổi dòng log sang đúng 3 phần mà lanl_full_userday gom cho mỗi khối."""
    df = pd.DataFrame({"user": d.src_user.to_numpy(), "src": d.src_comp.to_numpy(), "dst": d.dst_comp.to_numpy(),
                       "auth": d.auth_type.to_numpy(), "ltype": d.logon_type.to_numpy(), "ok": (d.outcome == "Success").to_numpy(),
                       "duser": d.dst_user.to_numpy(), "day": d.day.to_numpy(), "hour": d.hour.to_numpy(), "n": 1})
    return (df.groupby(["user", "src", "dst", "auth", "ltype", "ok"], sort=False).n.sum().reset_index(),
            df.groupby(["user", "hour"], sort=False).n.sum().reset_index(),
            df[["user", "duser"]].drop_duplicates())


def same(a: Path, b: Path, keys) -> bool:
    x, y = pd.read_parquet(a), pd.read_parquet(b)
    if len(x) != len(y) or set(x.columns) != set(y.columns):
        return False
    x, y = x.sort_values(keys).reset_index(drop=True), y[x.columns].sort_values(keys).reset_index(drop=True)
    num = x.select_dtypes("number").columns
    return bool(np.allclose(x[num].to_numpy(float), y[num].to_numpy(float), equal_nan=True)
                and (x.drop(columns=num).astype(str).values == y.drop(columns=num).astype(str).values).all())


# ---------------------------------------------------------------- build
US_DEFS = [(scope, nmode, ntl) for scope in ("all", "remote") for nmode in ("all", "success") for ntl in ("ntlm_ok", "ntlm_any")]


def us_counts(df: pd.DataFrame, scope, nmode, ntl) -> pd.DataFrame:
    # "remote" giống lanl_full_hosts.py: nguồn khác đích và không có máy '?' (sửa 2026-11-15, trước khi chấm)
    d = df if scope == "all" else df[(df.src != df.dst) & (df.src != "?") & (df.dst != "?")]
    if nmode == "success":
        d = d[d.ok]
    nt = (d.auth == "NTLM") & (d.ok if ntl == "ntlm_ok" else True)
    return d.assign(ntlm=nt.astype(int) * d.n).groupby(["user", "src", "day"], sort=False)[["n", "ntlm"]].sum().reset_index()


def build(a):
    sys.stdout.reconfigure(encoding="utf-8")
    inj = read_inject(Path(a.inject))
    days = sorted(int(x) for x in inj.day.unique())
    check_day = days[0]
    print(f"{len(inj)} dòng chèn trên {len(days)} ngày; ngày kiểm tra tái lập: {check_day}", flush=True)
    WORK.mkdir(parents=True, exist_ok=True)
    tmp = WORK / "check_raw_only"
    tmp.mkdir(exist_ok=True)
    # 1) chép nguyên thư mục gốc rồi ghi đè các ngày có chèn
    D_INJ.mkdir(parents=True, exist_ok=True)
    for f in D_ORIG.glob("*.parquet"):
        shutil.copy2(f, D_INJ / f.name)

    cols = ["time", "src_user", "dst_user", "src_comp", "dst_comp", "auth_type", "logon_type", "outcome"]
    reader = pcsv.open_csv(pa.input_stream(str(a.auth), compression="gzip", buffer_size=1 << 24),
                           read_options=pcsv.ReadOptions(column_names=AUTH_COLS, block_size=64 << 20),
                           convert_options=pcsv.ConvertOptions(include_columns=cols, column_types={"time": pa.int64(), **{c: pa.string() for c in AUTH_COLS[1:]}}))
    limit, lo = (days[-1] + 1) * DAY, days[0] * DAY
    parts, hours, dusers, rawdf, cur, t0, nread = [], [], [], [], None, time.time(), 0
    us_check = None

    def flush(day):
        nonlocal us_check
        if day is None or not parts:
            return
        if day == check_day:  # kiểm tra: gộp lại chỉ từ log thô phải ra đúng file gốc
            lfu.OUT = tmp
            lfu.day_features(list(parts), list(hours), list(dusers), day)
            ok_b = same(tmp / f"base_d{day:02d}.parquet", D_ORIG / f"base_d{day:02d}.parquet", ["user"])
            ok_e = same(tmp / f"edge_d{day:02d}.parquet", D_ORIG / f"edge_d{day:02d}.parquet", ["user", "src", "dst"])
            print(f"  kiểm tra tái lập ngày {day}: base {'KHỚP' if ok_b else 'LỆCH'}, edge {'KHỚP' if ok_e else 'LỆCH'}", flush=True)
            if not (ok_b and ok_e):
                raise SystemExit("Gộp lại không ra đúng file gốc -> dừng, không chấm.")
            raw = pd.concat(rawdf, ignore_index=True)
            orig = pd.read_parquet(US_ORIG)
            orig = orig[orig.day == day]
            # file gốc có cả tài khoản không phải U... (vd NETWORK SERVICE); log đọc ở đây chỉ giữ U..., nên so trên U...
            # (mọi dòng chèn đều là tài khoản U..., phần còn lại của file gốc giữ nguyên) (sửa 2026-11-15, trước khi chấm)
            orig = orig[orig.user.astype(str).str.startswith("U")]
            if not orig.user.astype(str).str.contains("@").any():  # file lưu user không kèm domain
                raw["user"] = raw.user.str.split("@").str[0]
            for dfn in US_DEFS:
                c = us_counts(raw, *dfn)
                m = orig.merge(c, on=["user", "src", "day"], how="outer", suffixes=("_o", "_c")).fillna(0)
                if len(m) == len(orig) and np.array_equal(m.n_o, m.n_c) and np.array_equal(m.ntlm_o, m.ntlm_c):
                    us_check = dfn
                    break
            print(f"  định nghĩa full_user_src_day: {us_check}", flush=True)
            if us_check is None:
                raise SystemExit("Không suy ra được cách tính full_user_src_day -> gửi lanl_full_hosts.py để sửa.")
        p, h, du = as_parts(inj[inj.day == day])
        lfu.OUT = D_INJ
        nu, ne = lfu.day_features(parts + [p], hours + [h], dusers + [du], day)
        print(f"ngày {day}: {nu:,} user, {ne:,} cạnh (có chèn), {nread:,} dòng đọc, {time.time() - t0:.0f}s", flush=True)
        parts.clear(), hours.clear(), dusers.clear(), rawdf.clear()

    for b in reader:
        nread += b.num_rows
        last_t = b.column("time")[-1].as_py()
        if last_t < lo:
            continue
        u = b.column("src_user")
        m = pc.and_(pc.and_(pc.invert(pc.match_substring(u, "$")), pc.starts_with(u, "U")), pc.less(b.column("time"), limit))
        b = b.filter(m)
        if not b.num_rows:
            if last_t >= limit:
                break
            continue
        t = b.column("time").to_numpy()
        df = pd.DataFrame({"user": b.column("src_user").to_numpy(zero_copy_only=False), "src": b.column("src_comp").to_numpy(zero_copy_only=False),
                           "dst": b.column("dst_comp").to_numpy(zero_copy_only=False), "auth": b.column("auth_type").to_numpy(zero_copy_only=False),
                           "ltype": b.column("logon_type").to_numpy(zero_copy_only=False), "ok": pc.equal(b.column("outcome"), "Success").to_numpy(zero_copy_only=False),
                           "duser": b.column("dst_user").to_numpy(zero_copy_only=False), "day": t // 86400, "hour": (t % 86400) // 3600, "n": 1})
        for day, d in df.groupby("day", sort=True):
            day = int(day)
            if day != cur:
                flush(cur)
                cur = day
            if day not in days:
                continue
            parts.append(d.groupby(["user", "src", "dst", "auth", "ltype", "ok"], sort=False).n.sum().reset_index())
            hours.append(d.groupby(["user", "hour"], sort=False).n.sum().reset_index())
            dusers.append(d[["user", "duser"]].drop_duplicates())
            if day == check_day:
                rawdf.append(d.groupby(["user", "src", "dst", "auth", "ok"], sort=False).n.sum().reset_index().assign(day=day))
        if last_t >= limit:
            break
    flush(cur)
    # 2) full_user_src_day có chèn
    idf = pd.DataFrame({"user": inj.src_user, "src": inj.src_comp, "dst": inj.dst_comp, "auth": inj.auth_type,
                        "ok": inj.outcome == "Success", "day": inj.day, "n": 1})
    us = pd.read_parquet(US_ORIG)
    if not us.user.astype(str).str.contains("@").any():
        idf["user"] = idf.user.str.split("@").str[0]
    add = us_counts(idf, *us_check)
    us = pd.concat([us, add], ignore_index=True).groupby(["user", "src", "day"], sort=False)[["n", "ntlm"]].sum().reset_index()
    us.to_parquet(US_INJ, index=False)
    json.dump({"days": days, "check_day": check_day, "us_def": us_check}, open(WORK / "build.json", "w"))
    print(f"Xong build: {time.time() - t0:.0f}s. Dữ liệu chèn: {D_INJ}, {US_INJ}", flush=True)


# ---------------------------------------------------------------- score
def pipeline(daily: Path, us_path: Path, tag: str, params: dict):
    """Chạy đúng các hàm đã khoá trên một bộ dữ liệu; trả về (điểm user-ngày, incident user, hàng đợi máy)."""
    import lanl_pivot
    import lanl_userday_model
    import lanl_userday_v2 as v2
    import risk_incidents as ri
    from cert_eval import self_deviation

    shadow = WORK / f"shadow_{tag}"
    shadow.mkdir(parents=True, exist_ok=True)
    us = pd.read_parquet(us_path)
    h = lanl_pivot.host_days(us)
    h.to_parquet(shadow / "pivot_hosts.parquet", index=False)
    us.to_parquet(shadow / "full_user_src_day.parquet", index=False)
    # pivot_feature đọc từ PROC: trỏ tạm sang thư mục bóng chứa bản tương ứng
    old = (common.PROC, lanl_userday_model.PROC)
    common.PROC = lanl_userday_model.PROC = shadow
    try:
        piv = lanl_userday_model.pivot_feature()
    finally:
        common.PROC, lanl_userday_model.PROC = old
    # tiền xử lý y hệt lanl_userday_v2.main()
    base_raw = pd.concat([pd.read_parquet(p) for p in sorted(daily.glob("base_d*.parquet"))], ignore_index=True)
    e = pd.concat([pd.read_parquet(p) for p in sorted(daily.glob("edge_d*.parquet"))], ignore_index=True)
    e = e[(e.src != "?") & (e.dst != "?")]
    base = base_raw.copy()
    base[v2.BASE_COUNTS] = np.log1p(base[v2.BASE_COUNTS])
    base = base.rename(columns={"day": "dnum"}).assign(day=lambda x: pd.to_datetime(x.dnum, unit="D"))
    base = self_deviation(base, v2.BASE_COUNTS)
    zc = [c for c in base.columns if c.startswith("z_")]
    base[zc] = base[zc].clip(-10, 10)
    base = base.drop(columns="day").rename(columns={"dnum": "day"})
    t0 = time.time()
    f = v2.run(base, e, piv, True)  # biến thể B (cách ly) đã chọn
    print(f"  [{tag}] điểm user-ngày xong sau {time.time() - t0:.0f}s", flush=True)
    s = f[["user", "day", "score"]]
    # incident: tham số đã khoá; chỉ nới TEST tới ngày 57 để ma trận rủi ro chạy hết
    ri.TEST = (ri.TEST[0], 57)
    rp = ri.rule_points(ri.rule_hits(base_raw[base_raw.day >= ri.TRAIN[0]]))
    rk = ri.risk(s, rp, params["decay"], params["ml_weight"], params["ml_floor"], bool(params["rule"]))
    rk["rank"] = rk.groupby("day").risk.rank(ascending=False, method="first")
    top = rk[rk["rank"] <= ri.USER_BUDGET]
    hq = ri.host_queue(h, us, False)
    return s, rk, top, hq


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    c = (p + z * z / (2 * n)) / (1 + z * z / n)
    w = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return (c - w, c + w)


def score(a):
    sys.stdout.reconfigure(encoding="utf-8")
    plan = pd.read_csv(Path(a.inject) / "inject_plan.csv")
    params = json.loads((REPORTS / "incidents.json").read_text(encoding="utf-8"))["params"]
    print(f"Tham số incident đã khoá: {params}", flush=True)
    res = {}
    for tag, daily, usp in (("goc", D_ORIG, US_ORIG), ("chen", D_INJ, US_INJ)):
        res[tag] = pipeline(daily, usp, tag, params)

    # kiểm tra tái lập: điểm ngày 0-29 của lần chạy gốc phải khớp file đã lưu
    s0 = res["goc"][0]
    stored = pd.read_parquet(PROC / "lanl_userday_v2.parquet")[["user", "day", "score"]]
    m = stored.merge(s0, on=["user", "day"], suffixes=("_l", "_r"))
    max_diff = float((m.score_l - m.score_r).abs().max()) if len(m) else float("nan")
    print(f"  kiểm tra: điểm ngày 0-29 lệch tối đa {max_diff:.2e} trên {len(m):,} user-ngày", flush=True)

    def norm(u):
        return u if "@" in u else f"{u}@DOM1"

    def lists(tag, day):
        _, rk, top, hq = res[tag]
        users = set(top.loc[top.day == day, "user"].astype(str))
        q = hq[hq.day == day]
        hosts = set(q.src.astype(str))
        scoped = {norm(str(u)) for lst in q.scope for u in lst}
        r = rk[rk.day == day].set_index("user")
        return users, hosts, scoped, r

    rows = []
    for p in plan.itertuples():
        v = norm(str(p.victim))
        gu, gh, gs, gr = lists("goc", p.day)
        cu, ch, cs, cr = lists("chen", p.day)
        in_c = v in cu or v in cs or str(p.foothold) in ch
        in_g = v in gu or v in gs or str(p.foothold) in gh
        spray = [norm(x) for x in str(p.spray_users).split(";") if x and x != "nan"]
        rows.append({"inject_id": p.inject_id, "sample": p.sample, "day": p.day, "victim": v, "caught": in_c and not in_g,
                     "already_listed": in_g, "rank_goc": gr["rank"].get(v, np.nan), "rank_chen": cr["rank"].get(v, np.nan),
                     "risk_goc": gr.risk.get(v, 0.0), "risk_chen": cr.risk.get(v, 0.0),
                     "spray_listed": sum(x in cu or x in cs for x in spray), "n_spray": len(spray)})
    r = pd.DataFrame(rows)
    WORK.mkdir(parents=True, exist_ok=True)
    r.to_csv(WORK / "inject_result.csv", index=False)

    pred = {"purplesharp_ad": "Bắt được phần lớn", "psremoting_covenant": "Bắt được một phần", "wmi_covenant": "Bắt được một phần",
            "wmi_empire": "Bắt được một phần", "psexec": "Phần lớn bỏ sót", "overpass_the_hash": "Bỏ sót", "pass_the_ticket": "Bỏ sót"}
    summ = []
    for smp, g in r.groupby("sample", sort=False):
        k, n = int(g.caught.sum()), len(g)
        lo, hi = wilson(k, n)
        summ.append({"mẫu": smp, "bắt được": f"{k}/{n}", "Wilson 95%": f"{lo:.0%}–{hi:.0%}", "đã có sẵn trong incident": int(g.already_listed.sum()),
                     "hạng trung vị (gốc → chèn)": f"{g.rank_goc.median():.0f} → {g.rank_chen.median():.0f}", "dự đoán ghi trước": pred.get(smp, "")})
    k, n = int(r.caught.sum()), len(r)
    lo, hi = wilson(k, n)
    # incident thật bị đẩy ra
    disp = []
    for d in sorted(plan.day.unique()):
        gu = set(res["goc"][2].loc[res["goc"][2].day == d, "user"])
        cu = set(res["chen"][2].loc[res["chen"][2].day == d, "user"])
        disp.append(len(gu - cu))
    ps = r[r["sample"] == "purplesharp_ad"]
    md = lambda df: "\n".join(["| " + " | ".join(df.columns) + " |", "|" + "---|" * len(df.columns)] +
                              ["| " + " | ".join(str(x) for x in row) + " |" for row in df.itertuples(index=False)])
    text = ["# Test sạch: chèn log công cụ tấn công thật (OTRF) vào LANL ngày 30–57 (tự sinh bởi inject_eval.py)", "",
            "Giao thức, mã băm dữ liệu chèn và dấu thời gian: ml/FROZEN.md mục 4, ml/FROZEN_inject.sha256. Chạy đúng một lần.",
            "Pipeline đã khoá chạy hai lần: trên dữ liệu gốc và dữ liệu có chèn. Chỉ tính bắt được khi nạn nhân (hoặc máy kẻ tấn công đứng)",
            "có trong incident của bản chèn mà không có trong bản gốc.", "",
            f"Tham số incident: {params}. Hàng đợi: {25} user + {5} máy mỗi ngày.",
            f"Kiểm tra tái lập: điểm user-ngày ngày 0–29 lệch tối đa {max_diff:.2e} so với file đã lưu.", "",
            "## Kết quả theo mẫu", md(pd.DataFrame(summ)), "",
            f"**Tổng: {k}/{n} lần chèn bị bắt (Wilson 95%: {lo:.0%}–{hi:.0%}).**", "",
            f"Purplesharp: tài khoản bị thử mật khẩu xuất hiện trong incident {int(ps.spray_listed.sum())}/{int(ps.n_spray.sum())}.", "",
            f"Incident thật bị đẩy ra khỏi danh sách 25 user do chèn: trung bình {np.mean(disp):.1f}/ngày.", "",
            "Chi tiết từng lần chèn: data/processed/inject_eval/inject_result.csv"]
    (REPORTS / "inject_eval.md").write_text("\n".join(text), encoding="utf-8")
    print("\n".join(text))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["build", "score"])
    ap.add_argument("--inject", required=True, help="thư mục chứa inject_auth.txt, inject_plan.csv")
    ap.add_argument("--auth", default=str(RAW / "auth.txt.gz"))
    a = ap.parse_args()
    (build if a.stage == "build" else score)(a)


if __name__ == "__main__":
    main()
