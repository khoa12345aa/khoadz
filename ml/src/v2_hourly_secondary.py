"""Chỉ số phụ tầng 2 (PLAN_v2.md mục 3): nạn nhân có alert theo giờ (mô hình theo giờ ĐÃ KHOÁ, ngưỡng 0,995 như
noise_score.py) trong các giờ có dòng chèn, mà bản gốc không có ở đúng giờ đó. Tầng 2 dùng chung cho v1 và v2.

Độ hiếm và độ lệch của mô hình theo giờ tính theo lịch sử của CHÍNH user, nên chấm riêng tập nạn nhân là hợp lệ
(như noise_score.py chấm từng nhóm user).

  python src/v2_hourly_secondary.py events --plan <inject_plan.csv> [--plan ...] --name dev
  python src/v2_hourly_secondary.py score  --inject <thư mục chèn> --name dev
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.csv as pcsv

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import AUTH_COLS, MODELS, PROC, RARITY_FEATURES, RAW, load_df  # noqa: E402
from features import build_features  # noqa: E402
from rarity import rarity_table  # noqa: E402
from train import QUARANTINE_QUANTILE  # noqa: E402

ALERT_SCORE = 0.995
END_DAY = 58
CATS = ["user", "dst_user", "src_comp", "dst_comp", "auth_type", "logon_type", "auth_orient"]
OUT = PROC / "v2_hourly"


def norm(u: str) -> str:
    return u if "@" in u else f"{u}@DOM1"


def events(a):
    OUT.mkdir(parents=True, exist_ok=True)
    users = sorted({norm(str(v)) for p in a.plan for v in pd.read_csv(p).victim})
    want, limit, parts, n, t0 = pa.array(users), END_DAY * 86400, [], 0, time.time()
    reader = pcsv.open_csv(pa.input_stream(str(RAW / "auth.txt.gz"), compression="gzip", buffer_size=1 << 24),
                           read_options=pcsv.ReadOptions(column_names=AUTH_COLS, block_size=64 << 20),
                           convert_options=pcsv.ConvertOptions(column_types={"time": pa.int64(), **{c: pa.string() for c in AUTH_COLS[1:]}}))
    for b in reader:
        n += b.num_rows
        last = b.column("time")[-1].as_py()
        b = b.filter(pc.and_(pc.is_in(b.column("src_user"), value_set=want), pc.less(b.column("time"), limit)))
        if b.num_rows:
            parts.append(b.to_pandas())
        if last >= limit:
            break
    ev = pd.concat(parts, ignore_index=True)
    ev.to_parquet(OUT / f"events_{a.name}.parquet", index=False)
    print(f"Xong: {n:,} dòng đọc, {len(ev):,} sự kiện của {ev.src_user.nunique()} nạn nhân, {time.time() - t0:.0f}s", flush=True)


def prep(raw: pd.DataFrame) -> pd.DataFrame:
    ev = raw.rename(columns={"src_user": "user"}).copy()
    ev["success"] = ev.pop("outcome").eq("Success")
    ev["is_machine"] = False
    ev["day"] = (ev.time // 86400).astype("int32")
    ev = ev.sort_values("time", kind="stable").reset_index(drop=True)
    for c in CATS:
        ev[c] = ev[c].astype(str).astype("category")
    return ev


def score_events(ev: pd.DataFrame, m, limit) -> pd.DataFrame:
    """Giống noise_score.score_bucket (mô hình theo giờ đã khoá, không train lại)."""
    f = build_features(ev)
    f = f[f.day >= 2].reset_index(drop=True)
    st = m["stat"].score(f)
    flagged = f.loc[st.stat.to_numpy() >= limit, ["user", "win"]]
    rt = rarity_table(ev[["user", "src_comp", "dst_comp", "time"]], flagged).reset_index()
    f = f.merge(rt, on=["user", "win"], how="left")
    f[RARITY_FEATURES] = f[RARITY_FEATURES].fillna(0)
    f = pd.concat([f, m["stat"].deviations(f)], axis=1)
    raw = {"ecod": m["ecod"].score(m["prep"].transform(f)), "if": m["if"].score(m["prep_if"].transform(f))}
    w = m["weights"]
    comb = sum(w[k] * m["ecdf"][k](raw[k]) for k in w) / sum(w.values())
    f["anomaly_score"] = m["ecdf"]["combined"](comb)
    return f[["user", "win", "day", "anomaly_score"]].assign(user=lambda x: x.user.astype(str))


def score(a):
    m = joblib.load(MODELS / "ueba_models.joblib")
    s = load_df("scores")
    limit = np.quantile(s.loc[s.split == "train", "score_stat"].to_numpy(), QUARANTINE_QUANTILE)
    raw = pd.read_parquet(OUT / f"events_{a.name}.parquet")
    inj = pd.read_csv(Path(a.inject) / "inject_auth.txt", header=None, names=AUTH_COLS)
    plan = pd.read_csv(Path(a.inject) / "inject_plan.csv")
    lab = pd.read_csv(Path(a.inject) / "inject_labels.csv")
    victims = {norm(str(v)) for v in plan.victim}
    inj = inj[inj.src_user.isin(victims)]  # chỉ dòng của nạn nhân (tài khoản bị thử mật khẩu không thuộc tập chấm)
    t0 = time.time()
    so = score_events(prep(raw), m, limit)
    si = score_events(prep(pd.concat([raw, inj], ignore_index=True)), m, limit)
    print(f"chấm xong {time.time() - t0:.0f}s", flush=True)
    rows = []
    for p in plan.itertuples():
        v = norm(str(p.victim))
        wins = set(lab.loc[(lab.inject_id == p.inject_id) & (lab.user.map(lambda x: norm(str(x))) == v), "time"] // 3600)
        o = so[(so.user == v) & so.win.isin(wins)]
        i = si[(si.user == v) & si.win.isin(wins)]
        hi_i, hi_o = set(i.win[i.anomaly_score >= ALERT_SCORE]), set(o.win[o.anomaly_score >= ALERT_SCORE])
        rows.append(dict(inject_id=p.inject_id, sample=p.sample, day=p.day, hourly_caught=bool(hi_i - hi_o),
                         max_score_inj=float(i.anomaly_score.max()) if len(i) else np.nan, max_score_orig=float(o.anomaly_score.max()) if len(o) else np.nan))
    r = pd.DataFrame(rows)
    r.to_csv(OUT / f"hourly_{a.name}.csv", index=False)
    print(r.groupby("sample").agg(bat=("hourly_caught", "sum"), n=("hourly_caught", "size"), diem_tv_chen=("max_score_inj", "median"),
                                  diem_tv_goc=("max_score_orig", "median")).round(3).to_string())
    print(f"Tổng: {int(r.hourly_caught.sum())}/{len(r)}")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["events", "score"])
    ap.add_argument("--plan", action="append", default=[])
    ap.add_argument("--inject")
    ap.add_argument("--name", default="dev")
    a = ap.parse_args()
    {"events": events, "score": score}[a.stage](a)
