"""v2 - mô hình insider CERT (PLAN_v2.md mục 2, cải tiến 6-7). Phát triển trên r4.2 và r5.2 (đã xem).

Đặc trưng bổ sung (tín hiệu chung, không dùng danh sách tên/từ khoá theo kịch bản):
  n_logon_owned_other   đăng nhập vào PC là PC chính của NGƯỜI KHÁC (PC chính = PC đăng nhập nhiều nhất 30 ngày đầu)
  n_file_all            mọi thao tác file (r5.2+: mọi activity; r4.2: chỉ có chép ra USB)
  n_file_other_pc       thao tác file trên PC không phải PC chính của mình
  n_file_owned_other    thao tác file trên PC chính của người khác
  n_email_ext_attach    email gửi có tệp đính kèm và có người nhận ngoài công ty
Theo thời gian (chỉ quá khứ của chính user):
  cusum_<c>   S(t) = max(0, S(t-1) + z(t) - 0.5) trên z (độ lệch 30 ngày) của các cột WIN_BASE + bổ sung   [KB2]
  zl_<c>      độ lệch so với TOÀN BỘ lịch sử trước đó của chính user (mở rộng dần, tối thiểu 30 ngày)        [KB2]

  python src/v2_cert.py extra r4.2|r5.2|r6.2   -> data/processed/cert_extra_<rel>.parquet
  python src/v2_cert.py dev   r4.2|r5.2 --cfg "{...}"   (so v1 V3 với v2 trên dữ liệu phát triển)
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score as ap, roc_auc_score as auc

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cert_load as cl  # noqa: E402
from cert_eval import boot, md, self_deviation  # noqa: E402
from cert_eval2 import ALERT_Q, HISTORY_DAYS, WIN_BASE, score_models, windows  # noqa: E402
from common import PROC, REPORTS  # noqa: E402

DIRS = {"r4.2": "E:/SOC-UEBA/data_cert/r4.2_x/r4.2", "r5.2": "E:/SOC-UEBA/data_cert/r5.2_x/r5.2", "r6.2": "E:/SOC-UEBA/data_cert/r6.2_x/r6.2"}
BASE = {"r4.2": "cert_user_day", "r5.2": "cert_user_day_r52"}
EXTRA_ALL = EXTRA = ["n_logon_owned_other", "n_file_all", "n_file_other_pc", "n_file_owned_other", "n_email_ext_attach"]
SPLIT = pd.Timestamp("2010-09-01")
CUSUM_K = 0.5
DEFAULT = dict(extra=True, cusum=True, zlong=True, extra_cols=None)
FINAL = dict(DEFAULT)  # cấu hình đóng băng (FROZEN_v2.md)


# ---------------------------------------------------------------- đặc trưng bổ sung
def extra(rel: str):
    cl.CERT_DIR = Path(DIRS[rel])
    t0 = time.time()
    lg = cl.read("logon.csv", ["date", "user", "pc", "activity"])
    on = lg[lg.activity == "Logon"]
    start = lg.day.min()
    hist = on[on.day < start + pd.Timedelta(days=HISTORY_DAYS)]
    main_pc = hist.groupby("user").pc.agg(lambda x: x.value_counts().index[0])
    owner = main_pc.reset_index().groupby("pc").user.agg(set)  # PC -> những user coi nó là PC chính

    def owned_by_other(users, pcs):
        return np.array([bool(owner.get(p, set()) - {u}) for u, p in zip(users, pcs)])

    on = on.assign(owned=owned_by_other(on.user, on.pc))
    parts = [on.groupby(["user", "day"]).owned.sum().rename("n_logon_owned_other")]
    has_act = rel != "r4.2"
    f = cl.read("file.csv", ["date", "user", "pc"] + (["activity"] if has_act else []))
    f = f.assign(other=f.pc.ne(f.user.map(main_pc)) & f.user.isin(main_pc.index), owned=owned_by_other(f.user, f.pc))
    parts.append(f.groupby(["user", "day"]).agg(n_file_all=("pc", "size"), n_file_other_pc=("other", "sum"), n_file_owned_other=("owned", "sum")))
    print(f"  logon/file xong {time.time() - t0:.0f}s", flush=True)
    e = cl.read("email.csv", ["date", "user", "to", "cc", "bcc", "attachments"] + (["activity"] if has_act else []))
    if has_act:
        e = e[e.activity == "Send"]
        n_att = e.attachments.fillna("").str.split(";").map(lambda r: sum(1 for x in r if x.strip()))
    else:
        n_att = pd.to_numeric(e.attachments, errors="coerce").fillna(0)
    rec = (e["to"].fillna("") + ";" + e.cc.fillna("") + ";" + e.bcc.fillna("")).str.split(";")
    ext = rec.map(lambda r: any(x and not x.lower().endswith("@dtaa.com") for x in r))
    e = e.assign(ea=(n_att.to_numpy() > 0) & ext.to_numpy())
    parts.append(e.groupby(["user", "day"]).ea.sum().rename("n_email_ext_attach"))
    out = pd.concat(parts, axis=1).fillna(0).reset_index()
    out.to_parquet(PROC / f"cert_extra_{rel.replace('.', '')}.parquet", index=False)
    print(f"Xong extra {rel}: {len(out):,} user-ngày, {time.time() - t0:.0f}s", flush=True)


# ---------------------------------------------------------------- theo thời gian
def cusum(f: pd.DataFrame, cols: list[str]) -> pd.DataFrame:
    f = f.sort_values(["user", "day"]).reset_index(drop=True)
    out = np.zeros((len(f), len(cols)))
    z = f[["z_" + c for c in cols]].to_numpy(float)
    for _, idx in f.groupby("user").indices.items():
        s = np.zeros(len(cols))
        for i in idx:
            s = np.maximum(0, s + z[i] - CUSUM_K)
            out[i] = s
    return pd.concat([f, pd.DataFrame(np.log1p(out), columns=["cusum_" + c for c in cols])], axis=1)


def zlong(f: pd.DataFrame, cols: list[str]) -> pd.DataFrame:
    f = f.sort_values(["user", "day"]).reset_index(drop=True)
    g = f.groupby("user")[cols]
    m = g.transform(lambda s: s.shift(1).expanding(min_periods=HISTORY_DAYS).mean())
    sd = g.transform(lambda s: s.shift(1).expanding(min_periods=HISTORY_DAYS).std())
    z = ((f[cols] - m) / np.maximum(sd.fillna(0.5), 0.5)).fillna(0).clip(-10, 10)
    return pd.concat([f, z.add_prefix("zl_")], axis=1)


def build(rel: str, cfg: dict):
    global EXTRA
    EXTRA = cfg["extra_cols"] or EXTRA_ALL
    f = pd.read_parquet(PROC / f"{BASE.get(rel, 'cert_user_day_' + rel.replace('.', ''))}.parquet")
    if cfg["extra"]:
        x = pd.read_parquet(PROC / f"cert_extra_{rel.replace('.', '')}.parquet")[["user", "day"] + EXTRA]
        f = f.merge(x, on=["user", "day"], how="left")
        f[EXTRA] = f[EXTRA].fillna(0)
    counts0 = [c for c in f.columns if (c.startswith("n_") or c == "email_bytes")]
    v1_counts = [c for c in counts0 if c not in EXTRA]
    extra_x = [c for c in f.columns if c.startswith("x_")]
    f["x_email_size_mean"] = np.where(f.n_email > 0, f.email_bytes / f.n_email.clip(lower=1), 0)
    extra_x.append("x_email_size_mean")
    f[counts0 + extra_x] = np.log1p(f[counts0 + extra_x])
    wb = WIN_BASE + (EXTRA if cfg["extra"] else [])
    f, wcols = windows(f, wb)
    hours = ["first_logon_hour", "last_logoff_hour"]
    f = self_deviation(f, counts0 + extra_x + wcols)
    zc = [c for c in f.columns if c.startswith("z_")]
    f[zc] = f[zc].clip(-10, 10)
    v1_w = [c for c in wcols if c.split("_", 1)[1] in WIN_BASE]
    v1_cols = v1_counts + extra_x + hours + v1_w + ["z_" + c for c in v1_counts + extra_x + v1_w]
    v2_cols = counts0 + extra_x + hours + wcols + ["z_" + c for c in counts0 + extra_x + wcols]
    if cfg["cusum"]:
        f = cusum(f, wb)
        v2_cols += ["cusum_" + c for c in wb]
    if cfg["zlong"]:
        f = zlong(f, wb)
        v2_cols += ["zl_" + c for c in wb]
    f = f[f.day >= f.day.min() + pd.Timedelta(days=HISTORY_DAYS)].reset_index(drop=True)
    f["activity"] = f[v1_counts].sum(axis=1)
    return f, v1_cols, v2_cols


def caught(d, col, k):
    r = d.groupby("day")[col].rank(ascending=False, method="first")
    hit = d[(r <= k) & (d.label > 0)].groupby("scenario").user.nunique()
    tot = d[d.label > 0].groupby("scenario").user.nunique()
    return f"{int(hit.sum())}/{int(tot.sum())} (" + ", ".join(f"KB{int(s)} {int(hit.get(s, 0))}/{n}" for s, n in tot.items()) + ")"


def evaluate(f, s, fit, name):
    t = ~fit
    d = f[t].assign(_s=s[t])
    thr = np.quantile(s[fit], ALERT_Q)
    a = d[d._s >= thr]
    return {"mô hình": name, "PR-AUC": round(ap(d.label, d._s), 4), "ROC-AUC": round(auc(d.label, d._s), 4),
            "alert/ngày": round(len(a) / d.day.nunique(), 1), "bắt ở ngưỡng": f"{a[a.label > 0].user.nunique()}/{d[d.label > 0].user.nunique()}",
            "top 2/ngày": caught(d, "_s", 2), "top 5/ngày": caught(d, "_s", 5)}


def dev(a):
    cfg = {**DEFAULT, **json.loads(a.cfg)}
    t0 = time.time()
    f, v1c, v2c = build(a.rel, cfg)
    fit = (f.day < SPLIT).to_numpy()
    rows, sc = [], {}
    for name, cols in (("v1 (V3 AE)", v1c), ("v2 " + json.dumps(cfg), v2c)):
        X = f[cols].to_numpy(float)
        sc[name] = score_models(X[fit], X, fit)["AE"]
        rows.append(evaluate(f, sc[name], fit, f"{name} [{len(cols)} feature]"))
        print(rows[-1], f"{time.time() - t0:.0f}s", flush=True)
    t = ~fit
    d = f[t].assign(_a=sc[list(sc)[1]][t], _b=sc[list(sc)[0]][t], _c=f.activity[t].to_numpy())
    b1, b2 = boot(d, "_a", "_b"), boot(d, "_a", "_c")
    text = [f"## {a.rel} — {a.tag}", md(pd.DataFrame(rows)), "", f"v2 − v1: {b1}; v2 − baseline hoạt động: {b2}", ""]
    with open(REPORTS / "v2_cert_dev.md", "a", encoding="utf-8") as fh:
        fh.write("\n".join(text) + "\n")
    print("\n".join(text))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    ap_ = argparse.ArgumentParser()
    ap_.add_argument("stage", choices=["extra", "dev"])
    ap_.add_argument("rel")
    ap_.add_argument("--cfg", default="{}")
    ap_.add_argument("--tag", default="run")
    a = ap_.parse_args()
    extra(a.rel) if a.stage == "extra" else dev(a)
