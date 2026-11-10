"""Chấm ngày 30-58 bằng model đã khoá, từng nhóm user một, để đo noise.

Không train lại. Giai đoạn này không có nhãn red team, nên chỉ đo được lượng alert, không đo được precision.
Ngày 30-44 dùng để tinh chỉnh giảm noise, ngày 45-58 khoá lại cho lần đo cuối.

  python src/noise_score.py            # chấm và lưu scores_noise.parquet
  python src/noise_score.py --report   # chỉ in số của ngày 30-44 và kiểm tra đối chiếu
"""
from __future__ import annotations

import argparse
import gc
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from common import MODELS, PROC, RARITY_FEATURES, load_df
from features import build_features
from lanl_load_auth import keep_by_hash
from noise_load import BUCKETS, ROOT
from rarity import rarity_table
from rules import apply_rules
from train import QUARANTINE_QUANTILE

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform" / "api"))
import evidence as Ev  # noqa: E402

ALERT_SCORE = 0.995
DEV_DAYS, LOCKED_FROM = (30, 44), 45
CATS = ["user", "dst_user", "src_comp", "dst_comp", "auth_type", "logon_type", "auth_orient"]


def score_bucket(path, m, limit, old_users):
    ev = pd.read_parquet(path)
    for c in CATS:
        ev[c] = ev[c].astype("category")
    f = build_features(ev)
    f = f[f.day >= 2].reset_index(drop=True)
    st = m["stat"].score(f)
    flagged = f.loc[st.stat.to_numpy() >= limit, ["user", "win"]]
    rt = rarity_table(ev[["user", "src_comp", "dst_comp", "time"]], flagged).reset_index()
    f = f.merge(rt, on=["user", "win"], how="left")
    f[RARITY_FEATURES] = f[RARITY_FEATURES].fillna(0)
    f = pd.concat([f, m["stat"].deviations(f)], axis=1)
    rl = apply_rules(f)
    raw = {"ecod": m["ecod"].score(m["prep"].transform(f)), "if": m["if"].score(m["prep_if"].transform(f))}
    w = m["weights"]
    comb = sum(w[k] * m["ecdf"][k](raw[k]) for k in w) / sum(w.values())
    f["anomaly_score"] = m["ecdf"]["combined"](comb)
    f["rule_id"] = rl.rule_id.to_numpy()
    f["old_user"] = f.user.map(old_users)
    out = f.loc[f.day >= 20, ["user", "win", "day", "n_events", "n_fail", "distinct_dst", "anomaly_score", "rule_id", "old_user", "interval_cv", "active_hours_day"]].copy()
    al = out[(out.day >= 30) & (out.anomaly_score >= ALERT_SCORE)]
    out["new_edges"], out["new_ntlm_edges"], out["priority"] = 0, 0, ""
    if len(al):
        ev = ev.assign(user=ev.user.astype(str), src=ev.src_comp.astype(str), dst=ev.dst_comp.astype(str), auth=ev.auth_type.astype(str), win=ev.time // 3600)
        wanted = set(al.user)
        ev = ev[ev.user.isin(wanted)]
        first = ev[ev.src != ev.dst].groupby(["user", "src", "dst", "auth"], observed=True).win.min().reset_index()
        hist = {}
        for u, s, d, a_, t in first.itertuples(index=False):
            hist.setdefault(u, []).append((s, d, a_, t))
        groups = {u: g for u, g in ev.groupby("user", observed=True)}
        for i, r in al.iterrows():
            g = groups[r.user]
            rows = g[g.win == r.win]
            past = {}
            for s, d, a_, t in hist.get(r.user, []):
                if t < r.win:
                    past.setdefault((s, d), {})[a_] = 1
            e = [{"src_comp": x.src, "dst_comp": x.dst, "dst_user": str(x.dst_user), "time": int(x.time), "success": bool(x.success), "auth_type": x.auth} for x in rows.itertuples(index=False)]
            b = Ev.build_evidence(e, past, r.user)
            out.loc[i, ["new_edges", "new_ntlm_edges", "priority"]] = [b["new_edges"], b["new_ntlm_edges"], b["priority"]]
    return out


def run():
    m = joblib.load(MODELS / "ueba_models.joblib")
    s = load_df("scores")
    limit = np.quantile(s.loc[s.split == "train", "score_stat"].to_numpy(), QUARANTINE_QUANTILE)
    red = set(load_df("redteam_subset").user.astype(str))

    class Old(dict):
        def __missing__(self, u):
            self[u] = u in red or keep_by_hash(u, 0.05)
            return self[u]

    old = Old()
    parts = []
    for b in range(BUCKETS):
        print(f"nhóm {b + 1}/{BUCKETS}", flush=True)
        parts.append(score_bucket(ROOT / f"bucket={b}", m, limit, old))
        gc.collect()
    out = pd.concat(parts, ignore_index=True)
    out.to_parquet(PROC / "scores_noise.parquet", index=False)
    print("xong", len(out))


def report():
    d = pd.read_parquet(PROC / "scores_noise.parquet")
    s = load_df("scores")
    s = s.loc[s.day >= 20, ["user", "win", "anomaly_score"]].assign(user=lambda x: x.user.astype(str))
    x = d[(d.day < 30) & d.old_user].merge(s, on=["user", "win"], suffixes=("", "_cu"))
    bad = int((np.abs(x.anomaly_score - x.anomaly_score_cu) > 1e-9).sum())
    print(f"Đối chiếu ngày 20-29: {len(x):,} cửa sổ, lệch {bad:,}; số alert tính lại {(x.anomaly_score >= ALERT_SCORE).sum()}, đã lưu {(x.anomaly_score_cu >= ALERT_SCORE).sum()}")
    dev = d[(d.day >= DEV_DAYS[0]) & (d.day <= DEV_DAYS[1])]
    al = dev[dev.anomaly_score >= ALERT_SCORE]
    days = DEV_DAYS[1] - DEV_DAYS[0] + 1
    print(f"Ngày 30-44: {len(dev):,} cửa sổ, {dev.user.nunique():,} user, {len(al):,} alert, trung bình {len(al) / days:.1f}/ngày, tỉ lệ cửa sổ thành alert {len(al) / len(dev):.3%}")
    for name, g, a in (("user đã có trong mẫu", dev[dev.old_user], al[al.old_user]), ("user mới", dev[~dev.old_user], al[~al.old_user])):
        print(f"  {name}: {g.user.nunique():,} user, {len(g):,} cửa sổ, {len(a):,} alert, tỉ lệ {len(a) / max(len(g), 1):.3%}, {a.user.nunique():,} user có alert")
    print("  Cần xem ngay:", int((al.priority == "high").sum()), "| Theo dõi:", int((al.priority == "medium").sum()), "| Ít dấu hiệu:", int((al.priority == "low").sum()))
    top = al.user.value_counts()
    print(f"  10 user nhiều alert nhất chiếm {top.head(10).sum() / max(len(al), 1):.1%}:", top.head(5).to_dict())
    print("  Theo ngày:", al.groupby("day").size().to_dict())
    print("  Rule:", al.rule_id.fillna("(không)").str.replace("sigma_", "").value_counts().to_dict())


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser()
    p.add_argument("--report", action="store_true")
    if p.parse_args().report:
        report()
    else:
        run()
