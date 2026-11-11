"""Phân tích độ tin cậy của kết quả, chỉ đọc: không train lại và không chọn cấu hình.

Gồm tỉ lệ cơ sở và lift, xếp hạng top-K mỗi ngày, baseline đơn giản, đóng góp của rule và ML,
hồ sơ cửa sổ red team, phép thử bỏ dòng red team và hit@k theo cạnh cho các alert khớp nhãn.

  python src/robustness.py      -> reports/robustness.md
"""
from __future__ import annotations

import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score as ap, roc_auc_score as auc

from common import MODELS, PROC, REPORTS, RARITY_FEATURES, load_df
from features import build_features
from pair_signal import new_ntlm_pairs
from rarity import rarity_table
from train import QUARANTINE_QUANTILE

ALERT_SCORE = 0.995
PAIR_SCORE = 0.99  # alert thêm khi có cặp máy mới dùng NTLM thành công (pair_eval.py)
KS = (5, 10, 25)
SCORES = {"Kết hợp (ECOD + IF)": "score_combined", "Isolation Forest": "score_if", "ECOD": "score_ecod", "Thống kê": "score_stat",
          "Chỉ n_events": "n_events", "Chỉ rule": "score_rule"}


def md(df: pd.DataFrame) -> str:
    cols = list(df.columns)
    return "\n".join(["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)] +
                     ["| " + " | ".join(str(v) for v in r) + " |" for r in df.itertuples(index=False)])


def prf(y, pred):
    tp = int((pred & y).sum())
    return {"alert": int(pred.sum()), "đúng": tp, "precision": round(tp / max(pred.sum(), 1), 4), "recall": round(tp / max(y.sum(), 1), 4)}


def base_rates(df):
    out = []
    for s in ("val", "test"):
        d = df[df.split == s]
        y, rate = d.label.to_numpy() > 0, (d.label > 0).mean()
        for name, col in SCORES.items():
            pr = ap(y, d[col])
            out.append({"tập": s, "phương pháp": name, "tỉ lệ cơ sở": round(rate, 5), "PR-AUC": round(pr, 4), "lift": round(pr / rate, 1), "ROC-AUC": round(auc(y, d[col]), 4)})
    return pd.DataFrame(out)


def top_k(df, seeds=20):
    """Precision và recall khi analyst xem K cửa sổ điểm cao nhất mỗi ngày. Điểm hoà được tách ngẫu nhiên, lấy trung bình."""
    out = []
    for s in ("val", "test"):
        d = df[df.split == s]
        y, day = d.label.to_numpy() > 0, d.day.to_numpy()
        days, total = np.unique(day), y.sum()
        for name, col in SCORES.items():
            v = d[col].to_numpy(dtype=float)
            row = {"tập": s, "phương pháp": name}
            for k in KS:
                hits = []
                for sd in range(seeds):
                    tie = np.random.default_rng(sd).random(len(v))
                    h = 0
                    for x in days:
                        idx = np.flatnonzero(day == x)
                        h += y[idx[np.lexsort((tie[idx], -v[idx]))[:k]]].sum()
                    hits.append(h)
                h = float(np.mean(hits))
                row[f"P@{k}/ngày"], row[f"R@{k}"] = round(h / (k * len(days)), 4), round(h / total, 3)
            out.append(row)
        row = {"tập": s, "phương pháp": "Ngẫu nhiên (kỳ vọng)"}
        for k in KS:
            row[f"P@{k}/ngày"], row[f"R@{k}"] = round(y.mean(), 4), round(min(1, k * len(days) / len(y)), 3)
        out.append(row)
    return pd.DataFrame(out)


def contributions(df):
    thr = np.quantile(df.loc[df.split == "train", "score_combined"], 0.995)
    out = []
    for s in ("val", "test"):
        d = df[df.split == s]
        y, ml, rule = d.label.to_numpy() > 0, d.score_combined.to_numpy() >= thr, d.score_rule.to_numpy() > 0
        for name, pred in (("Chỉ ML", ml), ("Chỉ rule", rule), ("ML hoặc rule", ml | rule), ("ML và rule", ml & rule)):
            out.append({"tập": s, "cách": name, **prf(y, pred)})
    return pd.DataFrame(out)


def red_counts():
    r = load_df("redteam_subset")
    r = r.assign(user=r.user.astype(str), win=r.time // 3600)
    return r, r.groupby(["user", "win"]).size().rename("n_red").reset_index()


def profiles(df, nred):
    thr = np.quantile(df.loc[df.split == "train", "score_combined"], 0.995)
    d = df[df.split.isin(["val", "test"]) & (df.label > 0)].copy()
    d["user"] = d.user.astype(str)
    d = d.merge(nred, on=["user", "win"], how="left")
    d["ti_le_red"] = d.n_red / d.n_events
    d["bat"] = d.score_combined >= thr
    d["hang"] = np.nan
    for s in ("val", "test"):
        part = df[df.split == s]
        order = part.score_combined.rank(ascending=False, method="min")
        keys = dict(zip(zip(part.user.astype(str), part.win), order))
        m = d.split == s
        d.loc[m, "hang"] = [keys[k] for k in zip(d.user[m], d.win[m])]
    summary = d.groupby("split").agg(cua_so=("label", "size"), so_user=("user", "nunique"), trung_vi_n_events=("n_events", "median"),
                                     trung_vi_dong_red=("n_red", "median"), trung_vi_ti_le_red=("ti_le_red", "median"),
                                     tren_1000_su_kien=("n_events", lambda x: float((x > 1000).mean())), bi_bat=("bat", "sum")).reset_index().round(4)
    top = d[d.split == "test"].groupby("user").agg(cua_so=("label", "size"), bi_bat=("bat", "sum"), hang_tot_nhat=("hang", "min"),
                                                   tv_n_events=("n_events", "median"), tv_dong_red=("n_red", "median")).reset_index().sort_values("cua_so", ascending=False)
    return summary, top, d


class Rescorer:
    """Tính lại điểm của một user với đúng pipeline đã train, để thử bỏ các dòng red team."""

    def __init__(self, df):
        self.m = joblib.load(MODELS / "ueba_models.joblib")
        tr = df[df.split == "train"]
        self.limit = np.quantile(tr.score_stat.to_numpy(), QUARANTINE_QUANTILE)
        self.df = df

    def score(self, ev: pd.DataFrame, user: str, win: int) -> float:
        f = build_features(ev)
        f = f[f.win >= 0].reset_index(drop=True)
        q = self.df[(self.df.user.astype(str) == user) & (self.df.score_stat >= self.limit)][["user", "win"]].assign(user=user)
        rt = rarity_table(ev.loc[~ev.is_machine.to_numpy(), ["user", "src_comp", "dst_comp", "time"]], q).reset_index()
        f = f.merge(rt, on=["user", "win"], how="left")
        f[RARITY_FEATURES] = f[RARITY_FEATURES].fillna(0)
        row = f[f.win == win].reset_index(drop=True)
        if row.empty:
            return float("nan")
        row = pd.concat([row, self.m["stat"].deviations(row)], axis=1)
        raw = {"ecod": self.m["ecod"].score(self.m["prep"].transform(row)), "if": self.m["if"].score(self.m["prep_if"].transform(row))}
        w = self.m["weights"]
        comb = sum(w[k] * self.m["ecdf"][k](raw[k]) for k in w) / sum(w.values())
        return float(self.m["ecdf"]["combined"](comb)[0])


def edge_rank(ev, win, red):
    """Xếp các cạnh trong giờ alert: cạnh mới với user, rồi NTLM thành công, rồi ít sự kiện. Trả về thứ hạng cạnh red đầu tiên."""
    ev = ev.assign(win=ev.time // 3600, s=ev.src_comp.astype(str), d=ev.dst_comp.astype(str))
    now = ev[(ev.win == win) & (ev.s != ev.d)]
    seen = set(zip(*[ev.loc[ev.win < win, c] for c in ("s", "d")]))
    rows = []
    for (s, d), g in now.groupby(["s", "d"], observed=True):
        ntlm = ((g.auth_type.astype(str) == "NTLM") & g.success).any()
        rows.append((((s, d) not in seen), bool(ntlm), -len(g), s, d))
    rows.sort(key=lambda x: (not x[0], not x[1], -x[2], x[3], x[4]))
    target = {(s, d) for s, d in zip(red.src_comp.astype(str), red.dst_comp.astype(str))}
    rank = next((i + 1 for i, r in enumerate(rows) if (r[3], r[4]) in target), None)
    return len(rows), rank


def is_alert(score, pairs):
    return score >= ALERT_SCORE or (score >= PAIR_SCORE and pairs > 0)


def counterfactual(df, red):
    """Bỏ các dòng red team trong giờ alert rồi chấm lại theo đúng quy tắc tạo alert hiện tại."""
    sig = load_df("pair_signal")
    sig = sig[sig.src == "main"].assign(user=lambda x: x.user.astype(str))
    d = df.merge(sig.drop(columns="src"), on=["user", "win"], how="left").fillna({"new_ntlm_pairs": 0})
    out = []
    tp = d[(d.split == "test") & (d.label > 0) & np.array([is_alert(s, p) for s, p in zip(d.anomaly_score, d.new_ntlm_pairs)])]
    rs = Rescorer(df)
    for r in tp.itertuples(index=False):
        user, win = str(r.user), int(r.win)
        ev = pd.read_parquet(PROC / "auth_subset.parquet", filters=[("user", "==", user)])
        ev["user"] = ev.user.astype(str)
        rr = red[(red.user == user) & (red.win == win)]
        keys = set(zip(rr.time, rr.src_comp.astype(str), rr.dst_comp.astype(str)))
        w = (ev.time // 3600 == win).to_numpy()
        drop = np.array([bool(a) and (t, s, d) in keys for a, t, s, d in zip(w, ev.time, ev.src_comp.astype(str), ev.dst_comp.astype(str))])
        before, after = rs.score(ev, user, win), rs.score(ev[~drop], user, win)
        pa = new_ntlm_pairs(ev[~drop])
        pairs_after = int(pa.loc[(pa.user == user) & (pa.win == win), "new_ntlm_pairs"].sum())
        n, rank = edge_rank(ev, win, rr)
        out.append({"user": user, "ngày": int(r.day), "giờ": win % 24, "sự kiện": int(r.n_events), "dòng red": int(drop.sum()), "điểm lưu": round(float(r.anomaly_score), 4),
                    "điểm tính lại": round(before, 4), "bỏ red": round(after, 4), "cặp NTLM mới trước/sau": f"{int(r.new_ntlm_pairs)}/{pairs_after}",
                    "còn alert": bool(is_alert(after, pairs_after)), "số cạnh": n, "hạng cạnh red": rank})
    return pd.DataFrame(out)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    df = load_df("scores")
    df["user"] = df.user.astype(str)
    a = base_rates(df)
    b = top_k(df)
    c = contributions(df)
    red, nred = red_counts()
    d1, d2, _ = profiles(df, nred)
    e = counterfactual(df, red)
    text = ["# Phân tích độ tin cậy (tự sinh bởi robustness.py)", "", "Chỉ đọc kết quả, không dùng để chọn cấu hình.", "",
            "## Tỉ lệ cơ sở và lift", md(a), "", "## Top-K mỗi ngày", md(b), "", "## Đóng góp của ML và rule", md(c), "",
            "## Hồ sơ cửa sổ red team", md(d1), "", "### Theo user trên test", md(d2), "",
            "## Phép thử bỏ dòng red team và hit@k theo cạnh", md(e)]
    (REPORTS / "robustness.md").write_text("\n".join(text), encoding="utf-8")
    pd.set_option("display.width", 250, "display.max_columns", 30)
    for name, t in (("BASE RATE", a), ("TOP-K", b), ("ML/RULE", c), ("HO SO", d1), ("USER TEST", d2), ("BO RED", e)):
        print("\n==", name)
        print(t.to_string(index=False))


if __name__ == "__main__":
    main()
