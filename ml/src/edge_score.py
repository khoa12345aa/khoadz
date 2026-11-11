"""Điểm theo cặp máy: thêm vào mô hình hiện tại điểm của cạnh lạ nhất trong giờ.

Không học từ nhãn. Feature cạnh lấy từ edge_diag.py (chỉ dùng quá khứ, độ phổ biến đếm trên mẫu hash 5%).
Điểm cạnh = trung bình ECDF (fit trên cạnh của train) của: cặp mới với user, máy đích ít user vào,
[máy nguồn có nhiều user mới trong 24 giờ]. Điểm giờ = điểm cạnh lớn nhất.
Điểm mới = ECDF_train( 0.5 * anomaly_score + 0.5 * ECDF_train(điểm giờ) ).

Tiêu chí chốt trước khi chạy:
  - Chọn biến thể A (có src_new24) hoặc B (không) theo PR-AUC validation.
  - Chỉ thay mô hình hiện tại nếu cả ba đều đạt:
    (1) bootstrap theo user trên validation: CI 95% của chênh lệch PR-AUC > 0;
    (2) cùng lượng việc trên validation: hàng đợi xếp theo điểm mới bắt nhiều user-ngày red hơn;
    (3) ngày 30-44: alert/ngày và mục Priority/ngày không vượt quá 120% hiện tại.
  - Test (ngày 20-29, đã từng xem) chỉ đo một lần sau khi chọn, không dùng để chọn.

  python src/edge_score.py      -> data/processed/scores_edge.parquet, reports/edge_score.md
"""
from __future__ import annotations

import glob
import sys

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score as ap

from common import PROC, REPORTS, load_df
from edge_diag import edge_features

ALERT_SCORE, PAIR_SCORE = 0.995, 0.99
TRAIN_DAYS = (2, 7)
VARIANTS = {"A (có src_new24)": ["new_pair", "dst_rare", "src_new24"], "B (không src_new24)": ["new_pair", "dst_rare"]}
SPLIT_DAYS = {"val": 12, "test": 10}


class MidECDF:
    """ECDF điểm giữa: (P(X<x) + P(X<=x)) / 2, giống rank(pct=True) khi có điểm hoà."""

    def __init__(self, x):
        self.v = np.sort(np.asarray(x, dtype=float))

    def __call__(self, x):
        x = np.asarray(x, dtype=float)
        return (np.searchsorted(self.v, x, "left") + np.searchsorted(self.v, x, "right")) / (2 * len(self.v))


def all_edges() -> pd.DataFrame:
    """Cạnh (user, nguồn, đích, giờ) cho ngày 0-57 từ noise_parts (user red team + 10% user theo hash)."""
    parts = []
    for p in sorted(glob.glob(str(PROC / "noise_parts" / "bucket=*"))):
        ev = pd.read_parquet(p, columns=["time", "user", "src_comp", "dst_comp", "auth_type", "success"])
        e = pd.DataFrame({"user": ev.user.astype(str).to_numpy(), "s": ev.src_comp.astype(str).to_numpy(), "d": ev.dst_comp.astype(str).to_numpy(),
                          "win": (ev.time // 3600).to_numpy(), "ntlm_ok": ((ev.auth_type.astype(str) == "NTLM") & ev.success.astype(bool)).to_numpy()})
        e = e[(e.s != e.d) & (e.s != "?") & (e.d != "?")]
        parts.append(e.groupby(["user", "s", "d", "win"], sort=False).agg(n=("ntlm_ok", "size"), ntlm_ok=("ntlm_ok", "any")).reset_index())
        print("đọc", p, len(parts[-1]), flush=True)
    return pd.concat(parts, ignore_index=True)


def md(df):
    c = list(df.columns)
    return "\n".join(["| " + " | ".join(c) + " |", "|" + "---|" * len(c)] + ["| " + " | ".join(str(x) for x in r) + " |" for r in df.itertuples(index=False)])


def boot(d, a, b, rounds=400):
    y = (d.label > 0).to_numpy()
    codes, users = pd.factorize(d.user)
    rng, r = np.random.default_rng(42), []
    for _ in range(rounds):
        w = rng.multinomial(len(users), np.ones(len(users)) / len(users))[codes].astype(float)
        k = w > 0
        if y[k].sum():
            r.append(ap(y[k], d[a].to_numpy()[k], sample_weight=w[k]) - ap(y[k], d[b].to_numpy()[k], sample_weight=w[k]))
    lo, hi = np.percentile(r, [2.5, 97.5])
    return round(ap(y, d[a]) - ap(y, d[b]), 4), round(lo, 4), round(hi, 4)


def queue(d, col):
    """Hàng đợi Priority: điểm >= 0.99 kèm cặp máy mới dùng NTLM thành công, gộp theo user-ngày."""
    q = d[(d[col] >= PAIR_SCORE) & d.pair]
    return q.groupby(["user", "day"]).agg(score=(col, "max"), red=("red", "any")).reset_index()


def same_budget(d, col, budget):
    """Mỗi ngày lấy đúng budget[ngày] user-ngày điểm cao nhất (không cần cặp máy), đếm user-ngày có red ở chính giờ được chọn."""
    g = d.sort_values(col, ascending=False).drop_duplicates(["user", "day"])[["user", "day", col, "red"]]
    g["r"] = g.groupby("day")[col].rank(ascending=False, method="first")
    top = g[g.r <= g.day.map(budget).fillna(0)]
    return int(top.red.sum()), len(top)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    g = edge_features(all_edges())
    g["day"] = g.win // 24
    g["dst_rare"] = -g.dst_pop

    s = load_df("scores")[["user", "win", "day", "split", "label", "anomaly_score", "n_events"]]
    s["user"] = s.user.astype(str)
    tr_keys = s.loc[s.split == "train", ["user", "win"]]
    te = g.merge(tr_keys, on=["user", "win"])  # cạnh của train
    sig = load_df("pair_signal")
    sig["user"] = sig.user.astype(str)

    n = pd.read_parquet(PROC / "scores_noise.parquet", columns=["user", "win", "day", "anomaly_score"])
    n = n[n.day >= 30].assign(user=lambda x: x.user.astype(str))

    for name, cols in VARIANTS.items():
        e = {c: MidECDF(te[c].astype(float)) for c in cols}
        g["edge"] = sum(e[c](g[c].astype(float)) for c in cols) / len(cols)
        w = g.groupby(["user", "win"]).edge.max().rename(name)
        s = s.merge(w, on=["user", "win"], how="left").fillna({name: 0.0})
        n = n.merge(w, on=["user", "win"], how="left").fillna({name: 0.0})
        we = MidECDF(s.loc[s.split == "train", name])
        comb = lambda d: 0.5 * d.anomaly_score + 0.5 * we(d[name])  # noqa: E731
        ce = MidECDF(comb(s[s.split == "train"]))
        s["new " + name], n["new " + name] = ce(comb(s)), ce(comb(n))

    s = s.merge(sig[sig.src == "main"].drop(columns="src"), on=["user", "win"], how="left").fillna({"new_ntlm_pairs": 0})
    n = n.merge(sig[sig.src == "noise"].drop(columns="src"), on=["user", "win"], how="left").fillna({"new_ntlm_pairs": 0})
    s["red"], s["pair"], n["pair"] = s.label > 0, s.new_ntlm_pairs > 0, n.new_ntlm_pairs > 0
    news = ["new " + k for k in VARIANTS]

    # --- Chọn trên validation ---
    v = s[s.split == "val"]
    yv = v.red.to_numpy()
    sel = [{"cách": c, "PR-AUC validation": round(ap(yv, v[c]), 4)} for c in ["anomaly_score", *news]]
    best = max(news, key=lambda c: ap(yv, v[c]))

    def checks(d, days):
        cur_q, new_q = queue(d, "anomaly_score"), queue(d, best)
        budget = cur_q.groupby("day").size()
        red_ud = d[d.red][["user", "day"]].drop_duplicates()
        hit_cur, k = same_budget(d, "anomaly_score", budget)
        hit_new, _ = same_budget(d, best, budget)
        alerts = lambda c: int(((d[c] >= ALERT_SCORE) | ((d[c] >= PAIR_SCORE) & d.pair)).sum())  # noqa: E731
        al = lambda c: int((((d[c] >= ALERT_SCORE) | ((d[c] >= PAIR_SCORE) & d.pair)) & d.red).sum())  # noqa: E731
        return {"alert hiện tại (đúng)": f"{alerts('anomaly_score')} ({al('anomaly_score')})", "alert mới (đúng)": f"{alerts(best)} ({al(best)})",
                "Priority hiện tại: mục/ngày, user-ngày red": f"{len(cur_q) / days:.1f}, {int(cur_q.red.sum())}/{len(red_ud)}",
                "Priority mới: mục/ngày, user-ngày red": f"{len(new_q) / days:.1f}, {int(new_q.red.sum())}/{len(red_ud)}",
                f"cùng {k} mục, xếp theo điểm hiện tại": hit_cur, f"cùng {k} mục, xếp theo điểm mới": hit_new}, hit_new > hit_cur

    dpr, lo, hi = boot(v, best, "anomaly_score")
    cv, ok2 = checks(v, SPLIT_DAYS["val"])
    nd = n[n.day.between(30, 44)]
    na = lambda c: ((nd[c] >= ALERT_SCORE) | ((nd[c] >= PAIR_SCORE) & nd.pair)).sum() / 15  # noqa: E731
    nq = lambda c: len(nd[(nd[c] >= PAIR_SCORE) & nd.pair][["user", "day"]].drop_duplicates()) / 15  # noqa: E731
    noise = pd.DataFrame([{"ngày 30-44": "hiện tại", "alert/ngày": round(na("anomaly_score"), 1), "mục Priority/ngày": round(nq("anomaly_score"), 1)},
                          {"ngày 30-44": best, "alert/ngày": round(na(best), 1), "mục Priority/ngày": round(nq(best), 1)}])
    ok1, ok3 = lo > 0, na(best) <= 1.2 * na("anomaly_score") and nq(best) <= 1.2 * nq("anomaly_score")
    accept = ok1 and ok2 and ok3

    # --- Test: đo một lần, không dùng để chọn ---
    t = s[s.split == "test"]
    yt = t.red.to_numpy()
    ct, _ = checks(t, SPLIT_DAYS["test"])
    tb = [("Điểm mới vs hiện tại", *boot(t, best, "anomaly_score")), ("Điểm mới vs n_events", *boot(t, best, "n_events")),
          ("Hiện tại vs n_events", *boot(t, "anomaly_score", "n_events"))]
    tt = pd.DataFrame([{"cách": c, "PR-AUC test": round(ap(yt, t[c]), 4)} for c in ["anomaly_score", *news, "n_events"]])
    tb = pd.DataFrame(tb, columns=["so sánh", "chênh", "CI 2,5%", "CI 97,5%"])
    nl = n[n.day >= 45]
    locked = {"alert/ngày": round(((nl[best] >= ALERT_SCORE) | ((nl[best] >= PAIR_SCORE) & nl.pair)).sum() / 13, 1),
              "mục Priority/ngày": round(len(nl[(nl[best] >= PAIR_SCORE) & nl.pair][["user", "day"]].drop_duplicates()) / 13, 1)}

    # Chẩn đoán (chỉ để giải thích, không dùng để chọn): feature của cạnh red ở mỗi tập
    red = load_df("redteam_subset")
    rk = set(zip(red.user.astype(str), red.src_comp.astype(str), red.dst_comp.astype(str), red.time // 3600))
    rr = g[g.day.between(8, 29)]
    rr = rr[[k in rk for k in zip(rr.user, rr.s, rr.d, rr.win)]].assign(tập=lambda x: np.where(x.day <= 19, "validation", "test"))
    diag = rr.groupby("tập").agg(cạnh_red=("n", "size"), máy_nguồn=("s", "nunique"), tỉ_lệ_cặp_mới=("new_pair", "mean"),
                                 trung_vị_dst_pop=("dst_pop", "median"), trung_vị_src_new24=("src_new24", "median"),
                                 tỉ_lệ_src_new24_dương=("src_new24", lambda x: (x > 0).mean())).round(3).reset_index()
    confirmed = ap(yt, t[best]) > ap(yt, t["anomaly_score"])

    out = s[["user", "win", "split", *news]].rename(columns={best: "edge_anomaly_score"})
    out.to_parquet(PROC / "scores_edge.parquet", index=False)
    n[["user", "win", "day", best]].rename(columns={best: "edge_anomaly_score"}).to_parquet(PROC / "scores_edge_noise.parquet", index=False)

    text = ["# Điểm theo cặp máy (tự sinh bởi edge_score.py)", "", "Tiêu chí chốt trước khi chạy: xem docstring của edge_score.py.", "",
            "## Chọn biến thể trên validation", md(pd.DataFrame(sel)), "", f"Chọn: **{best}**", "",
            "## Kiểm tra trên validation",
            f"(1) Bootstrap theo user: chênh PR-AUC {dpr}, CI 95% [{lo}, {hi}] -> {'đạt' if ok1 else 'không đạt'}", "",
            md(pd.DataFrame([cv])), "", f"(2) Cùng lượng việc bắt nhiều user-ngày red hơn -> {'đạt' if ok2 else 'không đạt'}", "",
            "## Lượng việc ngày 30-44", md(noise), "", f"(3) Không vượt 120% hiện tại -> {'đạt' if ok3 else 'không đạt'}", "",
            f"**Theo tiêu chí validation: {'thay mô hình hiện tại' if accept else 'giữ mô hình hiện tại'}.**", "",
            "## Test (ngày 20-29, đã từng xem, đo một lần sau khi chọn)", md(tt), "", md(pd.DataFrame([ct])), "", "Bootstrap theo user trên test:", md(tb), "",
            f"Test {'xác nhận' if confirmed else 'không xác nhận'} cải thiện của biến thể đã chọn.", "",
            "## Ngày 45-57 (khoá)", md(pd.DataFrame([locked])), "",
            "## Chẩn đoán cạnh red theo tập (chỉ để giải thích)", md(diag)]
    (REPORTS / "edge_score.md").write_text("\n".join(text), encoding="utf-8")
    print("\n".join(text))


if __name__ == "__main__":
    main()
