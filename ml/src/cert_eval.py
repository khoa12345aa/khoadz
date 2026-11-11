"""Mô hình và đánh giá trên CERT r4.2, cùng cách làm với LANL. Không học từ nhãn.

Feature: log1p của số đếm + độ lệch so với chính user (30 ngày trước, không tính ngày hiện tại, sàn độ lệch chuẩn 0.25).
Ứng viên: ECOD, Isolation Forest, trung bình hai mô hình (sau ECDF theo train), baseline thống kê (độ lệch lớn nhất).

Tiêu chí chốt trước khi chạy:
  - Chia theo thời gian: 30 ngày đầu chỉ làm lịch sử; train đến 2010-06-30; validation 2010-07 và 2010-08;
    test từ 2010-09-01. Chọn mô hình theo PR-AUC validation; test chỉ đo một lần.
  - Báo cáo: PR-AUC user-ngày, insider bắt được khi xem K user-ngày điểm cao nhất mỗi ngày (K = 2, 5), theo kịch bản,
    alert ở ngưỡng phân vị 99,5% của train, và bootstrap theo user so với baseline đếm hoạt động.

  python src/cert_eval.py      -> reports/cert.md, reports/cert.json (chỉ số tổng hợp, không có danh sách user)
"""
from __future__ import annotations

import json
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score as ap, roc_auc_score as auc

from common import PROC, REPORTS
from models import ECODModel

TRAIN_END, VAL_END = pd.Timestamp("2010-07-01"), pd.Timestamp("2010-09-01")
HISTORY_DAYS, WINDOW, STD_FLOOR = 30, 30, 0.25
KS = (2, 5)
ALERT_Q = 0.995


class ECDF:
    def __init__(self, x):
        self.v = np.sort(np.asarray(x, dtype=float))

    def __call__(self, x):
        return np.searchsorted(self.v, np.asarray(x, dtype=float), "right") / len(self.v)


def self_deviation(f: pd.DataFrame, cols: list[str]) -> pd.DataFrame:
    """z = (x - trung bình 30 ngày trước) / max(độ lệch chuẩn 30 ngày trước, sàn). Chỉ dùng quá khứ của chính user."""
    f = f.sort_values(["user", "day"]).reset_index(drop=True)
    g = f.groupby("user")[cols]
    mean = g.transform(lambda s: s.shift(1).rolling(WINDOW, min_periods=5).mean())
    std = g.transform(lambda s: s.shift(1).rolling(WINDOW, min_periods=5).std())
    z = (f[cols] - mean) / np.maximum(std.fillna(STD_FLOOR), STD_FLOOR)
    return pd.concat([f, z.fillna(0).add_prefix("z_")], axis=1)


def caught(d, col, k):
    """Mỗi ngày xem k user-ngày điểm cao nhất; insider bắt được = có ít nhất một user-ngày insider được xem."""
    r = d.groupby("day")[col].rank(ascending=False, method="first")
    top = d[r <= k]
    hit = top[top.label > 0]
    out = {"all": f"{hit.user.nunique()}/{d[d.label > 0].user.nunique()}"}
    for sc in (1, 2, 3):
        tot = d[(d.label > 0) & (d.scenario == sc)].user.nunique()
        out[f"kb{sc}"] = f"{hit[hit.scenario == sc].user.nunique()}/{tot}"
    return out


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


def md(df):
    c = list(df.columns)
    return "\n".join(["| " + " | ".join(map(str, c)) + " |", "|" + "---|" * len(c)] + ["| " + " | ".join(str(x) for x in r) + " |" for r in df.itertuples(index=False)])


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    f = pd.read_parquet(PROC / "cert_user_day.parquet")
    counts = [c for c in f.columns if c.startswith("n_") or c == "email_bytes"]
    f[counts] = np.log1p(f[counts])
    base = counts + ["first_logon_hour", "last_logoff_hour"]
    f = self_deviation(f, counts)
    feats = base + ["z_" + c for c in counts]
    f["activity"] = f[counts].sum(axis=1)  # baseline đơn giản: tổng hoạt động (log)
    start = f.day.min() + pd.Timedelta(days=HISTORY_DAYS)
    f = f[f.day >= start].copy()
    f["split"] = np.where(f.day < TRAIN_END, "train", np.where(f.day < VAL_END, "val", "test"))
    tr = f[f.split == "train"]
    X, Xtr = f[feats].to_numpy(float), tr[feats].to_numpy(float)
    mu, sd = Xtr.mean(0), Xtr.std(0) + 1e-9
    Xs, Xtrs = (X - mu) / sd, (Xtr - mu) / sd

    ecod = ECODModel().fit(Xtrs)
    iforest = IsolationForest(n_estimators=200, max_samples=256, random_state=42, n_jobs=-1).fit(Xtrs)
    raw = {"ecod": ecod.score(Xs), "if": -iforest.score_samples(Xs)}
    is_tr = (f.split == "train").to_numpy()
    e = {k: ECDF(v[is_tr]) for k, v in raw.items()}
    f["ECOD"], f["Isolation Forest"] = e["ecod"](raw["ecod"]), e["if"](raw["if"])
    f["ECOD + IF"] = (f["ECOD"] + f["Isolation Forest"]) / 2
    f["Thống kê (độ lệch lớn nhất)"] = f[["z_" + c for c in counts]].max(axis=1)
    cands = ["ECOD", "Isolation Forest", "ECOD + IF", "Thống kê (độ lệch lớn nhất)"]

    v, t = f[f.split == "val"], f[f.split == "test"]
    sel = pd.DataFrame([{"mô hình": c, "PR-AUC validation": round(ap(v.label, v[c]), 4), "ROC-AUC validation": round(auc(v.label, v[c]), 4)} for c in cands + ["activity"]])
    best = max(cands, key=lambda c: ap(v.label, v[c]))

    thr = np.quantile(f.loc[is_tr, best], ALERT_Q)
    rows = []
    for name, d in (("validation", v), ("test", t)):
        days = d.day.nunique()
        a = d[d[best] >= thr]
        row = {"tập": name, "user-ngày (insider)": f"{len(d):,} ({int(d.label.sum())})", "insider": d[d.label > 0].user.nunique(),
               "PR-AUC": round(ap(d.label, d[best]), 4), "ROC-AUC": round(auc(d.label, d[best]), 4),
               "PR-AUC baseline hoạt động": round(ap(d.label, d.activity), 4), "tỉ lệ cơ sở": f"{d.label.mean():.3%}",
               "alert/ngày": round(len(a) / days, 1), "insider bắt ở ngưỡng": f"{a[a.label > 0].user.nunique()}/{d[d.label > 0].user.nunique()}"}
        for k in KS:
            c = caught(d, best, k)
            row[f"top {k}/ngày"] = f"{c['all']} (KB1 {c['kb1']}, KB2 {c['kb2']}, KB3 {c['kb3']})"
        rows.append(row)
    res = pd.DataFrame(rows)
    tb = pd.DataFrame([("Mô hình chọn vs baseline hoạt động", *boot(t, best, "activity")), ("Mô hình chọn vs thống kê", *boot(t, best, "Thống kê (độ lệch lớn nhất)"))]
                      if best != "Thống kê (độ lệch lớn nhất)" else [("Mô hình chọn vs baseline hoạt động", *boot(t, best, "activity"))],
                      columns=["so sánh (test)", "chênh PR-AUC", "CI 2,5%", "CI 97,5%"])
    test_all = pd.DataFrame([{"mô hình": c, "PR-AUC test": round(ap(t.label, t[c]), 4)} for c in cands + ["activity"]])

    text = ["# CERT r4.2 (tự sinh bởi cert_eval.py)", "",
            "Bộ thứ hai, khác hẳn LANL: 1.000 nhân viên giả lập, 5 nguồn log, 70 insider theo 3 kịch bản (KB1 lấy dữ liệu qua USB ngoài giờ và tải lên web,",
            "KB2 tìm việc rồi lấy dữ liệu trước khi nghỉ, KB3 quản trị viên bất mãn cài keylogger). Không học từ nhãn, không dùng danh sách domain.", "",
            f"Train đến {TRAIN_END.date()}, validation đến {VAL_END.date()}, test sau đó. Tiêu chí chốt trước: xem docstring.", "",
            "## Chọn mô hình trên validation", md(sel), "", f"Chọn: **{best}**", "",
            "## Kết quả", md(res), "", "Insider bắt được = có ít nhất một user-ngày insider được đưa ra. Mỗi tập chỉ tính insider có hoạt động độc hại trong tập đó.", "",
            "## Bootstrap theo user trên test", md(tb), "", "## Mọi ứng viên trên test (chỉ tham khảo, không dùng để chọn)", md(test_all)]
    (REPORTS / "cert.md").write_text("\n".join(text), encoding="utf-8")
    (REPORTS / "cert.json").write_text(json.dumps({"selected": best, "results": rows, "selection": sel.to_dict("records")}, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\n".join(text))


if __name__ == "__main__":
    main()
