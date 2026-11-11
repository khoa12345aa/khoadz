"""Mô hình và đánh giá trên CERT r4.2, cùng cách làm với LANL. Không học từ nhãn.

Feature: log1p của số đếm + độ lệch so với chính user (30 ngày trước, không tính ngày hiện tại, sàn độ lệch chuẩn 0.25).
Ứng viên: ECOD, Isolation Forest, trung bình hai mô hình (sau ECDF theo train), baseline thống kê (độ lệch lớn nhất),
trên ba bộ feature: V0 (ngày + độ lệch), V1 (+ trung bình 7 và 30 ngày), V2 (+ xu hướng 30 ngày so với 60 ngày trước).

Tiêu chí chốt trước khi chạy:
  - Chia theo thời gian: 30 ngày đầu chỉ làm lịch sử; train đến 2010-06-30; validation 2010-07 và 2010-08;
    test từ 2010-09-01. Chọn theo PR-AUC validation. Chỉ thay bản V0 khi bootstrap theo user trên validation
    cho CI 95% của chênh lệch > 0. Test đã được xem một lần (bản V0), nên số test ghi là "đã xem".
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
WINDOWS = (7, 30)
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


def window_features(f: pd.DataFrame, cols: list[str]) -> pd.DataFrame:
    """Trung bình 7 và 30 ngày lịch gần nhất (gồm hôm nay) và xu hướng = TB 30 ngày gần nhất - TB 60 ngày trước đó.
    Ngày không có hoạt động không có dòng, nên tính theo cửa sổ thời gian thay vì số dòng. Chỉ dùng quá khứ."""
    f = f.sort_values(["user", "day"]).reset_index(drop=True)
    out = {}
    for w in WINDOWS:
        r = f.groupby("user").rolling(f"{w}D", on="day")[cols].sum().reset_index(level=0, drop=True)
        out.update({f"w{w}_{c}": r[c].to_numpy() / w for c in cols})
    s90 = f.groupby("user").rolling("90D", on="day")[cols].sum().reset_index(level=0, drop=True)
    for c in cols:
        out[f"trend_{c}"] = out[f"w30_{c}"] - (s90[c].to_numpy() - out[f"w30_{c}"] * 30) / 60
    return pd.concat([f, pd.DataFrame(out, index=f.index)], axis=1)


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
    f = window_features(f, counts)
    v0 = base + ["z_" + c for c in counts]
    v1 = v0 + [f"w{w}_{c}" for w in WINDOWS for c in counts]
    variants = {"V0": v0, "V1": v1, "V2": v1 + ["trend_" + c for c in counts]}
    f["activity"] = f[counts].sum(axis=1)  # baseline đơn giản: tổng hoạt động (log)
    start = f.day.min() + pd.Timedelta(days=HISTORY_DAYS)
    f = f[f.day >= start].copy()
    f["split"] = np.where(f.day < TRAIN_END, "train", np.where(f.day < VAL_END, "val", "test"))
    is_tr = (f.split == "train").to_numpy()
    cands = []
    for vn, feats in variants.items():
        X = f[feats].to_numpy(float)
        mu, sd = X[is_tr].mean(0), X[is_tr].std(0) + 1e-9
        Xs = (X - mu) / sd
        ecod = ECODModel().fit(Xs[is_tr])
        iforest = IsolationForest(n_estimators=200, max_samples=256, random_state=42, n_jobs=-1).fit(Xs[is_tr])
        raw = {"ecod": ecod.score(Xs), "if": -iforest.score_samples(Xs)}
        e = {k: ECDF(x[is_tr]) for k, x in raw.items()}
        f[f"{vn} ECOD"], f[f"{vn} Isolation Forest"] = e["ecod"](raw["ecod"]), e["if"](raw["if"])
        f[f"{vn} ECOD + IF"] = (f[f"{vn} ECOD"] + f[f"{vn} Isolation Forest"]) / 2
        cands += [f"{vn} ECOD", f"{vn} Isolation Forest", f"{vn} ECOD + IF"]
    f["Thống kê (độ lệch lớn nhất)"] = f[["z_" + c for c in counts]].max(axis=1)
    cands.append("Thống kê (độ lệch lớn nhất)")

    v, t = f[f.split == "val"], f[f.split == "test"]
    sel = pd.DataFrame([{"mô hình": c, "PR-AUC validation": round(ap(v.label, v[c]), 4), "ROC-AUC validation": round(auc(v.label, v[c]), 4)} for c in cands + ["activity"]])
    v0_best = max([c for c in cands if c.startswith("V0")], key=lambda c: ap(v.label, v[c]))
    top = max(cands, key=lambda c: ap(v.label, v[c]))
    gain = boot(v, top, v0_best) if top != v0_best else (0.0, 0.0, 0.0)
    best = top if gain[1] > 0 else v0_best  # chỉ thay bản V0 khi CI 95% trên validation > 0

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
            "## Chọn mô hình trên validation", md(sel), "",
            f"Tốt nhất V0: {v0_best}. Tốt nhất mọi bộ: {top}. Chênh PR-AUC validation {gain[0]}, CI 95% [{gain[1]}, {gain[2]}].", "",
            f"Chọn: **{best}**", "", "Test (từ 2010-09) đã được xem một lần ở bản V0.", "",
            "## Kết quả", md(res), "", "Insider bắt được = có ít nhất một user-ngày insider được đưa ra. Mỗi tập chỉ tính insider có hoạt động độc hại trong tập đó.", "",
            "## Bootstrap theo user trên test", md(tb), "", "## Mọi ứng viên trên test (chỉ tham khảo, không dùng để chọn)", md(test_all)]
    (REPORTS / "cert.md").write_text("\n".join(text), encoding="utf-8")
    (REPORTS / "cert.json").write_text(json.dumps({"selected": best, "results": rows, "selection": sel.to_dict("records")}, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\n".join(text))


if __name__ == "__main__":
    main()
