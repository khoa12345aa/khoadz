"""CERT r4.2, lần 2: sửa theo phân tích lỗi của lần 1 rồi chọn lại trên validation.

Thay đổi so với lần 1 (cert_eval.py):
  1. Cửa sổ 7/30 ngày (tổng) và xu hướng chỉ cho một nhóm nhỏ feature hành vi, thay vì mọi feature
     (lần 1 thêm cửa sổ cho cả 26 feature và bị loãng, xem cert_eval.py).
  2. Độ lệch so với chính user cho mọi feature, kể cả cửa sổ và xu hướng (cắt ở ±10).
  3. Autoencoder và Isolation Forest, mỗi mô hình 3 seed lấy trung bình; thêm trung bình IF + AE.
  4. Chọn xong thì train lại trên train + validation rồi mới chấm test.
  5. Danh mục URL chọn theo tên (tuyển dụng, đối thủ): dựa vào hiểu biết về kịch bản, nên chỉ chạy
     như một biến thể riêng có ghi chú, không dùng để chọn mô hình chính.

Tiêu chí chốt trước khi chạy:
  - Ứng viên chính: {V0, V3} × {ECOD, IF, AE, IF + AE}. V0 = bộ feature lần 1; V3 = V0 + feature bổ sung + cửa sổ + xu hướng.
  - Chọn theo PR-AUC validation (train trước 2010-07-01, validation 2010-07 và 2010-08).
  - Chỉ thay bản hiện tại (V0 ECOD) nếu bootstrap theo user trên validation cho CI 95% của chênh lệch > 0.
  - Test (từ 2010-09) đã được xem ở lần 1, nên số test ghi là "đã xem".

  python src/cert_eval2.py      -> reports/cert2.md, reports/cert2.json (chỉ số tổng hợp, không có danh sách user)
"""
from __future__ import annotations

import json
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score as ap, roc_auc_score as auc

from cert_eval import ECDF, boot, caught, md, self_deviation
from common import PROC, REPORTS
from models import AEModel, ECODModel

TRAIN_END, VAL_END = pd.Timestamp("2010-07-01"), pd.Timestamp("2010-09-01")
HISTORY_DAYS = 30
SEEDS = (42, 7, 2024)
WIN_BASE = ["n_usb", "n_usb_off", "n_file", "n_file_exe", "x_file_zip", "n_rare_domain", "n_logon_off", "n_email_ext", "n_attach"]
CAT = ["cat_job", "cat_competitor"]
ALERT_Q = 0.995


def windows(f: pd.DataFrame, cols: list[str]) -> tuple[pd.DataFrame, list[str]]:
    """Tổng 7/30 ngày lịch (gồm hôm nay) và xu hướng = w30 - (w90 - w30) / 2, trên số đếm gốc rồi log1p."""
    f = f.sort_values(["user", "day"]).reset_index(drop=True)
    raw = np.expm1(f[cols])
    g = pd.concat([f[["user", "day"]], raw], axis=1).groupby("user")
    out = {}
    s = {w: g.rolling(f"{w}D", on="day")[cols].sum().reset_index(level=0, drop=True) for w in (7, 30, 90)}
    for c in cols:
        out[f"w7_{c}"] = np.log1p(s[7][c].to_numpy())
        out[f"w30_{c}"] = np.log1p(s[30][c].to_numpy())
        out[f"trend_{c}"] = s[30][c].to_numpy() - (s[90][c].to_numpy() - s[30][c].to_numpy()) / 2
    new = pd.DataFrame(out, index=f.index)
    return pd.concat([f, new], axis=1), list(new.columns)


def score_models(Xfit: np.ndarray, X: np.ndarray, fit_mask: np.ndarray) -> dict[str, np.ndarray]:
    mu, sd = Xfit.mean(0), Xfit.std(0) + 1e-9
    Z, Zf = (X - mu) / sd, (Xfit - mu) / sd
    out = {"ECOD": ECODModel().fit(Zf).score(Z)}
    out["ECOD"] = ECDF(out["ECOD"][fit_mask])(out["ECOD"])
    for name, make in (("IF", lambda s: IsolationForest(n_estimators=200, max_samples=256, random_state=s, n_jobs=-1).fit(Zf)),
                       ("AE", lambda s: AEModel(epochs=30, seed=s).fit(Zf))):
        parts = []
        for s in SEEDS:
            m = make(s)
            r = -m.score_samples(Z) if name == "IF" else m.score(Z)
            parts.append(ECDF(r[fit_mask])(r))
        avg = np.mean(parts, axis=0)
        out[name] = ECDF(avg[fit_mask])(avg)
    both = (out["IF"] + out["AE"]) / 2
    out["IF + AE"] = ECDF(both[fit_mask])(both)
    return out


def report_rows(d: pd.DataFrame, col: str, thr: float, name: str) -> dict:
    days = d.day.nunique()
    a = d[d[col] >= thr]
    row = {"tập": name, "PR-AUC": round(ap(d.label, d[col]), 4), "ROC-AUC": round(auc(d.label, d[col]), 4),
           "lift": f"{ap(d.label, d[col]) / d.label.mean():.1f}x", "alert/ngày": round(len(a) / days, 1),
           "insider bắt ở ngưỡng": f"{a[a.label > 0].user.nunique()}/{d[d.label > 0].user.nunique()}"}
    for k in (2, 5):
        c = caught(d, col, k)
        row[f"top {k}/ngày"] = f"{c['all']} (KB1 {c['kb1']}, KB2 {c['kb2']}, KB3 {c['kb3']})"
    return row


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    f = pd.read_parquet(PROC / "cert_user_day.parquet")
    counts0 = [c for c in f.columns if c.startswith("n_") or c == "email_bytes"]
    extra = [c for c in f.columns if c.startswith("x_")]
    f["x_email_size_mean"] = np.where(f.n_email > 0, f.email_bytes / f.n_email.clip(lower=1), 0)
    extra.append("x_email_size_mean")
    allc = counts0 + extra + CAT
    f[allc] = np.log1p(f[allc])
    f, wcols = windows(f, WIN_BASE)
    f, wcat = windows(f, CAT)
    hours = ["first_logon_hour", "last_logoff_hour"]
    f = self_deviation(f, counts0 + extra + wcols + CAT + wcat)
    zc = [c for c in f.columns if c.startswith("z_")]
    f[zc] = f[zc].clip(-10, 10)
    sets = {"V0": counts0 + hours + ["z_" + c for c in counts0],
            "V3": counts0 + extra + hours + wcols + ["z_" + c for c in counts0 + extra + wcols]}
    sets["V3 + danh mục URL"] = sets["V3"] + CAT + wcat + ["z_" + c for c in CAT + wcat]
    f = f[f.day >= f.day.min() + pd.Timedelta(days=HISTORY_DAYS)].reset_index(drop=True)
    f["split"] = np.where(f.day < TRAIN_END, "train", np.where(f.day < VAL_END, "val", "test"))

    # --- Giai đoạn chọn: fit trên train, chấm validation ---
    fit = (f.split == "train").to_numpy()
    sel_rows, scores = [], {}
    for vn, cols in sets.items():
        X = f[cols].to_numpy(float)
        sc = score_models(X[fit], X, fit)
        for m, s in sc.items():
            scores[f"{vn} {m}"] = s
        print("đã chấm", vn, flush=True)
    v = f.split.eq("val").to_numpy()
    yv = f.label.to_numpy()[v]
    main_cands = [k for k in scores if not k.startswith("V3 + danh mục")]
    for k, s in scores.items():
        sel_rows.append({"ứng viên": k, "PR-AUC validation": round(ap(yv, s[v]), 4), "ROC-AUC validation": round(auc(yv, s[v]), 4),
                         "ghi chú": "dùng hiểu biết về kịch bản" if k.startswith("V3 + danh mục") else ""})
    top = max(main_cands, key=lambda k: ap(yv, scores[k][v]))
    vd = f[v].assign(**{"_a": scores[top][v], "_b": scores["V0 ECOD"][v]})
    gain = boot(vd, "_a", "_b") if top != "V0 ECOD" else (0.0, 0.0, 0.0)
    best = top if gain[1] > 0 else "V0 ECOD"
    cat_best = max([k for k in scores if k.startswith("V3 + danh mục")], key=lambda k: ap(yv, scores[k][v]))

    # --- Giai đoạn cuối: train lại trên train + validation cho mô hình đã chọn, chấm test ---
    fit2 = f.split.isin(["train", "val"]).to_numpy()
    t = f.split.eq("test").to_numpy()
    final = {}
    for key in dict.fromkeys([best, "V0 ECOD", cat_best]):
        vn, m = key.rsplit(" ", 1) if not key.endswith("IF + AE") else (key[: -len(" IF + AE")], "IF + AE")
        X = f[sets[vn]].to_numpy(float)
        final[key] = score_models(X[fit2], X, fit2)[m]
        print("đã train lại", key, flush=True)
    rows = []
    for key, s in final.items():
        d = f.assign(_s=s)
        thr = np.quantile(s[fit2], ALERT_Q)
        r = report_rows(d[t], "_s", thr, "test (đã xem)")
        rows.append({"mô hình": key + (" (chọn)" if key == best else "") + (" — dùng hiểu biết về kịch bản" if key == cat_best else ""), **r})
    f["activity"] = f[counts0].sum(axis=1)
    td = f[t].assign(_a=final[best][t], _b=f.activity[t], _c=final["V0 ECOD"][t])
    tb = [("Mô hình chọn vs baseline hoạt động", *boot(td, "_a", "_b"))]
    if best != "V0 ECOD":
        tb.append(("Mô hình chọn vs V0 ECOD", *boot(td, "_a", "_c")))
    tb = pd.DataFrame(tb, columns=["so sánh (test)", "chênh PR-AUC", "CI 2,5%", "CI 97,5%"])

    text = ["# CERT r4.2, lần 2 (tự sinh bởi cert_eval2.py)", "",
            "Tiêu chí chốt trước: xem docstring. Test (từ 2010-09) đã được xem ở lần 1.", "",
            "## Chọn trên validation (fit trên train)", md(pd.DataFrame(sel_rows)), "",
            f"Tốt nhất trong ứng viên chính: {top}. So với V0 ECOD: chênh {gain[0]}, CI 95% [{gain[1]}, {gain[2]}].", "",
            f"Chọn: **{best}**", "", "## Test (train lại trên train + validation)", md(pd.DataFrame(rows)), "",
            "Insider bắt được = có ít nhất một user-ngày insider được đưa ra.", "", "## Bootstrap theo user trên test", md(tb)]
    (REPORTS / "cert2.md").write_text("\n".join(text), encoding="utf-8")
    (REPORTS / "cert2.json").write_text(json.dumps({"selected": best, "top_main": top, "gain_val": gain, "selection": sel_rows, "test": rows},
                                                   ensure_ascii=False, indent=2), encoding="utf-8")
    print("\n".join(text))


if __name__ == "__main__":
    main()
