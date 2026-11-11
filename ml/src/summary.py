"""Bảng tổng hợp mọi chỉ số chính với mẫu số cố định, tính lại từ dữ liệu (không chép tay).

  python src/summary.py      -> reports/summary.md

Quy ước: cửa sổ = user × giờ. User-ngày được tính là bắt được khi chính cửa sổ trong hàng đợi chứa dòng red team.
"""
from __future__ import annotations

import sys

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score as ap, roc_auc_score as auc

from common import PROC, REPORTS, load_df

ALERT_SCORE, PAIR_SCORE = 0.995, 0.99
SPLITS = {"val": ("Validation (ngày 8-19)", 12), "test": ("Test (ngày 20-29, đã từng xem)", 10)}


def md(df: pd.DataFrame) -> str:
    c = list(df.columns)
    return "\n".join(["| " + " | ".join(c) + " |", "|" + "---|" * len(c)] + ["| " + " | ".join(str(v) for v in r) + " |" for r in df.itertuples(index=False)])


def pct(a, b):
    return f"{a}/{b} ({a / b:.1%})" if b else "—"


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    s = load_df("scores")
    s["user"] = s.user.astype(str)
    sig = pd.read_parquet(PROC / "pair_signal.parquet")
    s = s.merge(sig[sig.src == "main"].drop(columns="src"), on=["user", "win"], how="left").fillna({"new_ntlm_pairs": 0})
    s["red"], s["pair"] = s.label > 0, s.new_ntlm_pairs > 0
    s["alert"] = (s.anomaly_score >= ALERT_SCORE) | ((s.anomaly_score >= PAIR_SCORE) & s.pair)
    s["queue"] = (s.anomaly_score >= PAIR_SCORE) & s.pair

    base, model, alerts, queue, budget = [], [], [], [], []
    for sp, (name, days) in SPLITS.items():
        d = s[s.split == sp]
        y = d.red.to_numpy()
        red_ud = d[d.red][["user", "day"]].drop_duplicates()
        base.append({"tập": name, "cửa sổ": f"{len(d):,}", "cửa sổ red": int(y.sum()), "tỉ lệ cơ sở": f"{y.mean():.3%}", "user-ngày red": len(red_ud), "user red": d[d.red].user.nunique()})
        pr = ap(y, d.score_combined)
        u = d.groupby("user").agg(y=("red", "max"), sc=("score_combined", "max"))
        model.append({"tập": name, "PR-AUC": round(pr, 4), "lift": f"{pr / y.mean():.0f}x", "ROC-AUC (tham khảo)": round(auc(y, d.score_combined), 4),
                      "PR-AUC mức user": round(ap(u.y, u.sc), 4), "PR-AUC chỉ n_events": round(ap(y, d.n_events), 4)})
        a = d[d.alert]
        tp = int(a.red.sum())
        p, r = tp / len(a), tp / int(y.sum())
        alerts.append({"tập": name, "alert": len(a), "đúng": tp, "precision": f"{p:.1%}", "recall cửa sổ": pct(tp, int(y.sum())), "F1": round(2 * p * r / (p + r), 3),
                       "FPR": f"{(len(a) - tp) / int((~d.red).sum()):.3%}"})
        g = d[d.queue].groupby(["user", "day"]).red.any()
        queue.append({"tập": name, "mục/ngày": round(len(g) / days, 1), "mục": len(g), "mục có red": int(g.sum()), "precision": f"{g.mean():.1%}", "recall user-ngày": pct(int(g.sum()), len(red_ud))})
        # Cùng ngân sách: mỗi ngày chỉ lấy đúng số mục mà ngưỡng cũ (0.995) có trong ngày đó, xếp theo điểm
        grp = lambda q: d[q].groupby(["user", "day"]).agg(score=("anomaly_score", "max"), red=("red", "any")).reset_index()  # noqa: E731
        old, new = grp((d.anomaly_score >= ALERT_SCORE) & d.pair), grp(d.queue)
        new["r"] = new.groupby("day").score.rank(ascending=False, method="first")
        top = new[new.r <= new.day.map(old.groupby("day").size()).fillna(0)]
        budget.append({"tập": name, "số mục": len(old), "ngưỡng cũ 0.995: mục có red": int(old.red.sum()), "ngưỡng 0.99, cắt cùng số mục: mục có red": int(top.red.sum())})

    # Mức user-ngày và tài khoản (định nghĩa giống bản trên GitHub để so sánh được):
    # điểm user-ngày = điểm cao nhất trong ngày; tài khoản bắt được = có ít nhất một user-ngày red được đưa ra.
    ud_rows = []
    for sp, (name, days) in SPLITS.items():
        d = s[s.split == sp]
        u = d.groupby(["user", "day"]).agg(score=("anomaly_score", "max"), red=("red", "any"), alert=("alert", "any"), queue=("queue", "any")).reset_index()
        accts = u[u.red].user.nunique()
        caught = lambda m: f"{u[m & u.red].user.nunique()}/{accts}"  # noqa: E731
        u["r"] = u.groupby("day").score.rank(ascending=False, method="first")
        row = {"tập": name, "user-ngày (red)": f"{len(u):,} ({int(u.red.sum())})", "PR-AUC user-ngày": round(ap(u.red, u.score), 4),
               "ROC-AUC user-ngày": round(auc(u.red, u.score), 4),
               "alert: user-ngày/ngày": round(u.alert.sum() / days, 1), "alert: tài khoản bắt": caught(u.alert),
               "Priority: mục/ngày": round(u.queue.sum() / days, 1), "Priority: tài khoản bắt": caught(u.queue)}
        for k in (10, 25):
            row[f"top {k}/ngày: tài khoản bắt"] = caught(u.r <= k)
        ud_rows.append(row)

    n = pd.read_parquet(PROC / "scores_noise.parquet", columns=["user", "win", "day", "anomaly_score"])
    n = n.merge(sig[sig.src == "noise"].drop(columns="src"), on=["user", "win"], how="left").fillna({"new_ntlm_pairs": 0})
    nq = n[(n.anomaly_score >= PAIR_SCORE) & (n.new_ntlm_pairs > 0)][["user", "day"]].drop_duplicates()
    na = n[(n.anomaly_score >= ALERT_SCORE) | ((n.anomaly_score >= PAIR_SCORE) & (n.new_ntlm_pairs > 0))]
    noise = [{"giai đoạn": f"Ngày {a}-{b}", "alert/ngày": round(len(na[na.day.between(a, b)]) / (b - a + 1), 1), "mục Priority/ngày": round(len(nq[nq.day.between(a, b)]) / (b - a + 1), 1)}
             for a, b in ((30, 44), (45, 57))]

    text = ["# Tổng hợp chỉ số (tự sinh bởi summary.py)", "",
            f"Alert = điểm ML >= {ALERT_SCORE}, hoặc >= {PAIR_SCORE} kèm cặp máy mới dùng NTLM thành công. Hàng đợi Priority = điểm >= {PAIR_SCORE} kèm cặp máy đó, gộp theo user-ngày.",
            "Mẫu chỉ gồm toàn bộ user red team và 5% user thường, nên precision lạc quan hơn thực tế.", "",
            "## Mẫu số cố định", md(pd.DataFrame(base)), "", "## Model (điểm bất thường, trước ngưỡng)", md(pd.DataFrame(model)), "",
            "Bootstrap theo user: trên test, chênh lệch với n_events không phân biệt được (xem bootstrap.md).", "",
            "## Alert", md(pd.DataFrame(alerts)), "", "## Hàng đợi Priority", md(pd.DataFrame(queue)), "",
            "### Cùng lượng việc với ngưỡng cũ", md(pd.DataFrame(budget)), "",
            "Ngưỡng 0.99 tăng recall bằng cách tăng lượng việc; ở cùng lượng việc thì không bắt thêm được.", "",
            "## Mức user-ngày và tài khoản", md(pd.DataFrame(ud_rows)), "",
            "Điểm user-ngày = điểm cao nhất trong ngày. Tài khoản bắt được = có ít nhất một user-ngày red team được đưa ra.", "",
            "## Lượng việc khi vận hành (không có nhãn red team)", md(pd.DataFrame(noise)), "",
            "## Nguồn chi tiết", "- metrics.md: so sánh các phương pháp, ablation", "- robustness.md: top-K, baseline, hồ sơ cửa sổ red team, phép thử bỏ dòng red team",
            "- bootstrap.md: khoảng tin cậy 95%", "- pair_signal.md: chọn ngưỡng 0.99", "- noise.md: giảm noise ngày 30-57",
            "- agent_eval.md, evidence_eval.json: đo Agent và bước Bằng chứng (trên bộ 256 alert trước khi thêm ngưỡng 0.99)"]
    (REPORTS / "summary.md").write_text("\n".join(text), encoding="utf-8")
    print("\n".join(text))


if __name__ == "__main__":
    main()
