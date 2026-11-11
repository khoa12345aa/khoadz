"""Chẩn đoán vì sao LANL theo user-ngày bản 1 kém trên test. Chỉ đọc, không chọn cấu hình.

So từng feature độ hiếm (một mình, không qua mô hình) trên validation và test:
  tuyệt đối:  rare_src_max = 1/(1+H), n_rare_src = số máy có H < 1  (H = số sự kiện suy giảm, tuyệt đối)
  tương đối:  rare_src_rel = max -log((H_u(src) + 0.1) / (H_u + 1))   (tương đối với tổng hoạt động của user)
           rare_edge    = max -log((số ngày cạnh src->dst xuất hiện trong toàn mạng, suy giảm + 0.1) / (D + 0.1))
           combo        = max trên các cạnh của (rare_src_rel + rare_edge)
Cũng xem độ hiếm của chính máy tấn công với các tài khoản red team trên test.

  python src/lanl_rarity_diag.py      -> reports/lanl_rarity_diag.md
"""
from __future__ import annotations

import glob
import sys

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score as ap, roc_auc_score as auc

from cert_eval import md
from common import PROC, REPORTS, load_df

DECAY = 0.5 ** (1 / 7.0)
ALPHA = 0.1


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    D = PROC / "lanl_full_daily"
    e = pd.concat([pd.read_parquet(p) for p in sorted(glob.glob(str(D / "edge_d*.parquet")))], ignore_index=True)
    e = e[(e.src != "?") & (e.dst != "?")]
    us = e.groupby(["user", "src", "day"], sort=False).n.sum().reset_index()
    days = sorted(e.day.unique())
    h_src, h_user, h_edge, d_eff = {}, {}, {}, 0.0
    rows = []
    for d in days:
        s = us[us.day == d]
        ed = e[e.day == d]
        hs = np.array([h_src.get((u, c), 0.0) for u, c in zip(s.user, s.src)])
        hu = np.array([h_user.get(u, 0.0) for u in s.user])
        s = s.assign(abs_rare=1 / (1 + hs), seldom=hs < 1, rel=-np.log((hs + ALPHA) / (hu + 1)))
        he = np.array([h_edge.get((a, b), 0.0) for a, b in zip(ed.src, ed.dst)])
        ed = ed.assign(re=-np.log((he + ALPHA) / (d_eff + ALPHA)))
        ed = ed.merge(s[["user", "src", "rel"]], on=["user", "src"], how="left")
        ed["combo"] = ed.re + ed.rel.fillna(0)
        f = s.groupby("user").agg(rare_src_max=("abs_rare", "max"), n_rare_src=("seldom", "sum"), rare_src_rel=("rel", "max"))
        f = f.join(ed.groupby("user").agg(rare_edge=("re", "max"), combo=("combo", "max")), how="outer").fillna(0)
        rows.append(f.reset_index().assign(day=d))
        # cập nhật lịch sử sau khi chấm (không cách ly)
        for k in list(h_src):
            h_src[k] *= DECAY
        for k in list(h_user):
            h_user[k] *= DECAY
        for k in list(h_edge):
            h_edge[k] *= DECAY
        d_eff = d_eff * DECAY + 1
        for u, c, n in zip(s.user, s.src, s.n):
            h_src[(u, c)] = h_src.get((u, c), 0.0) + n
            h_user[u] = h_user.get(u, 0.0) + n
        for a, b in set(zip(ed.src, ed.dst)):
            h_edge[(a, b)] = h_edge.get((a, b), 0.0) + 1
        print("ngày", d, flush=True)
    f = pd.concat(rows, ignore_index=True)
    red = load_df("redteam_subset").assign(user=lambda x: x.user.astype(str), day=lambda x: x.time // 86400, src=lambda x: x.src_comp.astype(str))
    rs = pd.MultiIndex.from_frame(red[["user", "day"]].drop_duplicates())
    f["red"] = pd.MultiIndex.from_frame(f[["user", "day"]]).isin(rs)
    out = []
    for name, (a, b) in (("validation", (8, 19)), ("test", (20, 29))):
        d = f[f.day.between(a, b)]
        for c in ("rare_src_max", "n_rare_src", "rare_src_rel", "rare_edge", "combo"):
            out.append({"tập": name, "feature": c, "cách đo": "tuyệt đối" if c in ("rare_src_max", "n_rare_src") else "tương đối",
                        "PR-AUC": round(ap(d.red, d[c]), 4), "ROC-AUC": round(auc(d.red, d[c]), 4)})
    t1 = pd.DataFrame(out)
    # Độ hiếm của máy tấn công với tài khoản red team, theo ngày
    att = red[["user", "day", "src"]].drop_duplicates()
    s_all = us.sort_values(["user", "src", "day"]).reset_index(drop=True)
    pri = []
    for (u, c), g in s_all.groupby(["user", "src"], sort=False):
        h, last = 0.0, None
        for d, n in zip(g.day, g.n):
            if last is not None:
                h *= DECAY ** (d - last)
            pri.append((u, c, d, h))
            h += n
            last = d
    pri = pd.DataFrame(pri, columns=["user", "src", "day", "prior"])
    a2 = att.merge(pri, on=["user", "src", "day"], how="left")
    a2["tập"] = np.where(a2.day.between(8, 19), "validation", np.where(a2.day.between(20, 29), "test", "khác"))
    t2 = a2[a2["tập"] != "khác"].groupby("tập").agg(cặp=("prior", "size"), trung_vị_số_đếm=("prior", "median"),
                                                    tỉ_lệ_hiếm_tuyệt_đối=("prior", lambda x: round(float((x < 1).mean()), 3))).reset_index()
    text = ["# Chẩn đoán độ hiếm LANL (tự sinh bởi lanl_rarity_diag.py)", "", "Chỉ đọc, không dùng để chọn. Test đã xem nhiều lần.", "",
            "## Từng feature một mình (user-ngày, toàn bộ dữ liệu, không cách ly)", md(t1), "",
            "## Số đếm trước ngày của cặp (tài khoản red team, máy tấn công)", md(t2)]
    (REPORTS / "lanl_rarity_diag.md").write_text("\n".join(text), encoding="utf-8")
    print("\n".join(text))


if __name__ == "__main__":
    main()
