"""Chẩn đoán theo cặp máy (user, nguồn -> đích, giờ), chỉ đọc, chỉ nhìn validation (ngày 8-19).

Câu hỏi: cạnh red team có khác cạnh bình thường theo các feature chỉ dùng quá khứ không,
và nếu lấy điểm của giờ = điểm của cạnh lạ nhất thì có xếp hạng tốt hơn mô hình hiện tại không.

  python src/edge_diag.py      -> reports/edge_diag.md

Feature của cạnh (đều tính trước giờ đang xét):
  new_pair      cặp nguồn->đích lần đầu với user
  new_dst_user  máy đích lần đầu với user
  dst_pop       số user (người, trong mẫu) từng vào máy đích
  src_pop       số user từng dùng máy nguồn
  src_new24     số user lần đầu xuất hiện trên máy nguồn trong 24 giờ gần nhất (dấu hiệu máy bàn đạp)
  ntlm_ok       có NTLM thành công
Độ phổ biến chỉ đếm user thuộc mẫu hash 5% (không phụ thuộc nhãn), nên không bị thiên lệch do mẫu giữ toàn bộ user red team.
"""
from __future__ import annotations

import sys

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score as ap, roc_auc_score as auc

from common import PROC, REPORTS, load_df
from lanl_load_auth import keep_by_hash

USER_SAMPLE = 0.05  # như lanl_load_auth.py

VAL = (8, 19)


def load_edges() -> pd.DataFrame:
    ev = pd.read_parquet(PROC / "auth_subset.parquet", columns=["time", "user", "src_comp", "dst_comp", "auth_type", "success", "is_machine", "day"])
    ev = ev[~ev.is_machine.to_numpy()]
    e = pd.DataFrame({"user": ev.user.astype(str).to_numpy(), "s": ev.src_comp.astype(str).to_numpy(), "d": ev.dst_comp.astype(str).to_numpy(),
                      "win": (ev.time // 3600).to_numpy(), "ntlm_ok": ((ev.auth_type.astype(str) == "NTLM") & ev.success).to_numpy()})
    e = e[(e.s != e.d) & (e.s != "?") & (e.d != "?")]
    g = e.groupby(["user", "s", "d", "win"], sort=False).agg(n=("ntlm_ok", "size"), ntlm_ok=("ntlm_ok", "any")).reset_index()
    return g


def first_touch(g: pd.DataFrame, keys: list[str]) -> pd.Series:
    return g.groupby(keys, sort=False).win.transform("min")


def count_before(adds: pd.DataFrame, host: str, q: pd.DataFrame, qwin: str) -> np.ndarray:
    """Với mỗi dòng q: số dòng trong adds cùng host có win < q[qwin]. Vectorized bằng sort + cumsum."""
    a = pd.DataFrame({"h": adds[host].to_numpy(), "w": adds.win.to_numpy(), "t": 1, "i": -1})
    b = pd.DataFrame({"h": q[host].to_numpy(), "w": q[qwin].to_numpy(), "t": 0, "i": np.arange(len(q))})
    c = pd.concat([a, b], ignore_index=True).sort_values(["h", "w", "t"], kind="mergesort")  # truy vấn đứng trước dòng cùng giờ -> chỉ đếm quá khứ
    c["cum"] = c.groupby("h", sort=False).t.cumsum()
    out = np.zeros(len(q), dtype=np.int64)
    m = c.t.to_numpy() == 0
    out[c.i.to_numpy()[m]] = c.cum.to_numpy()[m]
    return out


def edge_features(g: pd.DataFrame) -> pd.DataFrame:
    g["new_pair"] = g.win == first_touch(g, ["user", "s", "d"])
    g["new_dst_user"] = g.win == first_touch(g, ["user", "d"])
    g["new_src_user"] = g.win == first_touch(g, ["user", "s"])
    # Chỉ đếm user thuộc mẫu hash 5% (chọn độc lập với red team), để mẫu giữ toàn bộ user red team không thổi phồng độ phổ biến
    hashed = g.user.map({u: keep_by_hash(u, USER_SAMPLE) for u in g.user.unique()})
    ud = g.loc[g.new_dst_user & hashed, ["user", "d", "win"]].drop_duplicates(["user", "d"])
    us = g.loc[g.new_src_user & hashed, ["user", "s", "win"]].drop_duplicates(["user", "s"])
    g["dst_pop"] = count_before(ud, "d", g, "win")
    g["src_pop"] = count_before(us, "s", g, "win")
    g["w24"] = g.win - 23
    g["src_new24"] = g.src_pop - count_before(us, "s", g, "w24") + (g.new_src_user & hashed).astype(int)  # tính cả user lần đầu trong giờ này
    return g.drop(columns="w24")


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    g = edge_features(load_edges())
    full = PROC / "full_user_dst_first.parquet"  # lanl_full_hosts.py: đếm trên toàn bộ LANL, không lấy mẫu
    if full.exists():
        ud = pd.read_parquet(full).rename(columns={"dst": "d", "first_win": "win"})
        g["dst_pop_full"] = count_before(ud, "d", g, "win")
    red = load_df("redteam_subset")
    rk = set(zip(red.user.astype(str), red.src_comp.astype(str), red.dst_comp.astype(str), red.time // 3600))
    g["day"] = g.win // 24
    v = g[g.day.between(*VAL)].copy()
    v["red"] = [k in rk for k in zip(v.user, v.s, v.d, v.win)]

    # 1) Từng feature: cạnh red và cạnh thường khác nhau thế nào
    # Hướng "lạ": độ phổ biến thấp là lạ, nên lấy âm
    feats = {"new_pair": v.new_pair, "new_dst_user": v.new_dst_user, "ntlm_ok": v.ntlm_ok, "dst_pop (thấp = lạ)": -v.dst_pop,
             "src_pop (thấp = lạ)": -v.src_pop, "src_new24 (cao = lạ)": v.src_new24}
    if "dst_pop_full" in v:
        feats["dst_pop toàn bộ LANL (thấp = lạ)"] = -v.dst_pop_full
    y = v.red.to_numpy()
    rows = []
    for name, x in feats.items():
        x = x.astype(float).to_numpy()
        rows.append({"feature": name, "trung vị cạnh red": float(np.median(x[y])), "trung vị cạnh thường": float(np.median(x[~y])),
                     "ROC-AUC theo cạnh": round(auc(y, x), 3), "PR-AUC theo cạnh": round(ap(y, x), 4)})
    t1 = pd.DataFrame(rows)

    # 2) Điểm cạnh đơn giản, không học từ nhãn: cạnh mới, máy đích ít người vào, máy nguồn có nhiều user mới gần đây
    def rank01(x):
        return pd.Series(x).rank(pct=True).to_numpy()
    v["edge_score"] = (rank01(v.new_pair.astype(float)) + rank01(-v.dst_pop) + rank01(v.src_new24)) / 3
    v["edge_score_nosrc"] = (rank01(v.new_pair.astype(float)) + rank01(-v.dst_pop)) / 2
    w = v.groupby(["user", "win"]).agg(edge=("edge_score", "max"), edge_nosrc=("edge_score_nosrc", "max")).reset_index()

    s = load_df("scores")
    s = s[s.split == "val"][["user", "win", "label", "score_combined", "n_events"]].copy()
    s["user"] = s.user.astype(str)
    s = s.merge(w, on=["user", "win"], how="left").fillna({"edge": 0, "edge_nosrc": 0})
    ys = s.label.to_numpy() > 0
    s["kết hợp"] = (s.score_combined.rank(pct=True) + s.edge.rank(pct=True)) / 2
    s["kết hợp (không src_new24)"] = (s.score_combined.rank(pct=True) + s.edge_nosrc.rank(pct=True)) / 2
    rows = []
    for name, col in (("Mô hình hiện tại", "score_combined"), ("Chỉ n_events", "n_events"), ("Điểm cạnh", "edge"), ("Điểm cạnh, không src_new24", "edge_nosrc"),
                      ("Mô hình + điểm cạnh", "kết hợp"), ("Mô hình + điểm cạnh, không src_new24", "kết hợp (không src_new24)")):
        rows.append({"cách": name, "PR-AUC cửa sổ": round(ap(ys, s[col]), 4), "ROC-AUC": round(auc(ys, s[col]), 4)})
    t2 = pd.DataFrame(rows)

    # 3) Máy nguồn của cạnh red: kiểm tra mức phụ thuộc vào một máy
    t3 = v[v.red].s.value_counts().rename_axis("máy nguồn").reset_index(name="cạnh red")

    def md(df):
        c = list(df.columns)
        return "\n".join(["| " + " | ".join(c) + " |", "|" + "---|" * len(c)] + ["| " + " | ".join(str(x) for x in r) + " |" for r in df.itertuples(index=False)])

    text = ["# Chẩn đoán theo cặp máy (tự sinh bởi edge_diag.py)", "", f"Chỉ validation (ngày {VAL[0]}-{VAL[1]}). Không train, không nhìn test.", "",
            f"Cạnh: {len(v):,}, cạnh red: {int(y.sum())}, cửa sổ: {len(s):,}, cửa sổ red: {int(ys.sum())}.", "",
            "## 1. Từng feature theo cạnh", md(t1), "", "## 2. Điểm của giờ = cạnh lạ nhất", md(t2), "",
            "## 3. Máy nguồn của cạnh red", md(t3)]
    (REPORTS / "edge_diag.md").write_text("\n".join(text), encoding="utf-8")
    print("\n".join(text))


if __name__ == "__main__":
    main()
