"""Phát hiện máy bàn đạp trên TOÀN BỘ LANL (không lấy mẫu): một máy nguồn bỗng có nhiều tài khoản
đăng nhập NTLM mà với chính họ máy đó là lạ.

Không dùng nhãn.
  - Số đếm của cặp (user, máy nguồn): số sự kiện các ngày trước, giảm một nửa sau mỗi 7 ngày (như rarity.py).
    Máy là "lạ" với user nếu số đếm trước ngày đó < 1.
  - Theo (máy nguồn, ngày): n_users = số tài khoản dùng máy làm nguồn; k = số tài khoản thấy máy lạ và có NTLM thành công.
  - Điểm bất ngờ = -log P(X >= k), X ~ Poisson(tỉ lệ toàn mạng trong ngày × n_users). Chuẩn hoá theo toàn mạng
    để máy bàn đạp không "học" rằng mình vốn toàn người lạ.
  - host_score = phân vị của điểm so với máy-ngày của train (ngày 2-7).

Cấu hình chốt trước khi chạy: xem K = 5 máy/ngày, danh sách điều tra = tài khoản lạ + NTLM trên máy đó.
K = 3 và 10 chỉ để xem độ nhạy. Cả ý tưởng này lẫn lần đo này đều có sau khi đã chẩn đoán test,
nên số test kém khách quan hơn số validation.

  python src/lanl_pivot.py      (cần chạy lanl_full_hosts.py trước)
  -> data/processed/pivot_hosts.parquet, reports/pivot.md
"""
from __future__ import annotations

import json
import sys

import numpy as np
import pandas as pd
from scipy.stats import poisson

from common import PROC, REPORTS, load_df

HALF_LIFE_DAYS, RARE_BELOW = 7.0, 1.0
TRAIN, SPLITS = (2, 7), {"val": (8, 19), "test": (20, 29), "30-44": (30, 44), "45-57": (45, 57)}
K_MAIN, K_ALL = 5, (3, 5, 10)


def prior_counts(us: pd.DataFrame) -> np.ndarray:
    """Số đếm giảm dần của cặp (user, src) ngay trước mỗi ngày. us đã xếp theo (user, src, day)."""
    key = us.groupby(["user", "src"], sort=False).ngroup().to_numpy()
    day, n = us.day.to_numpy(), us.n.to_numpy(dtype=float)
    out, c, pk, pd_ = np.zeros(len(us)), 0.0, -1, 0
    decay = 0.5 ** (1 / HALF_LIFE_DAYS)
    for i in range(len(us)):
        if key[i] != pk:
            c = 0.0
        else:
            c *= decay ** (day[i] - pd_)
        out[i] = c
        c += n[i]
        pk, pd_ = key[i], day[i]
    return out


def host_days(us: pd.DataFrame) -> pd.DataFrame:
    us = us.sort_values(["user", "src", "day"], kind="mergesort").reset_index(drop=True)
    us["prior"] = prior_counts(us)
    us["rare_ntlm"] = (us.prior < RARE_BELOW) & (us.ntlm > 0)
    g = us.groupby(["src", "day"], sort=False)
    h = pd.DataFrame({"n_users": g.user.nunique(), "k": g.rare_ntlm.sum()}).reset_index()
    lists = us[us.rare_ntlm].groupby(["src", "day"], sort=False).user.agg(lambda x: sorted(set(x))).rename("scope")
    h = h.merge(lists, on=["src", "day"], how="left")
    h["scope"] = h.scope.apply(lambda x: x if isinstance(x, list) else [])
    surprise = np.zeros(len(h))
    for _, idx in h.groupby("day").indices.items():
        p = h.iloc[idx]
        rate = (p.k.sum() + 1) / (p.n_users.sum() + 10)
        surprise[idx] = -poisson.logsf(p.k.to_numpy() - 1, np.maximum(rate * p.n_users.to_numpy(), 1e-3))
    h["surprise"] = surprise
    tr = np.sort(h.loc[h.day.between(*TRAIN), "surprise"].to_numpy())
    h["host_score"] = (np.searchsorted(tr, h.surprise, "left") + np.searchsorted(tr, h.surprise, "right")) / (2 * len(tr))
    return h


def md(df):
    c = list(df.columns)
    return "\n".join(["| " + " | ".join(c) + " |", "|" + "---|" * len(c)] + ["| " + " | ".join(str(x) for x in r) + " |" for r in df.itertuples(index=False)])


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    us = pd.read_parquet(PROC / "full_user_src_day.parquet")
    h = host_days(us)
    h.to_parquet(PROC / "pivot_hosts.parquet", index=False)
    # Hàng đợi máy cho web: K_MAIN máy điểm cao nhất mỗi ngày từ ngày 8 (không chứa nhãn)
    web = h[h.day >= 8].sort_values("host_score", ascending=False, kind="stable").groupby("day").head(K_MAIN).sort_values(["day", "host_score"], ascending=[True, False])
    web = [{"day": int(r.day), "host": r.src, "n_users": int(r.n_users), "rare_ntlm_users": int(r.k), "host_score": round(float(r.host_score), 6),
            "surprise": round(float(r.surprise), 2), "accounts": list(r.scope)} for r in web.itertuples(index=False)]
    (REPORTS / "pivot_hosts.json").write_text(json.dumps({"k_per_day": K_MAIN, "items": web}, indent=1), encoding="utf-8")
    red = load_df("redteam_subset").assign(user=lambda x: x.user.astype(str), day=lambda x: x.time // 86400)
    truth = set(zip(red.user, red.day))
    red_src = set(red.src_comp.astype(str))

    # Hàng đợi Priority theo user-ngày của mô hình hiện tại, để ghép hai hàng đợi
    s = load_df("scores")[["user", "win", "day", "split", "anomaly_score", "label"]].assign(user=lambda x: x.user.astype(str))
    sig = load_df("pair_signal")
    sig = sig[sig.src == "main"].drop(columns="src").assign(user=lambda x: x.user.astype(str))
    s = s.merge(sig, on=["user", "win"], how="left").fillna({"new_ntlm_pairs": 0})
    q = s[(s.anomaly_score >= 0.99) & (s.new_ntlm_pairs > 0)][["user", "day"]].drop_duplicates()
    queue = set(zip(q.user, q.day))

    rows, tops = [], []
    for sp, (a, b) in SPLITS.items():
        part, days = h[h.day.between(a, b)], b - a + 1
        t = {x for x in truth if a <= x[1] <= b}
        for k in K_ALL:
            top = part.sort_values("host_score", ascending=False, kind="stable").groupby("day").head(k)
            listed = {(u, d) for lst, d in zip(top.scope, top.day) for u in lst}
            row = {"tập": sp, "K máy/ngày": k, "tài khoản phải xem/ngày": round(len(listed) / days, 1),
                   "máy red team trong top": int(top.src.isin(red_src).sum())}
            if t:
                hit = listed & t
                qd = {x for x in queue if a <= x[1] <= b}
                both = (listed | qd) & t
                row.update({"user-ngày red bắt": f"{len(hit)}/{len(t)}", "tài khoản bắt": f"{len({u for u, _ in hit})}/{len({u for u, _ in t})}",
                            "ghép với Priority: user-ngày": f"{len(both)}/{len(t)}", "ghép: tài khoản": f"{len({u for u, _ in both})}/{len({u for u, _ in t})}",
                            "ghép: mục/ngày": round(len(listed | qd) / days, 1)})
            rows.append(row)
        if sp == "test":
            tops = part.nlargest(10, "host_score")[["day", "src", "n_users", "k", "host_score"]].assign(red_team_host=lambda x: x.src.isin(red_src))
    t1 = pd.DataFrame(rows)
    main_rows = t1[t1["K máy/ngày"] == K_MAIN]
    text = ["# Phát hiện máy bàn đạp trên toàn bộ LANL (tự sinh bởi lanl_pivot.py)", "",
            f"Đếm trên mọi tài khoản người, không lấy mẫu. Cấu hình chốt trước: K = {K_MAIN} máy/ngày, danh sách = tài khoản thấy máy lạ và có NTLM thành công.",
            "Ý tưởng có sau khi chẩn đoán test, nên số test kém khách quan hơn số validation.",
            "Red team của LANL chỉ đi ra từ 4 máy nguồn (C17693 chiếm 94%), nên kết quả này gần như đo một kẻ tấn công.", "",
            f"## Cấu hình chính (K = {K_MAIN})", md(main_rows), "", "## Độ nhạy theo K", md(t1), "",
            "## 10 máy-ngày điểm cao nhất trên test", md(tops)]
    (REPORTS / "pivot.md").write_text("\n".join(text), encoding="utf-8")
    print("\n".join(text))


if __name__ == "__main__":
    main()
