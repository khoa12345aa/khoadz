"""Tầng điểm rủi ro theo thực thể -> incident cho LANL (học từ soc/risk/risk.py của bản trên GitHub; code viết lại).

Mỗi phát hiện cộng điểm vào user nó trỏ tới; rủi ro giảm dần theo ngày:
    R_u(ngày) = R_u(ngày trước) × decay + Σ điểm phát hiện của u trong ngày
  ML    = ml_weight × (score - ml_floor) / (1 - ml_floor) khi score >= ml_floor (score = lanl_userday_v2.py)
  Rule  = trọng số theo mức (low 10, medium 20, high 40) × hệ số độ ồn: rule bắn nhiều ở train bị giảm điểm
          hệ số = clip(sqrt(1 / max(số lần/ngày ở train, 1/16)), 0.2, 4)
Rule theo user-ngày trên toàn bộ dữ liệu (cùng ý với platform/rules):
  Multiple Login Failures (medium)            n_fail >= 10
  Successful Login After Multiple Failures (high)  n_fail >= 5, tỉ lệ thất bại >= 20%, có thành công
  NTLM Network Logon (medium)                 NTLM > 50%, network logon > 50%, >= 3 sự kiện
  Off-Hours Activity (low)                    > 50% sự kiện ngoài giờ
Hàng đợi mỗi ngày: 25 user rủi ro cao nhất + 5 máy bàn đạp (lanl_pivot.py). Biến thể "theo dõi": máy đã vào hàng đợi
trong 7 ngày trước mà hôm nay xuất hiện lại (<= 50 tài khoản) cũng được đưa ra, kèm mọi tài khoản dùng máy đó.
Biến thể theo dõi được bản trên GitHub thiết kế sau khi chẩn đoán test, nên số test của nó kém khách quan.

Tiêu chí chốt trước: chọn (decay, ml_weight, ml_floor, có/không rule) theo số tài khoản red team bắt được trên
validation với 25 user/ngày (hoà thì xét user-ngày). Test đã xem nhiều lần.

  python src/risk_incidents.py      -> reports/risk_incidents.md, reports/incidents.json (cho web)
"""
from __future__ import annotations

import glob
import itertools
import json
import sys

import numpy as np
import pandas as pd

from cert_eval import md
from common import PROC, REPORTS, load_df

TRAIN, VAL, TEST = (2, 7), (8, 19), (20, 29)
USER_BUDGET, HOST_BUDGET, WATCH_DAYS, SCOPE_MAX = 25, 5, 7, 50
GRID = {"decay": [0.5, 0.7, 0.85], "ml_weight": [20, 40, 80, 160], "ml_floor": [0.95, 0.99], "rules": [False, True]}
LEVEL_W = {"low": 10, "medium": 20, "high": 40}
RULES = {"Multiple Login Failures": "medium", "Successful Login After Multiple Failures": "high", "NTLM Network Logon": "medium",
         "Off-Hours Activity": "low"}


def rule_hits(b: pd.DataFrame) -> pd.DataFrame:
    raw_fail = b.n_fail / b.n_events.clip(lower=1)
    hits = {"Multiple Login Failures": b.n_fail >= 10,
            "Successful Login After Multiple Failures": (b.n_fail >= 5) & (raw_fail >= 0.2) & (b.n_events > b.n_fail),
            "NTLM Network Logon": (b.ntlm_ratio > 0.5) & (b.lt_network_ratio > 0.5) & (b.n_events >= 3),
            "Off-Hours Activity": b.offhours_ratio > 0.5}
    rows = [b.loc[m, ["user", "day"]].assign(rule=name) for name, m in hits.items()]
    return pd.concat(rows, ignore_index=True)


def rule_points(hits: pd.DataFrame) -> pd.DataFrame:
    tr = hits[hits.day.between(*TRAIN)]
    rate = tr.groupby("rule").size() / (TRAIN[1] - TRAIN[0] + 1)
    fid = np.clip(np.sqrt(1 / np.maximum(rate.reindex(list(RULES)).fillna(0), 1 / 16)), 0.2, 4.0)
    hits = hits.assign(pts=hits.rule.map(lambda r: LEVEL_W[RULES[r]]) * hits.rule.map(fid))
    return hits.groupby(["user", "day"]).agg(rule_pts=("pts", "sum"), rules=("rule", lambda x: sorted(set(x)))).reset_index()


def risk(s: pd.DataFrame, rp: pd.DataFrame, decay, w, floor, use_rules) -> pd.DataFrame:
    d = s.merge(rp, on=["user", "day"], how="outer") if use_rules else s.copy()
    d["ml_pts"] = np.where(d.score.fillna(0) >= floor, w * (d.score.fillna(0) - floor) / (1 - floor), 0.0)
    d["pts"] = d.ml_pts + (d.rule_pts.fillna(0) if use_rules else 0)
    d = d[d.pts > 0]
    m = d.pivot_table(index="user", columns="day", values="pts", aggfunc="sum", fill_value=0.0)
    m = m.reindex(columns=range(TRAIN[0], TEST[1] + 1), fill_value=0.0)
    r, acc = np.zeros(m.shape), np.zeros(len(m))
    for j in range(m.shape[1]):  # R(ngày) = R(ngày trước) × decay + điểm hôm nay
        acc = acc * decay + m.iloc[:, j].to_numpy()
        r[:, j] = acc
    out = pd.DataFrame(r, index=m.index, columns=m.columns).stack().rename("risk").reset_index()
    return out[out.risk > 0]


def host_queue(h: pd.DataFrame, us: pd.DataFrame, watch: bool) -> pd.DataFrame:
    top = h[h.k > 0].sort_values("host_score", ascending=False, kind="stable").groupby("day").head(HOST_BUDGET).assign(watch=False)
    top = top[["src", "day", "scope", "watch", "host_score", "n_users", "k"]]
    if not watch:
        return top
    flagged = top.groupby("src").day.agg(list)
    small = h[h.n_users <= SCOPE_MAX]
    keep = [any(d - WATCH_DAYS <= fd < d for fd in flagged.get(x, [])) for x, d in zip(small.src, small.day)]
    w = small[keep].merge(top[["src", "day"]], how="left", indicator=True)
    w = w[w._merge == "left_only"].drop(columns="_merge")
    allu = us.groupby(["src", "day"]).user.agg(lambda x: sorted(set(x))).rename("all_users")
    w = w.join(allu, on=["src", "day"])
    w = w.assign(scope=w.all_users, watch=True)[["src", "day", "scope", "watch", "host_score", "n_users", "k"]]
    return pd.concat([top, w], ignore_index=True)


def evaluate(rk: pd.DataFrame, hq: pd.DataFrame | None, truth: set, a: int, b: int) -> dict:
    r = rk[rk.day.between(a, b)].copy()
    r["rank"] = r.groupby("day").risk.rank(ascending=False, method="first")
    top = r[r["rank"] <= USER_BUDGET]
    listed = set(zip(top.user, top.day))
    n_inc = len(top)
    if hq is not None:
        q = hq[hq.day.between(a, b)]
        listed |= {(u, d) for lst, d in zip(q.scope, q.day) for u in lst}
        n_inc += len(q)
    t = {x for x in truth if a <= x[1] <= b}
    hit = listed & t
    return {"tài khoản": len({u for u, _ in hit}), "tổng tài khoản": len({u for u, _ in t}), "user-ngày": len(hit), "tổng user-ngày": len(t),
            "incident/ngày": round(n_inc / (b - a + 1), 1), "tài khoản phải xem/ngày": round(len(listed) / (b - a + 1), 1)}


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    s = pd.read_parquet(PROC / "lanl_userday_v2.parquet")[["user", "day", "score"]]
    base = pd.concat([pd.read_parquet(p) for p in sorted(glob.glob(str(PROC / "lanl_full_daily" / "base_d*.parquet")))], ignore_index=True)
    base = base[base.day >= TRAIN[0]]
    rp = rule_points(rule_hits(base))
    h = pd.read_parquet(PROC / "pivot_hosts.parquet")
    h = h[h.day <= TEST[1]]
    us = pd.read_parquet(PROC / "full_user_src_day.parquet")
    us = us[us.day <= TEST[1]]
    red = load_df("redteam_subset").assign(user=lambda x: x.user.astype(str), day=lambda x: x.time // 86400)
    truth = set(zip(red.user, red.day))

    grid = []
    for decay, w, floor, use_rules in itertools.product(*GRID.values()):
        rk = risk(s, rp, decay, w, floor, use_rules)
        ev = evaluate(rk, None, truth, *VAL)
        grid.append({"decay": decay, "ml_weight": w, "ml_floor": floor, "rule": use_rules, "val tài khoản": ev["tài khoản"], "val user-ngày": ev["user-ngày"]})
        print(grid[-1], flush=True)
    g = pd.DataFrame(grid).sort_values(["val tài khoản", "val user-ngày"], ascending=False)
    best = g.iloc[0]
    rk = risk(s, rp, best.decay, best.ml_weight, best.ml_floor, bool(best.rule))
    rk_ml = risk(s, rp, best.decay, best.ml_weight, best.ml_floor, False)
    rk_rule = risk(s.assign(score=0.0), rp, best.decay, best.ml_weight, best.ml_floor, True)
    hq, hqw = host_queue(h, us, False), host_queue(h, us, True)
    rows = []
    for name, r_, q in (("chỉ rule", rk_rule, None), ("chỉ ML", rk_ml, None), ("rủi ro đã chọn", rk, None),
                        ("rủi ro + 5 máy bàn đạp", rk, hq), ("rủi ro + 5 máy + theo dõi 7 ngày (thiết kế sau test, bản GitHub)", rk, hqw)):
        for sp, (a, b) in (("validation", VAL), ("test (đã xem)", TEST)):
            ev = evaluate(r_, q, truth, a, b)
            rows.append({"cách": name, "tập": sp, "tài khoản bắt": f"{ev['tài khoản']}/{ev['tổng tài khoản']}",
                         "user-ngày bắt": f"{ev['user-ngày']}/{ev['tổng user-ngày']}", "incident/ngày": ev["incident/ngày"],
                         "tài khoản phải xem/ngày": ev["tài khoản phải xem/ngày"]})
    res = pd.DataFrame(rows)

    # Xuất incident cho web: ngày 8-29, không có nhãn
    r = rk[rk.day.between(VAL[0], TEST[1])].copy()
    r["rank"] = r.groupby("day").risk.rank(ascending=False, method="first")
    r = r[r["rank"] <= USER_BUDGET].merge(rp, on=["user", "day"], how="left").merge(s, on=["user", "day"], how="left")
    items = [{"kind": "user", "day": int(x.day), "entity": x.user, "risk": round(float(x.risk), 1), "rank": int(x["rank"]),
              "ml_score": None if pd.isna(x.score) else round(float(x.score), 4),
              "rules": x.rules if isinstance(x.rules, list) else []} for _, x in r.iterrows()]
    q = hqw[hqw.day.between(VAL[0], TEST[1])]
    items += [{"kind": "host", "day": int(x.day), "entity": x.src, "host_score": round(float(x.host_score), 4), "watch": bool(x.watch),
               "n_users": int(x.n_users), "rare_ntlm_users": int(x.k), "accounts": list(x.scope)} for _, x in q.iterrows()]
    (REPORTS / "incidents.json").write_text(json.dumps({"user_budget": USER_BUDGET, "host_budget": HOST_BUDGET, "watch_days": WATCH_DAYS,
                                                        "params": {k: (bool(v) if k == "rule" else float(v)) for k, v in best[["decay", "ml_weight", "ml_floor", "rule"]].items()},
                                                        "items": items}, indent=1), encoding="utf-8")
    text = ["# Điểm rủi ro theo thực thể -> incident (tự sinh bởi risk_incidents.py)", "",
            "Học từ bản trên GitHub, code viết lại. Tham số chọn trên validation (25 user/ngày). Test đã xem nhiều lần.", "",
            f"Chọn: decay {best.decay}, ml_weight {best.ml_weight}, ml_floor {best.ml_floor}, rule {'có' if best.rule else 'không'}.", "",
            "## Kết quả", md(res), "", "Tham chiếu bản trên GitHub (test): 25 incident/ngày bắt 13/26 tài khoản; thêm theo dõi máy 7 ngày: 26/26 với khoảng 39 incident/ngày.", "",
            "## 10 cấu hình tốt nhất trên validation", md(g.head(10))]
    (REPORTS / "risk_incidents.md").write_text("\n".join(text), encoding="utf-8")
    print("\n".join(text))


if __name__ == "__main__":
    main()
