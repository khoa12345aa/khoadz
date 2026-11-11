"""Bước 2 của LANL theo user-ngày trên toàn bộ dữ liệu: độ mới lạ tuần tự theo ngày, mô hình, đánh giá.

Học từ bản trên GitHub (features.py, lanl_rarity.py, run_pipeline.py); code viết lại. Không học từ nhãn.
Feature mới lạ (chỉ dùng các ngày TRƯỚC):
  rare_dst_max, n_rare_dst, rare_src_max, n_rare_src   độ hiếm có suy giảm (bán rã 7 ngày) của cặp user-máy, như rarity.py
  n_new_dst, n_new_src, n_new_edge, n_new_edge_ntlm      máy / cặp máy lần đầu với user (cặp mới có NTLM thành công)
  src_max_fanin, rare_src_fanin                          số tài khoản dùng máy nguồn trong ngày (lớn nhất; lớn nhất trong các máy lạ với user)
  pivot_max                                              điểm máy bàn đạp lớn nhất của các máy mà user nằm trong danh sách (lanl_pivot.py)
cộng độ lệch so với chính user (30 ngày trước).

Tiêu chí chốt trước khi chạy:
  - Ngày 0-1 làm lịch sử, train 2-7, validation 8-19, test 20-29 (đã xem nhiều lần).
  - Ứng viên: ECOD, IF, IF trên nhóm di chuyển ngang, ECOD + IF di chuyển ngang. Chọn theo PR-AUC validation.
  - So với mô hình hiện tại (theo giờ, lấy max trong ngày) trên cùng các user của mẫu: chỉ coi là tốt hơn khi
    bootstrap theo user trên validation cho CI 95% > 0.
Lần 2 (thêm sau khi thấy test kém, giống bản trên GitHub): CÁCH LY. Lượt 1 chấm không cách ly; user-ngày có điểm
>= phân vị 99,5% của train bị đánh dấu và không được cộng vào lịch sử (độ hiếm, cặp mới) ở lượt 2. Không dùng nhãn.
Chọn giữa mọi ứng viên của cả hai lượt theo PR-AUC validation.

  python src/lanl_userday_model.py      (cần lanl_full_userday.py và lanl_pivot.py trước)
  -> data/processed/lanl_userday_scores.parquet, reports/lanl_userday.md
"""
from __future__ import annotations

import glob
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score as ap, roc_auc_score as auc

from cert_eval import ECDF, boot, md, self_deviation
from common import PROC, REPORTS, load_df
from models import ECODModel

HALF_LIFE_DAYS = 7.0
TRAIN, VAL, TEST = (2, 7), (8, 19), (20, 29)
ALERT_Q = 0.995
BUDGETS = (10, 25)
COUNTS = ["n_events", "n_fail", "n_src", "n_dst", "n_dst_user", "n_active_hours", "n_rare_dst", "n_rare_src", "n_new_dst", "n_new_src",
          "n_new_edge", "n_new_edge_ntlm", "src_max_fanin", "rare_src_fanin"]
RATIOS = ["fail_ratio", "remote_ratio", "ntlm_ratio", "kerberos_ratio", "lt_network_ratio", "lt_interactive_ratio", "lt_remoteinteractive_ratio",
          "lt_batch_ratio", "lt_service_ratio", "lt_unlock_ratio", "offhours_ratio", "hour_entropy", "first_hour", "last_hour"]
RARE = ["rare_dst_max", "rare_src_max", "pivot_max"]
ZCOLS = ["n_events", "n_fail", "n_src", "n_dst", "n_dst_user", "n_active_hours", "n_rare_dst", "n_rare_src", "n_new_edge"]
LATERAL = ["n_dst", "n_src", "n_rare_dst", "n_rare_src", "n_new_dst", "n_new_src", "n_new_edge", "n_new_edge_ntlm", "src_max_fanin",
           "rare_src_fanin", "ntlm_ratio", "remote_ratio", "rare_dst_max", "rare_src_max", "pivot_max", "z_n_dst", "z_n_rare_dst", "z_n_rare_src", "z_n_new_edge"]


def decayed_prior(keys: pd.DataFrame, n: np.ndarray, skip: np.ndarray | None = None) -> np.ndarray:
    """Số đếm giảm dần của từng cặp ngay trước mỗi ngày. keys (cặp, day) đã xếp theo cặp rồi ngày.
    skip: ngày bị cách ly vẫn được chấm nhưng không cộng vào số đếm."""
    skip = np.zeros(len(n), dtype=bool) if skip is None else skip
    k = keys.iloc[:, 0].to_numpy()
    day = keys.day.to_numpy()
    out, c, pk, pd_ = np.zeros(len(k)), 0.0, None, 0
    decay = 0.5 ** (1 / HALF_LIFE_DAYS)
    for i in range(len(k)):
        if k[i] != pk:
            c = 0.0
        else:
            c *= decay ** (day[i] - pd_)
        out[i] = c
        if not skip[i]:
            c += n[i]
        pk, pd_ = k[i], day[i]
    return out


def flagged_mask(df: pd.DataFrame, fl: set) -> np.ndarray:
    if not fl:
        return np.zeros(len(df), dtype=bool)
    return pd.MultiIndex.from_frame(df[["user", "day"]]).isin(pd.MultiIndex.from_tuples(list(fl), names=["user", "day"]))


def seen_before(df: pd.DataFrame, key: list[str], skip: np.ndarray) -> np.ndarray:
    """Số lần (không bị cách ly) đã thấy khoá này trước dòng hiện tại. df đã xếp theo khoá rồi ngày."""
    ok = (~skip).astype(int)
    return (pd.Series(ok, index=df.index).groupby([df[c] for c in key]).cumsum() - ok).to_numpy()


def side(e: pd.DataFrame, host: str, fl: set) -> pd.DataFrame:
    g = e.groupby(["user", host, "day"], sort=False).n.sum().reset_index()
    g["pair"] = g.user + "|" + g[host]
    g = g.sort_values(["pair", "day"], kind="mergesort").reset_index(drop=True)
    sk = flagged_mask(g, fl)
    g["prior"] = decayed_prior(g[["pair", "day"]], g.n.to_numpy(float), sk)
    g["first"] = seen_before(g, ["pair"], sk) == 0
    g["rare"], g["seldom"] = 1 / (1 + g.prior), g.prior < 1
    s = host[0]
    return g.groupby(["user", "day"]).agg(**{f"rare_{s}_max": ("rare", "max"), f"n_rare_{s}": ("seldom", "sum"), f"n_new_{s}": ("first", "sum")})


def novelty(e: pd.DataFrame, fl: set) -> pd.DataFrame:
    d = side(e, "dst", fl).rename(columns={"rare_d_max": "rare_dst_max", "n_rare_d": "n_rare_dst", "n_new_d": "n_new_dst"})
    s = side(e, "src", fl).rename(columns={"rare_s_max": "rare_src_max", "n_rare_s": "n_rare_src", "n_new_s": "n_new_src"})
    e = e.sort_values(["user", "src", "dst", "day"], kind="mergesort").reset_index(drop=True)
    first = seen_before(e, ["user", "src", "dst"], flagged_mask(e, fl)) == 0
    ed = e.assign(new=first, new_ntlm=first & (e.n_ntlm_ok > 0)).groupby(["user", "day"]).agg(n_new_edge=("new", "sum"), n_new_edge_ntlm=("new_ntlm", "sum"))
    fan = e.groupby(["src", "day"]).user.nunique().rename("fanin")
    us = e[["user", "src", "day"]].drop_duplicates().join(fan, on=["src", "day"])
    sp = side_prior_src(e, fl)
    us = us.merge(sp, on=["user", "src", "day"], how="left")
    fo = us.groupby(["user", "day"]).agg(src_max_fanin=("fanin", "max"))
    fo["rare_src_fanin"] = us[us.prior < 1].groupby(["user", "day"]).fanin.max()
    return d.join(s, how="outer").join(ed, how="outer").join(fo, how="outer").fillna(0)


def side_prior_src(e: pd.DataFrame, fl: set) -> pd.DataFrame:
    g = e.groupby(["user", "src", "day"], sort=False).n.sum().reset_index()
    g["pair"] = g.user + "|" + g.src
    g = g.sort_values(["pair", "day"], kind="mergesort").reset_index(drop=True)
    g["prior"] = decayed_prior(g[["pair", "day"]], g.n.to_numpy(float), flagged_mask(g, fl))
    return g[["user", "src", "day", "prior"]]


def pivot_feature() -> pd.DataFrame:
    h = pd.read_parquet(PROC / "pivot_hosts.parquet", columns=["day", "host_score", "scope"])
    h = h[h.scope.map(len) > 0].explode("scope").rename(columns={"scope": "user"})
    return h.groupby(["user", "day"]).host_score.max().rename("pivot_max")


def caught(d: pd.DataFrame, col: str, k: int) -> str:
    r = d.groupby("day")[col].rank(ascending=False, method="first")
    hit = d[(r <= k) & d.red]
    return f"{hit.user.nunique()}/{d[d.red].user.nunique()}"


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    D = PROC / "lanl_full_daily"
    f = pd.concat([pd.read_parquet(p) for p in sorted(glob.glob(str(D / "base_d*.parquet")))], ignore_index=True)
    e = pd.concat([pd.read_parquet(p) for p in sorted(glob.glob(str(D / "edge_d*.parquet")))], ignore_index=True)
    e = e[(e.src != "?") & (e.dst != "?")]
    print(f"{len(f):,} user-ngày, {f.user.nunique():,} user, {len(e):,} cạnh", flush=True)
    base, piv = f, pivot_feature()
    red = load_df("redteam_subset").assign(user=lambda x: x.user.astype(str), day=lambda x: x.time // 86400)
    redset = pd.MultiIndex.from_frame(red[["user", "day"]].drop_duplicates())
    f1, sc1 = build_and_score(base, e, piv, redset, set())
    best1 = max(sc1, key=lambda c: ap(f1.loc[f1.split == "val", "red"], f1.loc[f1.split == "val", c]))
    tr1 = (f1.split == "train").to_numpy()
    thr1 = np.quantile(f1.loc[tr1, best1], ALERT_Q)
    fl = set(zip(f1.loc[f1[best1] >= thr1, "user"], f1.loc[f1[best1] >= thr1, "day"]))
    print(f"lượt 1 chọn {best1}; cách ly {len(fl):,} user-ngày", flush=True)
    f2, sc2 = build_and_score(base, e, piv, redset, fl)
    f = f1.copy()
    for c in sc1:
        f[f"{c} (không cách ly)"] = f1[c].to_numpy()
    for c in sc2:
        f[f"{c} (cách ly)"] = f2[c].to_numpy()
    cands = [f"{c} (không cách ly)" for c in sc1] + [f"{c} (cách ly)" for c in sc2]
    main_rest(f, cands, len(fl))


def build_and_score(base, e, piv, redset, fl):
    f = base.copy()
    nov = novelty(e, fl)
    f = f.join(nov, on=["user", "day"]).join(piv, on=["user", "day"])
    f[COUNTS + RARE] = f[COUNTS + RARE].fillna(0)
    f[COUNTS] = np.log1p(f[COUNTS])
    f = f.rename(columns={"day": "dnum"}).assign(day=lambda x: pd.to_datetime(x.dnum, unit="D"))
    f = self_deviation(f, ZCOLS)
    zc = [c for c in f.columns if c.startswith("z_")]
    f[zc] = f[zc].clip(-10, 10)
    f = f.drop(columns="day").rename(columns={"dnum": "day"})
    f = f.sort_values(["user", "day"]).reset_index(drop=True)
    f["red"] = pd.MultiIndex.from_frame(f[["user", "day"]]).isin(redset)
    f["split"] = np.select([f.day.between(*TRAIN), f.day.between(*VAL), f.day.between(*TEST)], ["train", "val", "test"], "warmup")
    f = f[f.split != "warmup"].reset_index(drop=True)
    feats_all = COUNTS + RATIOS + RARE + zc
    tr = (f.split == "train").to_numpy()

    def fit_score(cols, kind):
        X = f[cols].to_numpy(float)
        mu, sd = X[tr].mean(0), X[tr].std(0) + 1e-9
        Z = (X - mu) / sd
        if kind == "ECOD":
            s = ECODModel().fit(Z[tr]).score(Z)
        else:
            parts = []
            for seed in (42, 7, 2024):
                r = -IsolationForest(n_estimators=200, max_samples=256, random_state=seed, n_jobs=-1).fit(Z[tr]).score_samples(Z)
                parts.append(ECDF(r[tr])(r))
            s = np.mean(parts, axis=0)
        return ECDF(s[tr])(s)

    sc = {"ECOD": fit_score(feats_all, "ECOD"), "IF": fit_score(feats_all, "IF"), "IF di chuyển ngang": fit_score(LATERAL, "IF")}
    both = (sc["ECOD"] + sc["IF di chuyển ngang"]) / 2
    sc["ECOD + IF di chuyển ngang"] = ECDF(both[tr])(both)
    for k, s in sc.items():
        f[k] = s
    return f, list(sc)


def main_rest(f, cands, n_quar):
    tr = (f.split == "train").to_numpy()
    f["n_events thô"] = f.n_events
    v, t = f[f.split == "val"], f[f.split == "test"]
    sel = pd.DataFrame([{"ứng viên": c, "PR-AUC validation": round(ap(v.red, v[c]), 4), "ROC-AUC validation": round(auc(v.red, v[c]), 4)}
                        for c in cands + ["n_events thô"]])
    best = max(cands, key=lambda c: ap(v.red, v[c]))
    f["score"] = f[best]
    f[["user", "day", "split", "red", "score"]].to_parquet(PROC / "lanl_userday_scores.parquet", index=False)

    thr = np.quantile(f.loc[tr, "score"], ALERT_Q)
    rows = []
    for name, d in (("validation", v.assign(score=v[best])), ("test (đã xem)", t.assign(score=t[best]))):
        days = d.day.nunique()
        a = d[d.score >= thr]
        row = {"tập": name, "user-ngày (red)": f"{len(d):,} ({int(d.red.sum())})", "PR-AUC": round(ap(d.red, d.score), 4),
               "lift": f"{ap(d.red, d.score) / d.red.mean():.0f}x", "ROC-AUC": round(auc(d.red, d.score), 4),
               "PR-AUC n_events": round(ap(d.red, d.n_events), 4), "alert/ngày": round(len(a) / days, 1),
               "tài khoản bắt ở ngưỡng": f"{a[a.red].user.nunique()}/{d[d.red].user.nunique()}"}
        for k in BUDGETS:
            row[f"top {k}/ngày: tài khoản"] = caught(d, "score", k)
        rows.append(row)

    # So với mô hình hiện tại (theo giờ, max trong ngày) trên cùng user của mẫu
    s = load_df("scores")[["user", "day", "split", "anomaly_score"]].assign(user=lambda x: x.user.astype(str))
    cur = s[s.split.isin(["val", "test"])].groupby(["user", "day"]).anomaly_score.max().rename("current").reset_index()
    cmp_rows = []
    for name, d in (("validation", v), ("test (đã xem)", t)):
        m = d[["user", "day", "red", best]].merge(cur, on=["user", "day"])
        m = m.rename(columns={best: "new"}).assign(label=m.red.astype(int))
        dpr, lo, hi = boot(m, "new", "current")
        cmp_rows.append({"tập": name, "user-ngày chung (red)": f"{len(m):,} ({int(m.red.sum())})", "PR-AUC mới": round(ap(m.red, m.new), 4),
                         "PR-AUC hiện tại": round(ap(m.red, m.current), 4), "chênh": dpr, "CI 2,5%": lo, "CI 97,5%": hi})
    vbetter = cmp_rows[0]["CI 2,5%"] > 0

    # Ghép với hàng đợi máy bàn đạp (5 máy/ngày)
    h = pd.read_parquet(PROC / "pivot_hosts.parquet")
    comb = []
    for name, (a_, b_) in (("validation", VAL), ("test (đã xem)", TEST)):
        d = f[f.day.between(a_, b_)]
        truth = set(zip(d[d.red].user, d[d.red].day))
        top = h[h.day.between(a_, b_)].sort_values("host_score", ascending=False, kind="stable").groupby("day").head(5)
        listed = {(u, dd) for lst, dd in zip(top.scope, top.day) for u in lst}
        r = d.groupby("day").score.rank(ascending=False, method="first")
        uq = set(zip(d[r <= 20].user, d[r <= 20].day))
        both_ = (listed | uq) & truth
        comb.append({"tập": name, "20 user-ngày + 5 máy mỗi ngày: tài khoản": f"{len({u for u, _ in both_})}/{len({u for u, _ in truth})}",
                     "user-ngày": f"{len(both_)}/{len(truth)}", "mục/ngày": round(len(listed | uq) / (b_ - a_ + 1), 1)})

    text = ["# LANL theo user-ngày trên toàn bộ dữ liệu (tự sinh bởi lanl_userday_model.py)", "",
            "Học từ bản trên GitHub, code viết lại. Tiêu chí chốt trước: xem docstring. Test (ngày 20-29) đã từng xem nhiều lần.", "",
            f"## Chọn trên validation (lượt 2 cách ly {n_quar:,} user-ngày)", md(sel), "", f"Chọn: **{best}**", "", "## Kết quả trên toàn bộ dữ liệu", md(pd.DataFrame(rows)), "",
            "Tham chiếu bản trên GitHub (cùng đơn vị user-ngày, toàn bộ dữ liệu): validation PR-AUC 0,170, test 0,087; 4/26 tài khoản ở 25 cảnh báo/ngày.", "",
            "## So với mô hình hiện tại trên cùng user của mẫu", md(pd.DataFrame(cmp_rows)), "",
            f"Theo tiêu chí: {'tốt hơn mô hình hiện tại' if vbetter else 'không chứng minh được tốt hơn mô hình hiện tại'} (CI trên validation).", "",
            "## Ghép với hàng đợi máy bàn đạp", md(pd.DataFrame(comb)), "",
            "Tham chiếu bản trên GitHub: 20 tài khoản + 5 máy mỗi ngày bắt 13/26 tài khoản ở test.", "",
            "## Mọi ứng viên trên test (chỉ tham khảo, không dùng để chọn)",
            md(pd.DataFrame([{"ứng viên": c, "PR-AUC test": round(ap(t.red, t[c]), 4), "top 25/ngày: tài khoản": caught(t, c, 25)} for c in cands + ["n_events thô"]]))]
    (REPORTS / "lanl_userday.md").write_text("\n".join(text), encoding="utf-8")
    print("\n".join(text))


if __name__ == "__main__":
    main()
