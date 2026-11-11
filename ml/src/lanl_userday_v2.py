"""LANL theo user-ngày, bản 2: độ hiếm kiểu bản trên GitHub + cách ly theo từng ngày khi đang chấm.

Sửa nguyên nhân test kém (lanl_rarity_diag.py): độ hiếm tuyệt đối (số đếm < 1) bị đầu độc khi kẻ tấn công quay lại
đúng cặp tài khoản - máy cũ. Học từ bản trên GitHub (lanl_rarity.py, lanl_online.py); code viết lại.
  rare_src_rel, rare_dst_rel  -log((H_u(máy) + 0.1) / (H_u + 1)): hiếm TƯƠNG ĐỐI với tổng hoạt động của user
  rare_edge                   -log((số ngày cạnh src->dst xuất hiện trong toàn mạng, suy giảm + 0.1) / (D + 0.1))
  combo                       max trên các cạnh của (rare_src_rel + rare_edge)
  n_new_src, n_new_dst, n_new_edge, n_new_edge_ntlm   lần đầu so với lịch sử (đã cách ly)
  src_max_fanin, new_src_max_fanin                    fan-in của máy nguồn (mọi máy / máy mới với user), không phụ thuộc lịch sử
  pivot_max                                           điểm máy bàn đạp (lanl_pivot.py)
Mô hình như bản GitHub: ECOD trên mọi feature + IF (300 cây, 4096 mẫu) trên nhóm di chuyển ngang, trung bình sau ECDF.
Đi tuần tự: train ngày 2-7 (ngày 0-1 làm lịch sử) rồi fit; từ ngày 8, mỗi ngày tính feature từ lịch sử, chấm,
rồi mới cập nhật lịch sử. Biến thể B: user-ngày có điểm >= 0.99 không được học vào lịch sử (không dùng nhãn).

Tiêu chí chốt trước: chọn A hoặc B theo PR-AUC validation. Đây là bản sửa SAU khi chẩn đoán test, nên số test
(ngày 20-29, đã xem nhiều lần) kém khách quan; phải tốt cả trên validation mới coi là có ích.

  python src/lanl_userday_v2.py      -> data/processed/lanl_userday_v2.parquet, reports/lanl_userday_v2.md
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
from lanl_userday_model import pivot_feature
from models import ECODModel

DECAY, ALPHA = 0.5 ** (1 / 7.0), 0.1
TRAIN_END, VAL, TEST = 7, (8, 19), (20, 29)
QUAR_THR = 0.99
BASE_COUNTS = ["n_events", "n_fail", "n_src", "n_dst", "n_dst_user", "n_active_hours"]
RATIOS = ["fail_ratio", "remote_ratio", "ntlm_ratio", "kerberos_ratio", "lt_network_ratio", "lt_interactive_ratio", "lt_remoteinteractive_ratio",
          "lt_batch_ratio", "lt_service_ratio", "lt_unlock_ratio", "offhours_ratio", "hour_entropy", "first_hour", "last_hour"]
NOV_COUNTS = ["n_rare_src", "n_rare_dst", "n_new_src", "n_new_dst", "n_new_edge", "n_new_edge_ntlm", "src_max_fanin", "new_src_max_fanin"]
NOV_RARE = ["rare_src_rel", "rare_dst_rel", "rare_edge", "combo", "pivot_max"]
LATERAL = ["n_dst", "n_src", "n_new_src", "n_new_dst", "n_new_edge", "n_new_edge_ntlm", "src_max_fanin", "new_src_max_fanin", "ntlm_ratio",
           "remote_ratio", "rare_src_rel", "rare_dst_rel", "rare_edge", "combo", "pivot_max", "z_n_dst", "z_n_src"]


class State:
    """Lịch sử suy giảm theo ngày. commit() bỏ qua user bị cách ly."""

    def __init__(self):
        self.h_src, self.h_dst, self.h_user, self.h_edge = {}, {}, {}, {}
        self.seen_edge, self.d_eff = set(), 0.0

    def features(self, us: pd.DataFrame, ud: pd.DataFrame, ed: pd.DataFrame) -> pd.DataFrame:
        hs = np.array([self.h_src.get(k, 0.0) for k in zip(us.user, us.src)])
        hu = np.array([self.h_user.get(u, 0.0) for u in us.user])
        us = us.assign(rel=-np.log((hs + ALPHA) / (hu + 1)), seldom=hs < 1, new=hs == 0)
        hd = np.array([self.h_dst.get(k, 0.0) for k in zip(ud.user, ud.dst)])
        hu2 = np.array([self.h_user.get(u, 0.0) for u in ud.user])
        ud = ud.assign(rel=-np.log((hd + ALPHA) / (hu2 + 1)), seldom=hd < 1, new=hd == 0)
        he = np.array([self.h_edge.get(k, 0.0) for k in zip(ed.src, ed.dst)])
        new_e = np.array([k not in self.seen_edge for k in zip(ed.user, ed.src, ed.dst)])
        ed = ed.assign(re=-np.log((he + ALPHA) / (self.d_eff + ALPHA)), new=new_e, new_ntlm=new_e & (ed.n_ntlm_ok.to_numpy() > 0))
        ed = ed.merge(us[["user", "src", "rel", "new"]].rename(columns={"new": "src_new"}), on=["user", "src"], how="left")
        ed["combo"] = ed.re + ed.rel.fillna(0)
        fan = ed.groupby("src").user.nunique()
        us = us.assign(fanin=us.src.map(fan).fillna(0))
        f = us.groupby("user").agg(rare_src_rel=("rel", "max"), n_rare_src=("seldom", "sum"), n_new_src=("new", "sum"), src_max_fanin=("fanin", "max"))
        f["new_src_max_fanin"] = us[us.new].groupby("user").fanin.max()
        f = f.join(ud.groupby("user").agg(rare_dst_rel=("rel", "max"), n_rare_dst=("seldom", "sum"), n_new_dst=("new", "sum")), how="outer")
        f = f.join(ed.groupby("user").agg(rare_edge=("re", "max"), combo=("combo", "max"), n_new_edge=("new", "sum"), n_new_edge_ntlm=("new_ntlm", "sum")), how="outer")
        return f.fillna(0)

    def commit(self, us, ud, ed, quarantine: set):
        for h in (self.h_src, self.h_dst, self.h_user, self.h_edge):
            for k in h:
                h[k] *= DECAY
        self.d_eff = self.d_eff * DECAY + 1
        if quarantine:
            us, ud, ed = us[~us.user.isin(quarantine)], ud[~ud.user.isin(quarantine)], ed[~ed.user.isin(quarantine)]
        for u, s, n in zip(us.user, us.src, us.n):
            self.h_src[(u, s)] = self.h_src.get((u, s), 0.0) + n
            self.h_user[u] = self.h_user.get(u, 0.0) + n
        for u, d, n in zip(ud.user, ud.dst, ud.n):
            self.h_dst[(u, d)] = self.h_dst.get((u, d), 0.0) + n
        for k in set(zip(ed.src, ed.dst)):
            self.h_edge[k] = self.h_edge.get(k, 0.0) + 1
        self.seen_edge.update(zip(ed.user, ed.src, ed.dst))


class Scorer:
    def fit(self, tr: pd.DataFrame, all_cols: list[str]):
        self.all_cols = all_cols
        X, L = tr[all_cols].to_numpy(float), tr[LATERAL].to_numpy(float)
        self.mu, self.sd = X.mean(0), X.std(0) + 1e-9
        self.lmu, self.lsd = L.mean(0), L.std(0) + 1e-9
        self.ecod = ECODModel().fit((X - self.mu) / self.sd)
        self.iforest = IsolationForest(n_estimators=300, max_samples=4096, random_state=42, n_jobs=-1).fit((L - self.lmu) / self.lsd)
        e, i = self._raw(tr)
        self.ee, self.ei = ECDF(e), ECDF(i)
        self.ec = ECDF((self.ee(e) + self.ei(i)) / 2)
        return self

    def _raw(self, f):
        e = self.ecod.score((f[self.all_cols].to_numpy(float) - self.mu) / self.sd)
        i = -self.iforest.score_samples((f[LATERAL].to_numpy(float) - self.lmu) / self.lsd)
        return e, i

    def score(self, f):
        e, i = self._raw(f)
        return self.ec((self.ee(e) + self.ei(i)) / 2)


def run(base: pd.DataFrame, e: pd.DataFrame, piv: pd.Series, quarantine: bool) -> pd.DataFrame:
    st, out, scorer = State(), [], None
    all_cols = BASE_COUNTS + RATIOS + NOV_COUNTS + NOV_RARE + ["z_" + c for c in BASE_COUNTS]
    for day in sorted(base.day.unique()):
        ed = e[e.day == day]
        us = ed.groupby(["user", "src"], sort=False).n.sum().reset_index()
        ud = ed.groupby(["user", "dst"], sort=False).n.sum().reset_index()
        nov = st.features(us, ud, ed)
        f = base[base.day == day].join(nov, on="user").join(piv.xs(day, level="day", drop_level=True) if day in piv.index.get_level_values("day") else pd.Series(dtype=float, name="pivot_max"), on="user")
        f[NOV_COUNTS + NOV_RARE] = f[NOV_COUNTS + NOV_RARE].fillna(0)
        f[NOV_COUNTS] = np.log1p(f[NOV_COUNTS])
        q = set()
        if day > TRAIN_END:
            f["score"] = scorer.score(f)
            if quarantine:
                q = set(f.loc[f.score >= QUAR_THR, "user"])
        out.append(f)
        st.commit(us, ud, ed, q)
        if day == TRAIN_END:
            tr = pd.concat([o for o in out if o.day.iat[0] >= 2])
            scorer = Scorer().fit(tr, all_cols)
            for o in out:
                o["score"] = scorer.score(o)
    return pd.concat(out, ignore_index=True)


def caught(d, k):
    r = d.groupby("day").score.rank(ascending=False, method="first")
    hit = d[(r <= k) & d.red]
    return f"{hit.user.nunique()}/{d[d.red].user.nunique()}"


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    D = PROC / "lanl_full_daily"
    base = pd.concat([pd.read_parquet(p) for p in sorted(glob.glob(str(D / "base_d*.parquet")))], ignore_index=True)
    e = pd.concat([pd.read_parquet(p) for p in sorted(glob.glob(str(D / "edge_d*.parquet")))], ignore_index=True)
    e = e[(e.src != "?") & (e.dst != "?")]
    base[BASE_COUNTS] = np.log1p(base[BASE_COUNTS])
    base = base.rename(columns={"day": "dnum"}).assign(day=lambda x: pd.to_datetime(x.dnum, unit="D"))
    base = self_deviation(base, BASE_COUNTS)
    zc = [c for c in base.columns if c.startswith("z_")]
    base[zc] = base[zc].clip(-10, 10)
    base = base.drop(columns="day").rename(columns={"dnum": "day"})
    piv = pivot_feature()
    red = load_df("redteam_subset").assign(user=lambda x: x.user.astype(str), day=lambda x: x.time // 86400)
    redset = pd.MultiIndex.from_frame(red[["user", "day"]].drop_duplicates())
    res, sel = {}, []
    for name, q in (("A (không cách ly)", False), ("B (cách ly theo ngày)", True)):
        f = run(base, e, piv, q)
        f["red"] = pd.MultiIndex.from_frame(f[["user", "day"]]).isin(redset)
        res[name] = f
        v = f[f.day.between(*VAL)]
        sel.append({"biến thể": name, "PR-AUC validation": round(ap(v.red, v.score), 4), "ROC-AUC validation": round(auc(v.red, v.score), 4)})
        print(name, sel[-1], flush=True)
    best = max(sel, key=lambda r: r["PR-AUC validation"])["biến thể"]
    f = res[best]
    f[["user", "day", "red", "score"]].to_parquet(PROC / "lanl_userday_v2.parquet", index=False)
    tr = f[f.day.between(2, TRAIN_END)]
    thr = np.quantile(tr.score, 0.995)
    rows = []
    for name, (a, b) in (("validation", VAL), ("test (đã xem)", TEST)):
        d = f[f.day.between(a, b)]
        al = d[d.score >= thr]
        rows.append({"tập": name, "PR-AUC": round(ap(d.red, d.score), 4), "lift": f"{ap(d.red, d.score) / d.red.mean():.0f}x",
                     "ROC-AUC": round(auc(d.red, d.score), 4), "alert/ngày": round(len(al) / (b - a + 1), 1),
                     "tài khoản bắt ở ngưỡng": f"{al[al.red].user.nunique()}/{d[d.red].user.nunique()}",
                     "top 10/ngày": caught(d, 10), "top 25/ngày": caught(d, 25)})
    # So với bản 1 (lanl_userday_model.py) trên cùng user-ngày
    v1 = pd.read_parquet(PROC / "lanl_userday_scores.parquet").rename(columns={"score": "v1"})
    cmp = []
    for name, (a, b) in (("validation", VAL), ("test (đã xem)", TEST)):
        m = f[f.day.between(a, b)][["user", "day", "red", "score"]].merge(v1[["user", "day", "v1"]], on=["user", "day"])
        m["label"] = m.red.astype(int)
        cmp.append({"tập": name, "PR-AUC bản 2": round(ap(m.red, m.score), 4), "PR-AUC bản 1": round(ap(m.red, m.v1), 4), **dict(zip(["chênh", "CI 2,5%", "CI 97,5%"], boot(m, "score", "v1")))})
    # Ghép với hàng đợi máy bàn đạp
    h = pd.read_parquet(PROC / "pivot_hosts.parquet")
    comb = []
    for name, (a, b) in (("validation", VAL), ("test (đã xem)", TEST)):
        d = f[f.day.between(a, b)]
        truth = set(zip(d[d.red].user, d[d.red].day))
        top = h[h.day.between(a, b)].sort_values("host_score", ascending=False, kind="stable").groupby("day").head(5)
        listed = {(u, dd) for lst, dd in zip(top.scope, top.day) for u in lst}
        r = d.groupby("day").score.rank(ascending=False, method="first")
        uq = set(zip(d[r <= 20].user, d[r <= 20].day))
        both = (listed | uq) & truth
        comb.append({"tập": name, "20 user-ngày + 5 máy: tài khoản": f"{len({u for u, _ in both})}/{len({u for u, _ in truth})}",
                     "user-ngày": f"{len(both)}/{len(truth)}", "mục/ngày": round(len(listed | uq) / (b - a + 1), 1)})
    test_all = []
    for name, ff in res.items():
        t = ff[ff.day.between(*TEST)]
        test_all.append({"biến thể": name, "PR-AUC test": round(ap(t.red, t.score), 4), "top 25/ngày": caught(t, 25)})
    text = ["# LANL theo user-ngày, bản 2: độ hiếm kiểu GitHub + cách ly theo ngày (tự sinh bởi lanl_userday_v2.py)", "",
            "Sửa sau khi chẩn đoán test (lanl_rarity_diag.py). Chọn trên validation. Test đã xem nhiều lần.", "",
            "## Chọn trên validation", md(pd.DataFrame(sel)), "", f"Chọn: **{best}**", "", "## Kết quả", md(pd.DataFrame(rows)), "",
            "Tham chiếu bản trên GitHub: validation PR-AUC 0,170, test 0,087; 4/26 tài khoản ở 25 cảnh báo/ngày.", "",
            "## So với bản 1 trên cùng user-ngày", md(pd.DataFrame(cmp)), "", "## Ghép với hàng đợi máy bàn đạp", md(pd.DataFrame(comb)), "",
            "Tham chiếu bản trên GitHub: 13/26 tài khoản ở test.", "", "## Hai biến thể trên test (tham khảo)", md(pd.DataFrame(test_all))]
    (REPORTS / "lanl_userday_v2.md").write_text("\n".join(text), encoding="utf-8")
    print("\n".join(text))


if __name__ == "__main__":
    main()
