"""v2 - mô hình di chuyển ngang LANL có cấu hình bật/tắt từng cải tiến (PLAN_v2.md mục 2).

Khung giữ nguyên v1 (lanl_userday_v2 biến thể B + lanl_pivot + risk_incidents); thêm:
  kerb    : đặc trưng cạnh mới theo MỌI kiểu xác thực: n_new_edge_ok (thành công), n_new_edge_net (Network thành công),
            n_new_edge_tgs (có TGS)                                                            [cải tiến 5]
  selfdev : độ lệch so với CHÍNH user (30 ngày trước, chỉ ngày không bị cách ly) của các đặc trưng di chuyển ngang  [1]
  jump    : điểm hôm nay trừ trung vị điểm 14 ngày trước của chính user, đổi ra phân vị trong ngày, ghép với điểm   [1]
  spray   : hàng đợi máy thêm điểm bất ngờ "nhiều tài khoản thất bại từ một máy" so với lịch sử của chính máy   [3]
  floor, power, w, decay : điểm rủi ro w·((s - floor)/(1 - floor))^power khi s >= floor                     [2]
Cấu hình toàn tắt (kerb/selfdev/spray False, jump None, floor 0.99, power 1, w 20, decay 0.5) phải ra đúng v1.

  python src/v2_lanl_model.py dev  --tag ten --cfg "{\"selfdev\": true}"
  python src/v2_lanl_model.py v1check
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import poisson
from sklearn.ensemble import IsolationForest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lanl_pivot  # noqa: E402
import lanl_userday_v2 as v1m  # noqa: E402
import risk_incidents as ri  # noqa: E402
from cert_eval import ECDF, self_deviation  # noqa: E402
from common import PROC, REPORTS, load_df  # noqa: E402
from models import ECODModel  # noqa: E402

DEFAULT = dict(kerb=False, selfdev=False, jump=None, spray=False, spray_k="day", hq="max", floor=0.99, power=1.0, w=20.0, decay=0.5)
FINAL = {**DEFAULT, "spray": True, "spray_k": "hour", "hq": "rr"}  # cấu hình đóng băng (FROZEN_v2.md)
KERB = ["n_new_edge_ok", "n_new_edge_net", "n_new_edge_tgs"]
SD_COLS = ["n_new_edge", "n_new_dst", "n_new_src", "rare_dst_rel", "rare_src_rel", "rare_edge", "combo", "n_dst", "n_src"]
SD_WIN, SD_MIN, SD_FLOOR = 30, 3, 0.5
JUMP_WIN, JUMP_MIN = 14, 3
TRAIN = (2, 7)
CACHE = PROC / "v2_cache"


# ---------------------------------------------------------------- đặc trưng
class State2(v1m.State):
    def features(self, us, ud, ed):
        f = super().features(us, ud, ed)
        new_e = np.array([k not in self.seen_edge for k in zip(ed.user, ed.src, ed.dst)], dtype=bool)
        k = pd.DataFrame({"user": ed.user.to_numpy(), KERB[0]: new_e & (ed.n_ok.to_numpy() > 0),
                          KERB[1]: new_e & (ed.n_net_ok.to_numpy() > 0), KERB[2]: new_e & (ed.n_tgs.to_numpy() > 0)}).groupby("user").sum()
        return f.join(k, how="outer").fillna(0)


class Scorer2(v1m.Scorer):
    def __init__(self, lateral):
        self.lat = lateral

    def fit(self, tr, all_cols):
        self.all_cols = all_cols
        X, L = tr[all_cols].to_numpy(float), tr[self.lat].to_numpy(float)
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
        i = -self.iforest.score_samples((f[self.lat].to_numpy(float) - self.lmu) / self.lsd)
        return e, i


def self_dev(f: pd.DataFrame, hist: list[pd.DataFrame], day: int) -> pd.DataFrame:
    past = [h for h in hist if h.day.iat[0] >= day - SD_WIN]
    if not past:
        return pd.DataFrame(0.0, index=f.index, columns=["sd_" + c for c in SD_COLS])
    p = pd.concat(past)
    g = p.groupby("user")[SD_COLS]
    mean, std, cnt = g.mean(), g.std().fillna(0), g.size()
    m = mean.reindex(f.user).to_numpy()
    s = np.maximum(std.reindex(f.user).to_numpy(), SD_FLOOR)
    c = cnt.reindex(f.user).fillna(0).to_numpy()[:, None]
    z = np.where(c >= SD_MIN, (f[SD_COLS].to_numpy(float) - m) / s, 0.0)
    return pd.DataFrame(np.clip(np.nan_to_num(z), -10, 10), index=f.index, columns=["sd_" + c for c in SD_COLS])


def run(base, e, piv, cfg) -> pd.DataFrame:
    st = State2() if cfg["kerb"] else v1m.State()
    nov_counts = v1m.NOV_COUNTS + (KERB if cfg["kerb"] else [])
    sd_cols = ["sd_" + c for c in SD_COLS] if cfg["selfdev"] else []
    lateral = v1m.LATERAL + (KERB if cfg["kerb"] else []) + sd_cols
    all_cols = v1m.BASE_COUNTS + v1m.RATIOS + nov_counts + v1m.NOV_RARE + ["z_" + c for c in v1m.BASE_COUNTS] + sd_cols
    out, scorer, sdh, sch = [], None, [], []
    for day in sorted(base.day.unique()):
        ed = e[e.day == day]
        us = ed.groupby(["user", "src"], sort=False).n.sum().reset_index()
        ud = ed.groupby(["user", "dst"], sort=False).n.sum().reset_index()
        nov = st.features(us, ud, ed)
        f = base[base.day == day].join(nov, on="user")
        pv = piv.xs(day, level="day", drop_level=True) if day in piv.index.get_level_values("day") else pd.Series(dtype=float, name="pivot_max")
        f = f.join(pv, on="user")
        f[nov_counts + v1m.NOV_RARE] = f[nov_counts + v1m.NOV_RARE].fillna(0)
        f[nov_counts] = np.log1p(f[nov_counts])
        if cfg["selfdev"]:
            f = pd.concat([f, self_dev(f, sdh, day)], axis=1)
        q = set()
        if day > v1m.TRAIN_END:
            f["score"] = scorer.score(f)
            q = set(f.loc[f.score >= v1m.QUAR_THR, "user"])
        out.append(f)
        st.commit(us, ud, ed, q)
        if cfg["selfdev"]:
            sdh.append(f.loc[~f.user.isin(q), ["user", "day"] + SD_COLS])
        if day == v1m.TRAIN_END:
            tr = pd.concat([o for o in out if o.day.iat[0] >= 2])
            scorer = Scorer2(lateral).fit(tr, all_cols)
            for o in out:
                o["score"] = scorer.score(o)
    f = pd.concat(out, ignore_index=True)
    if cfg["jump"]:
        f = add_jump(f, cfg["jump"])
    return f


def add_jump(f: pd.DataFrame, mode: str) -> pd.DataFrame:
    """jump = điểm hôm nay - trung vị điểm của chính user trong 14 ngày trước (cần >= 3 ngày), đổi ra phân vị trong ngày."""
    f = f.sort_values(["user", "day"]).reset_index(drop=True)
    s = f.score.where(f.score < v1m.QUAR_THR)  # ngày bị cách ly không vào mốc so sánh
    med = (f.assign(s=s).groupby("user").s.transform(lambda x: x.shift(1).rolling(JUMP_WIN, min_periods=JUMP_MIN).median()))
    f["jump"] = (f.score - med).fillna(0)
    f["jump_pct"] = f.groupby("day").jump.rank(pct=True)
    f["score_pop"] = f.score
    f["score"] = np.maximum(f.score, f.jump_pct) if mode == "max" else (f.score + f.jump_pct) / 2
    return f


# ---------------------------------------------------------------- máy: bàn đạp + spray
def spray_hosts(sf: pd.DataFrame, k_col: str = "n_fail_users") -> pd.DataFrame:
    """Điểm bất ngờ của số tài khoản thất bại từ một máy so với lịch sử của chính máy (suy giảm, nửa đời 7 ngày)."""
    sf = sf.sort_values(["src", "day"], kind="mergesort").reset_index(drop=True)
    key = sf.groupby("src", sort=False).ngroup().to_numpy()
    day, k = sf.day.to_numpy(), sf[k_col].to_numpy(float)
    lam, c, w, pk, pd_ = np.zeros(len(sf)), 0.0, 0.0, -1, 0
    dec = 0.5 ** (1 / 7.0)
    for i in range(len(sf)):
        if key[i] != pk:
            c = w = 0.0
        else:
            f_ = dec ** (day[i] - pd_)
            c, w = c * f_, w * f_
        lam[i] = c / w if w > 0 else 0.0
        c, w = c + k[i], w + 1
        pk, pd_ = key[i], day[i]
    sf["lam"] = lam
    rate = sf.groupby("day")[k_col].transform("sum") / sf.groupby("day").n_users.transform("sum").clip(lower=1)
    exp_ = np.maximum(sf.lam + rate * sf.n_users.fillna(1), 0.1)
    sf["surprise"] = np.where(k >= 2, -poisson.logsf(k - 1, exp_), 0.0)
    tr = np.sort(sf.loc[sf.day.between(*TRAIN), "surprise"].to_numpy())
    sf["host_score"] = (np.searchsorted(tr, sf.surprise, "left") + np.searchsorted(tr, sf.surprise, "right")) / (2 * len(tr))
    return sf


def host_queue(h: pd.DataFrame, sf: pd.DataFrame | None, mode: str = "max") -> pd.DataFrame:
    p = h[h.k > 0][["src", "day", "scope", "host_score"]].assign(kind="pivot")
    if sf is not None and mode == "rr":
        # xen kẽ: bàn đạp hạng 1, spray hạng 1, bàn đạp hạng 2, ... (điểm hai loại đều bão hoà gần 1 nên không so trực tiếp)
        s = sf[sf.n_fail_users >= 2][["src", "day", "fail_users", "host_score"]].rename(columns={"fail_users": "scope"}).assign(kind="spray")
        both = []
        for q, first in ((p, 0), (s, 1)):
            q = q.sort_values("host_score", ascending=False, kind="stable").copy()
            q["slot"] = q.groupby("day").cumcount() * 2 + first
            both.append(q)
        a = pd.concat(both, ignore_index=True).sort_values(["day", "slot"])
        a = a.groupby(["src", "day"], sort=False).agg(scope=("scope", lambda x: sorted({u for l in x for u in l})), host_score=("host_score", "max"),
                                                      kind=("kind", lambda x: "+".join(sorted(set(x)))), slot=("slot", "min")).reset_index()
        return a.sort_values(["day", "slot"]).groupby("day").head(ri.HOST_BUDGET)
    if sf is not None:
        s = sf[sf.n_fail_users >= 2][["src", "day", "fail_users", "host_score"]].rename(columns={"fail_users": "scope"}).assign(kind="spray")
        p = pd.concat([p, s], ignore_index=True)
        p = p.groupby(["src", "day"], sort=False).agg(scope=("scope", lambda x: sorted({u for l in x for u in l})), host_score=("host_score", "max"),
                                                      kind=("kind", lambda x: "+".join(sorted(set(x))))).reset_index()
    return p.sort_values("host_score", ascending=False, kind="stable").groupby("day").head(ri.HOST_BUDGET)


# ---------------------------------------------------------------- rủi ro
def risk(s, cfg, last_day):
    d = s[["user", "day", "score"]].copy()
    x = np.clip((d.score.fillna(0) - cfg["floor"]) / (1 - cfg["floor"]), 0, None)
    d["pts"] = np.where(d.score.fillna(0) >= cfg["floor"], cfg["w"] * x ** cfg["power"], 0.0)
    d = d[d.pts > 0]
    m = d.pivot_table(index="user", columns="day", values="pts", aggfunc="sum", fill_value=0.0).reindex(columns=range(TRAIN[0], last_day + 1), fill_value=0.0)
    r, acc = np.zeros(m.shape), np.zeros(len(m))
    for j in range(m.shape[1]):
        acc = acc * cfg["decay"] + m.iloc[:, j].to_numpy()
        r[:, j] = acc
    rk = pd.DataFrame(r, index=m.index, columns=m.columns).stack().rename("risk").reset_index()
    rk = rk[rk.risk > 0]
    rk["rank"] = rk.groupby("day").risk.rank(ascending=False, method="first")
    return rk


# ---------------------------------------------------------------- chạy một biến thể dữ liệu
def load_variant(name: str, last_day: int):
    d = PROC / f"lanl_v2_{name}"
    rng = range(last_day + 1)
    base_raw = pd.concat([pd.read_parquet(d / f"base_d{x:02d}.parquet") for x in rng], ignore_index=True)
    e = pd.concat([pd.read_parquet(d / f"edge_d{x:02d}.parquet") for x in rng], ignore_index=True)
    e = e[(e.src != "?") & (e.dst != "?")]
    sf = pd.concat([pd.read_parquet(d / f"srcfail_d{x:02d}.parquet") for x in rng], ignore_index=True)
    us = pd.read_parquet(d / "full_user_src_day.parquet")
    return base_raw, e, sf, us[us.day <= last_day]


def prep_base(base_raw):
    base = base_raw.copy()
    base[v1m.BASE_COUNTS] = np.log1p(base[v1m.BASE_COUNTS])
    base = base.rename(columns={"day": "dnum"}).assign(day=lambda x: pd.to_datetime(x.dnum, unit="D"))
    base = self_deviation(base, v1m.BASE_COUNTS)
    zc = [c for c in base.columns if c.startswith("z_")]
    base[zc] = base[zc].clip(-10, 10)
    return base.drop(columns="day").rename(columns={"dnum": "day"})


def score_variant(name, cfg, last_day):
    """Điểm user-ngày (cache theo phần cấu hình ảnh hưởng tới điểm) + hàng đợi máy."""
    CACHE.mkdir(parents=True, exist_ok=True)
    key = f"{name}_d{last_day}_k{int(cfg['kerb'])}_s{int(cfg['selfdev'])}_j{cfg['jump'] or 0}"
    base_raw, e, sf, us = load_variant(name, last_day)
    h = lanl_pivot.host_days(us)
    sp = spray_hosts(sf, "n_fail_users_hmax" if cfg["spray_k"] == "hour" else "n_fail_users") if cfg["spray"] else None
    p = CACHE / f"{key}.parquet"
    if p.exists():
        f = pd.read_parquet(p)
    else:
        t0 = time.time()
        piv = h[h.scope.map(len) > 0][["day", "host_score", "scope"]].explode("scope").rename(columns={"scope": "user"}).groupby(["user", "day"]).host_score.max().rename("pivot_max")
        f = run(prep_base(base_raw), e, piv, cfg)
        keep = ["user", "day", "score"] + [c for c in ("score_pop", "jump", "jump_pct") if c in f.columns]
        f = f[keep]
        f.to_parquet(p, index=False)
        print(f"  [{key}] chấm xong {time.time() - t0:.0f}s", flush=True)
    return f, host_queue(h, sp, cfg["hq"])


def pipeline(name, cfg, last_day):
    s, hq = score_variant(name, cfg, last_day)
    rk = risk(s, cfg, last_day)
    return dict(s=s, rk=rk, top=rk[rk["rank"] <= ri.USER_BUDGET], hq=hq)


# ---------------------------------------------------------------- chấm
def norm(u):
    return u if "@" in u else f"{u}@DOM1"


def listed(res, day):
    users = set(res["top"].loc[res["top"].day == day, "user"].astype(str))
    q = res["hq"][res["hq"].day == day]
    return users, set(q.src.astype(str)), {norm(str(u)) for l in q.scope for u in l}


def eval_inject(ro, ri_, plan):
    rows = []
    for p in plan.itertuples():
        v = norm(str(p.victim))
        ou, oh, os_ = listed(ro, p.day)
        iu, ih, is_ = listed(ri_, p.day)
        in_i = v in iu or v in is_ or str(p.foothold) in ih
        in_o = v in ou or v in os_ or str(p.foothold) in oh
        r = ri_["rk"][ri_["rk"].day == p.day].set_index("user")
        rows.append(dict(inject_id=p.inject_id, sample=p.sample, day=p.day, caught=in_i and not in_o, already=in_o,
                         by_user=v in iu, by_host=str(p.foothold) in ih or v in is_, rank=r["rank"].get(v, np.nan)))
    return pd.DataFrame(rows)


def eval_red(res, a, b):
    red = load_df("redteam_subset").assign(user=lambda x: x.user.astype(str), day=lambda x: x.time // 86400)
    truth = set(zip(red.user, red.day))
    ev = ri.evaluate(res["rk"], res["hq"], truth, a, b)
    return f"{ev['tài khoản']}/{ev['tổng tài khoản']}"


def summary(r: pd.DataFrame, tag: str) -> str:
    tune, check = r[r.day.between(8, 19)], r[r.day.between(20, 29)]
    per = r.groupby("sample").caught.agg(lambda x: f"{x.sum()}/{len(x)}").to_dict()
    return (f"{tag}: tune {tune.caught.sum()}/{len(tune)} | check {check.caught.sum()}/{len(check)} | đã có sẵn {r.already.sum()} | "
            f"user {r.by_user.sum()} máy {r.by_host.sum()} | {per}")


def dev(a):
    cfg = {**DEFAULT, **json.loads(a.cfg)}
    plan = pd.read_csv("E:/SOC-UEBA/data_attack/inject_dev/inject_plan.csv")
    ro, rd = pipeline("orig", cfg, 29), pipeline("dev", cfg, 29)
    r = eval_inject(ro, rd, plan)
    line = f"[{a.tag}] {json.dumps(cfg)}\n  red team val {eval_red(ro, 8, 19)}, test đã xem {eval_red(ro, 20, 29)}\n  {summary(r, 'chèn')}"
    print(line, flush=True)
    with open(REPORTS / "v2_dev_log.md", "a", encoding="utf-8") as fh:
        fh.write(line + "\n\n")
    r.to_csv(CACHE / f"inject_{a.tag}.csv", index=False)


def v1check(a):
    """Cấu hình toàn tắt trên dữ liệu gốc phải ra đúng điểm v1 đã lưu (ngày 0-29)."""
    s, _ = score_variant("orig", DEFAULT, 29)
    st = pd.read_parquet(PROC / "lanl_userday_v2.parquet")[["user", "day", "score"]]
    m = st.merge(s, on=["user", "day"], suffixes=("_v1", "_v2"))
    print(f"v1check: {len(m):,}/{len(st):,} user-ngày, lệch tối đa {float((m.score_v1 - m.score_v2).abs().max()):.2e}")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["dev", "v1check"])
    ap.add_argument("--cfg", default="{}")
    ap.add_argument("--tag", default="run")
    a = ap.parse_args()
    {"dev": dev, "v1check": v1check}[a.stage](a)
