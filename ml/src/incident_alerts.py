"""Nối tầng incident (user-ngày) với trang điều tra và AI Agent (tầng theo giờ).

Incident được tính trên toàn bộ LANL (risk_incidents.py), còn index lanl-auth chỉ có log của mẫu. Script này:
  events  đọc log ngày 0-29 của các tài khoản trong incident chưa có trong mẫu -> data/processed/incident_events.parquet
  load    nạp các log đó vào lanl-auth (id "inc-<số dòng>", chạy lại không trùng)
  alerts  với mỗi incident user, chấm mọi giờ của user bằng mô hình theo giờ ĐÃ KHOÁ (models/ueba_models.joblib, không
          train lại), chọn giờ có điểm cao nhất trong ngày làm giờ neo, tạo alert source = "incident" kèm thông tin incident
          (ngày, hạng, điểm rủi ro, điểm ML của cả ngày, rule) và visible_at = cuối ngày (chỉ hiện khi ngày đã kết thúc).
          -> reports/incident_alerts.json, rồi đẩy vào alerts-ueba và tính mức ưu tiên (bằng chứng) cho từng alert.
Không dùng nhãn red team (trường redteam trong lanl-auth chỉ để đánh giá, Agent không đọc được).

  set ELASTIC_PASSWORD=...
  python src/incident_alerts.py events
  python src/incident_alerts.py load --es https://192.168.157.134:9200
  python src/incident_alerts.py alerts --es https://192.168.157.134:9200
"""
from __future__ import annotations

import argparse
import json
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.csv as pcsv

from common import AUTH_COLS, MODELS, PROC, RARITY_FEATURES, RAW, REPORTS, load_df, load_json
from export_alerts import NS, build_alerts, validate
from features import build_features
from rarity import rarity_table
from rules import apply_rules
from train import QUARANTINE_QUANTILE

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform" / "api"))
EVENTS = PROC / "incident_events.parquet"
END_DAY = 30
BASE = datetime(2026, 10, 1, tzinfo=timezone.utc)
CATS = ["user", "dst_user", "src_comp", "dst_comp", "auth_type", "logon_type", "auth_orient"]


def incident_users() -> tuple[list[dict], set]:
    d = load_json(REPORTS / "incidents.json")
    users = [x for x in d["items"] if x["kind"] == "user"]
    accts = {u for x in d["items"] if x["kind"] == "host" for u in x["accounts"]}
    return users, {x["entity"] for x in users} | accts


def sample_users() -> set:
    return set(pd.read_parquet(PROC / "auth_subset.parquet", columns=["user"]).user.astype(str).unique())


def stage_events():
    _, need = incident_users()
    missing = sorted(need - sample_users())
    print(f"{len(need)} tài khoản trong incident, {len(missing)} chưa có trong mẫu", flush=True)
    want = pa.array(missing)
    limit = END_DAY * 86400
    reader = pcsv.open_csv(pa.input_stream(str(RAW / "auth.txt.gz"), compression="gzip", buffer_size=1 << 24),
                           read_options=pcsv.ReadOptions(column_names=AUTH_COLS, block_size=64 << 20),
                           convert_options=pcsv.ConvertOptions(column_types={"time": pa.int64(), **{c: pa.string() for c in AUTH_COLS[1:]}}))
    parts, n = [], 0
    for b in reader:
        n += b.num_rows
        last = b.column("time")[-1].as_py()
        m = pc.and_(pc.is_in(b.column("src_user"), value_set=want), pc.less(b.column("time"), limit))
        b = b.filter(m)
        if b.num_rows:
            df = b.to_pandas().rename(columns={"src_user": "user"})
            df["success"] = df.pop("outcome").eq("Success")
            df["is_machine"] = False
            df["day"] = (df.time // 86400).astype("int32")
            parts.append(df)
        if last >= limit:
            break
    ev = pd.concat(parts, ignore_index=True)
    for c in CATS:
        ev[c] = ev[c].astype("category")
    ev.to_parquet(EVENTS, index=False)
    print(f"Xong: {n:,} dòng đọc, {len(ev):,} sự kiện của {ev.user.nunique()} tài khoản -> {EVENTS}", flush=True)


def stage_load(es_url: str):
    from elasticsearch import helpers

    from load_lanl_es import connect
    es = connect(es_url)
    ev = pd.read_parquet(EVENTS)
    red = load_df("redteam_subset")
    redset = set(zip(red.time.astype(int), red.user.astype(str), red.src_comp.astype(str), red.dst_comp.astype(str)))
    base_s = int(BASE.timestamp())

    def docs():
        cols = {c: ev[c].astype(object if c in CATS else ev[c].dtype).tolist() for c in ev.columns}
        for i in range(len(ev)):
            t, u, s, d = int(cols["time"][i]), str(cols["user"][i]), str(cols["src_comp"][i]), str(cols["dst_comp"][i])
            yield {"_index": "lanl-auth", "_id": f"inc-{i}", "_source": {
                "@timestamp": (base_s + t) * 1000, "time": t, "day": int(cols["day"][i]), "user": u, "dst_user": str(cols["dst_user"][i]),
                "src_comp": s, "dst_comp": d, "auth_type": str(cols["auth_type"][i]), "logon_type": str(cols["logon_type"][i]),
                "auth_orient": str(cols["auth_orient"][i]), "success": bool(cols["success"][i]), "is_machine": False,
                "redteam": (t, u, s, d) in redset}}
    ok, fail = 0, 0
    for good, _ in helpers.parallel_bulk(es, docs(), thread_count=3, chunk_size=2000, raise_on_error=False):
        ok += good
        fail += not good
    es.indices.refresh(index="lanl-auth")
    print(f"Đã nạp {ok:,} sự kiện vào lanl-auth ({fail} lỗi)", flush=True)


def score_hours(ev: pd.DataFrame) -> pd.DataFrame:
    """Chấm mọi giờ của các user trong ev bằng mô hình theo giờ đã khoá (giống train.py, không train lại)."""
    m = joblib.load(MODELS / "ueba_models.joblib")
    s = load_df("scores")
    limit = np.quantile(s.loc[s.split == "train", "score_stat"].to_numpy(), QUARANTINE_QUANTILE)
    f = build_features(ev)
    f = f[f.day >= 2].reset_index(drop=True)
    st = m["stat"].score(f)
    flagged = f.loc[st.stat.to_numpy() >= limit, ["user", "win"]]
    rt = rarity_table(ev.loc[~ev.is_machine.to_numpy(), ["user", "src_comp", "dst_comp", "time"]], flagged).reset_index()
    f = f.merge(rt, on=["user", "win"], how="left")
    f[RARITY_FEATURES] = f[RARITY_FEATURES].fillna(0)
    # Như train.py: cửa sổ train (ngày 2-7) của user trong mẫu dùng độ lệch leave-one-out
    fitted = (f.day.between(2, 7) & f.user.astype(str).isin(sample_users())).to_numpy()
    f = pd.concat([f, m["stat"].deviations(f, fitted=fitted)], axis=1)
    rl = apply_rules(f)
    raw = {"if": m["if"].score(m["prep_if"].transform(f)), "ecod": m["ecod"].score(m["prep"].transform(f)), "ae": m["ae"].score(m["prep"].transform(f)),
           "stat": st.stat.to_numpy(), "rule": rl.rule.to_numpy()}
    for k, v in raw.items():
        f[f"norm_{k}"] = m["ecdf"][k](v) if k in m["ecdf"] else v
    w = m["weights"]
    comb = sum(w[k] * m["ecdf"][k](raw[k]) for k in w) / sum(w.values())
    f["anomaly_score"] = m["ecdf"]["combined"](comb)
    f["is_human_prob"] = m["human_bot"].predict_proba(f)
    f["top_feature"], f["top_z"], f["peer"] = st.top_feature.to_numpy(), st.top_z.to_numpy(), st.peer.to_numpy()
    f["rule_id"], f["n_rules"] = rl.rule_id.to_numpy(), rl.n_rules.to_numpy()
    return f


def severity_for(rank: int) -> str:
    return "critical" if rank <= 5 else "high" if rank <= 15 else "medium"


def stage_alerts(es_url: str | None):
    users, _ = incident_users()
    names = sorted({x["entity"] for x in users})
    sub = pd.read_parquet(PROC / "auth_subset.parquet", filters=[("user", "in", names)])
    extra = pd.read_parquet(EVENTS, filters=[("user", "in", names)])
    ev = pd.concat([sub.assign(user=sub.user.astype(str)), extra.assign(user=extra.user.astype(str))], ignore_index=True)
    ev = ev[ev.day < END_DAY]
    for c in CATS:
        ev[c] = ev[c].astype(str).astype("category")
    print(f"Chấm theo giờ {ev.user.nunique()} user, {len(ev):,} sự kiện", flush=True)
    f = score_hours(ev)
    f["user"] = f.user.astype(str)
    # Đối chiếu: với user có trong mẫu, điểm tính lại phải khớp điểm đã lưu
    old = load_df("scores")[["user", "win", "anomaly_score"]].assign(user=lambda x: x.user.astype(str))
    chk = f.merge(old, on=["user", "win"], suffixes=("", "_cu"))
    dif = (chk.anomaly_score - chk.anomaly_score_cu).abs()
    late = dif[chk.day >= 8]
    print(f"Đối chiếu với điểm đã lưu: {len(chk):,} cửa sổ, lệch lớn nhất {float(dif.max()):.2e}; ngày 8-29: lệch lớn nhất {float(late.max()):.2e}, "
          f"{int((late > 1e-9).sum())} cửa sổ lệch", flush=True)
    inc = pd.DataFrame(users)
    anchors = f.merge(inc[["entity", "day"]].rename(columns={"entity": "user"}), on=["user", "day"])
    anchors = anchors.sort_values("anomaly_score", ascending=False).drop_duplicates(["user", "day"])
    alerts = build_alerts(anchors, BASE)
    meta = {(x["entity"], x["day"]): x for x in users}
    out = []
    for a, r in zip(alerts, anchors.itertuples(index=False)):
        x = meta[(r.user, int(r.day))]
        a["alert_id"] = str(uuid.uuid5(NS, f"incident|{r.user}|{int(r.day)}"))
        a["source"] = "incident"
        a["severity"] = severity_for(x["rank"])
        a["incident"] = {"day": int(r.day), "rank": int(x["rank"]), "risk": x["risk"], "ml_userday_score": x["ml_score"], "rules": x["rules"],
                         "visible_at": (BASE + timedelta(seconds=(int(r.day) + 1) * 86400)).strftime("%Y-%m-%dT%H:%M:%SZ")}
        out.append(a)
    validate(out)
    (REPORTS / "incident_alerts.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"{len(out)} alert incident -> reports/incident_alerts.json (chỉ có {len(users)} incident user)", flush=True)
    if es_url:
        from elasticsearch import helpers

        import evidence as Ev
        from load_lanl_es import connect
        es = connect(es_url)
        es.indices.put_mapping(index="alerts-ueba", properties={"source": {"type": "keyword"}, "incident": {"properties": {
            "day": {"type": "integer"}, "rank": {"type": "integer"}, "risk": {"type": "float"}, "visible_at": {"type": "date"}}}})
        ok, _ = helpers.bulk(es, ({"_index": "alerts-ueba", "_id": a["alert_id"], "_source": a} for a in out))
        es.indices.refresh(index="alerts-ueba")
        for a in out:
            e = Ev.fetch_evidence(es, "lanl-auth", a, BASE)
            es.update(index="alerts-ueba", id=a["alert_id"], doc={"priority": e["priority"], "new_ntlm_edges": e["new_ntlm_edges"]})
        es.indices.refresh(index="alerts-ueba")
        print(f"Đã đẩy {ok} alert incident vào alerts-ueba và tính mức ưu tiên", flush=True)


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["events", "load", "alerts"])
    ap.add_argument("--es", default=None)
    a = ap.parse_args()
    if a.stage == "events":
        stage_events()
    elif a.stage == "load":
        stage_load(a.es)
    else:
        stage_alerts(a.es)


if __name__ == "__main__":
    main()
