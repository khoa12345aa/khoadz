"""Điểm rủi ro theo thực thể, cộng điểm luật (platform/rules) và điểm ML (mô hình đã đóng băng), rồi lập hàng đợi incident.

  R(thực thể, ngày) = R(ngày trước) × decay + Σ điểm luật + điểm ML
  Điểm luật = trọng số theo mức (low 10, medium 20, high 40, critical 80) × hệ số độ ồn × rule_scale.
    Gộp cảnh báo lặp: cùng luật, cùng thực thể, cùng ngày chỉ tính điểm một lần (ghi số lần ×N).
    Hệ số độ ồn = clip(sqrt(1 / max(số cảnh báo/ngày ở train, 1/16)), 0.2, 4): luật ồn bị giảm, luật hiếm được tăng.
  Điểm ML = ml_weight × (score - ml_floor) / (1 - ml_floor) khi score >= ml_floor.
    LANL tài khoản: ml/data/processed/lanl_userday_v2.parquet (lanl_userday_v2.py, đã đóng băng).
    LANL máy nguồn: host_score của ml/src/lanl_pivot.py (đã đóng băng), chỉ khi máy có cặp mới (k > 0).
    CERT: V3 AE (cert_ml_scores.py).
  Hàng đợi mỗi ngày: LANL 25 tài khoản + 5 máy nguồn; CERT 5 nhân viên.

Tham số chọn trên validation theo số thực thể độc hại bắt được trong hàng đợi (hoà thì xét thực thể-ngày),
riêng cho từng cách so sánh: chỉ luật / chỉ ML / luật + ML / luật + ML bỏ hệ số độ ồn. Test ghi là đã xem.
Nhãn chỉ dùng trong evaluate() để đo.

  python risk.py [--push]      -> ml/reports/risk_v3.md, risk_v3.json, ml/data/processed/risk_incidents_v3.jsonl;
                                --push ghi incident vào soc-incidents
"""
from __future__ import annotations

import argparse
import itertools
import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PROC = ROOT / "ml" / "data" / "processed"
REPORTS = ROOT / "ml" / "reports"
INCIDENTS = PROC / "risk_incidents_v3.jsonl"
sys.path.insert(0, str(ROOT / "platform" / "rules"))
import datasets as D  # noqa: E402
import engine as E  # noqa: E402
from run import run_all  # noqa: E402

LEVEL_W = {"low": 10, "medium": 20, "high": 40, "critical": 80}
BUDGET = {"lanl_user": 25, "lanl_host": 5, "cert_user": 5}
DECAY = [0.5, 0.7, 0.85]
ML_W = [20, 40, 80, 160]
ML_FLOOR = [0.95, 0.99]
RULE_SCALE = [0.1, 0.25, 0.5, 1.0, 2.0]
NS = uuid.UUID("3c5a1e7f-2b4d-4e6a-8f9b-0a1b2c3d4e5f")
ALERT_NS = uuid.UUID("0b7d6a52-3c1e-4e0f-9a8b-7c6d5e4f3a21")  # như evaluate.py, để alert_ids trỏ đúng tài liệu trong soc-alerts
BASES = {"lanl": datetime(2026, 10, 1, tzinfo=timezone.utc), "cert": datetime(2010, 1, 1, tzinfo=timezone.utc)}


def noise_factor(rate: float) -> float:
    return float(np.clip(np.sqrt(1 / max(rate, 1 / 16)), 0.2, 4.0))


def rule_points(alerts: pd.DataFrame, rules: dict, tuned: dict, use_noise: bool, scale: float) -> pd.DataFrame:
    """(entity, day) -> điểm luật, danh sách luật, số cảnh báo. Gộp lặp: mỗi (luật, thực thể, ngày) tính điểm một lần."""
    if alerts.empty or scale == 0:
        return pd.DataFrame(columns=["entity", "day", "rule_pts", "rules", "n_alerts"])
    g = alerts.groupby(["rule", "entity", "day"], observed=True).size().rename("n").reset_index()
    w = {name: LEVEL_W[rules[name].level] * (noise_factor(tuned.get(name, {}).get("train_alerts_per_day", 0.0)) if use_noise else 1.0)
         for name in g["rule"].unique()}
    g["pts"] = g["rule"].map(w) * scale
    return g.groupby(["entity", "day"]).agg(rule_pts=("pts", "sum"), rules=("rule", lambda x: sorted(set(x))),
                                            n_alerts=("n", "sum")).reset_index()


def ml_points(ml: pd.DataFrame, weight: float, floor: float) -> pd.DataFrame:
    s = ml["score"].to_numpy()
    pts = np.where(s >= floor, weight * (s - floor) / (1 - floor), 0.0)
    return pd.DataFrame({"entity": ml["entity"].to_numpy(), "day": ml["day"].to_numpy(), "ml_pts": pts})


def accumulate(pts: pd.DataFrame, span: tuple[int, int], decay: float) -> pd.DataFrame:
    """R(ngày) = R(ngày trước) × decay + điểm hôm nay, cho mọi thực thể có điểm."""
    pts = pts[pts["pts"] > 0]
    if pts.empty:
        return pd.DataFrame(columns=["entity", "day", "risk"])
    m = pts.pivot_table(index="entity", columns="day", values="pts", aggfunc="sum", fill_value=0.0)
    m = m.reindex(columns=range(span[0], span[1] + 1), fill_value=0.0)
    r, acc = np.zeros(m.shape), np.zeros(len(m))
    for j in range(m.shape[1]):
        acc = acc * decay + m.iloc[:, j].to_numpy()
        r[:, j] = acc
    out = pd.DataFrame(r, index=m.index, columns=m.columns).stack().rename("risk").reset_index()
    out.columns = ["entity", "day", "risk"]
    return out[out["risk"] > 1e-9]


def queue(risk: pd.DataFrame, k: int) -> pd.DataFrame:
    q = risk.sort_values(["day", "risk", "entity"], ascending=[True, False, True], kind="stable")
    q = q.groupby("day").head(k).copy()
    q["rank"] = q.groupby("day").cumcount() + 1
    return q


def score(rp: pd.DataFrame, mp: pd.DataFrame, span, decay) -> pd.DataFrame:
    parts = [rp.rename(columns={"rule_pts": "pts"})[["entity", "day", "pts"]], mp.rename(columns={"ml_pts": "pts"})]
    return accumulate(pd.concat(parts, ignore_index=True), span, decay)


def evaluate(q: pd.DataFrame, truth: set, span: tuple[int, int], extra: set | None = None) -> dict:
    lo, hi = span
    x = q[q["day"].between(lo, hi)]
    listed = set(zip(x["entity"], x["day"])) | {(e, d) for e, d in (extra or set()) if lo <= d <= hi}
    bad = {(e, d) for e, d in truth if lo <= d <= hi}
    hit = listed & bad
    days = hi - lo + 1
    return {"entities": len({e for e, _ in hit}), "bad_entities": len({e for e, _ in bad}), "entity_days": len(hit),
            "bad_entity_days": len(bad), "listed_per_day": round(len(listed) / days, 1)}


def search(rp_fn, ml: pd.DataFrame | None, truth: set, sp: dict, k: int, variant: str) -> tuple[dict, pd.DataFrame]:
    """Duyệt lưới trên validation cho một cách so sánh; trả cấu hình tốt nhất và hàng đợi của nó."""
    span = (sp["train"][0], sp["test"][1])
    use_rules = variant != "ml"
    use_ml = variant != "rules"
    grid = itertools.product(DECAY, ML_W if use_ml else [0], ML_FLOOR if use_ml else [0.99],
                             RULE_SCALE if (use_rules and use_ml) else [1.0 if use_rules else 0.0])
    best, best_key, cache = None, None, {}
    for decay, w, floor, scale in grid:
        key_rp = (scale, variant != "rules_ml_flat")
        if key_rp not in cache:
            cache[key_rp] = rp_fn(use_noise=key_rp[1], scale=scale)
        mp = ml_points(ml, w, floor) if use_ml else pd.DataFrame(columns=["entity", "day", "ml_pts"])
        q = queue(score(cache[key_rp], mp, span, decay), k)
        ev = evaluate(q, truth, sp["val"])
        key = (ev["entities"], ev["entity_days"])
        if best_key is None or key > best_key:
            best_key, best = key, ({"decay": decay, "ml_weight": w, "ml_floor": floor, "rule_scale": scale}, q)
    return best


def load_ml() -> dict[str, pd.DataFrame]:
    u = pd.read_parquet(PROC / "lanl_userday_v2.parquet", columns=["user", "day", "score"])
    h = pd.read_parquet(PROC / "pivot_hosts.parquet", columns=["src", "day", "k", "host_score", "scope"])
    h = h[h["day"] <= D.SPLITS["lanl"]["test"][1]]
    c = pd.read_parquet(PROC / "risk_cert_ml.parquet")
    return {"lanl_user": u.rename(columns={"user": "entity"}),
            "lanl_host": pd.DataFrame({"entity": h["src"], "day": h["day"], "score": np.where(h["k"] > 0, h["host_score"], 0.0)}),
            "lanl_scope": h[h["k"] > 0][["src", "day", "scope"]],
            "cert_user": c.rename(columns={"user": "entity"})}


VARIANTS = {"rules": "chỉ luật", "ml": "chỉ ML", "rules_ml": "luật + ML", "rules_ml_flat": "luật + ML, bỏ hệ số độ ồn"}
TARGETS = {"lanl_user": ("lanl", "user.name"), "lanl_host": ("lanl", "source.address"), "cert_user": ("cert", "user.name")}


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("--push", action="store_true")
    a = ap.parse_args()
    rules = E.load_rules()
    tuned = json.loads(E.THRESHOLDS.read_text(encoding="utf-8"))
    alerts = run_all(rules)
    ml = load_ml()
    import labels  # chỉ để đo
    truth = {"lanl": labels.lanl(), "cert": labels.cert()}

    res, chosen = {}, {}
    for target, (product, etype) in TARGETS.items():
        al = alerts[product][alerts[product]["entity_type"] == etype]
        sp = D.SPLITS[product]
        tr = truth[product].get(etype, set())
        rp_fn = lambda use_noise, scale, al=al: rule_points(al, rules, tuned, use_noise, scale)  # noqa: E731
        res[target] = {}
        for v in VARIANTS:
            params, q = search(rp_fn, ml[target], tr, sp, BUDGET[target], v)
            res[target][v] = {"params": params, "val": evaluate(q, tr, sp["val"]), "test": evaluate(q, tr, sp["test"])}
            chosen[(target, v)] = (params, q)
            print(target, v, res[target][v], flush=True)

    # LANL gộp: hàng đợi tài khoản + tài khoản của 5 máy nguồn trong hàng đợi máy (như cách cũ "rủi ro + 5 máy bàn đạp")
    sc = ml["lanl_scope"]
    combo = {}
    for v in VARIANTS:
        uq = chosen[("lanl_user", v)][1]
        hq = chosen[("lanl_host", v)][1]
        hs = hq.merge(sc, left_on=["entity", "day"], right_on=["src", "day"], how="left")
        extra = {(u, d) for lst, d in zip(hs["scope"], hs["day"]) if isinstance(lst, (list, np.ndarray)) for u in lst}
        tr = truth["lanl"]["user.name"]
        combo[v] = {s: evaluate(uq, tr, D.SPLITS["lanl"][s], extra) for s in ("val", "test")}
    res["lanl_combined"] = combo
    (REPORTS / "risk_v3.json").write_text(json.dumps(res, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    write_report(res)
    docs = incidents(chosen, rules, tuned, alerts, ml)
    with INCIDENTS.open("w", encoding="utf-8") as f:  # cho playbook (giai đoạn 4); ngoài repo vì có mã nhân viên CERT
        for d in docs:
            f.write(json.dumps(d, ensure_ascii=False, default=str) + "\n")
    if a.push:
        push(docs)


def write_report(res: dict):
    names = {"lanl_user": "LANL, 25 tài khoản/ngày", "lanl_host": "LANL, 5 máy nguồn/ngày", "cert_user": "CERT r4.2, 5 nhân viên/ngày"}
    ent = {"lanl_user": "tài khoản", "lanl_host": "máy nguồn", "cert_user": "insider"}
    L = ["# Điểm rủi ro luật + ML (tự sinh bởi platform/risk/risk.py)", "",
         "Tham số chọn trên validation, riêng cho từng cách, theo số thực thể độc hại bắt được trong hàng đợi (hoà thì xét thực thể-ngày). "
         "Test đã xem. Luật: 24 luật của platform/rules (ngưỡng chọn trên train, không dùng nhãn). ML: các mô hình đã đóng băng. "
         "LANL chạy trên toàn bộ dữ liệu; CERT chỉ ghi chỉ số tổng hợp.", ""]
    for t, title in names.items():
        L += [f"## {title}", "", f"| cách | {ent[t]} bắt (val) | {ent[t]}-ngày bắt (val) | {ent[t]} bắt (test, đã xem) | {ent[t]}-ngày bắt (test) | mục/ngày (val) | tham số |",
              "|---|---|---|---|---|---|---|"]
        for v, label in VARIANTS.items():
            x = res[t][v]
            p = x["params"]
            ps = f"decay {p['decay']}" + (f", ML {p['ml_weight']} từ {p['ml_floor']}" if p["ml_weight"] else "") + \
                 (f", luật ×{p['rule_scale']}" if p["rule_scale"] else "")
            L.append(f"| {label} | {x['val']['entities']}/{x['val']['bad_entities']} | {x['val']['entity_days']}/{x['val']['bad_entity_days']} | "
                     f"{x['test']['entities']}/{x['test']['bad_entities']} | {x['test']['entity_days']}/{x['test']['bad_entity_days']} | "
                     f"{x['val']['listed_per_day']} | {ps} |")
        L.append("")
    L += ["## LANL gộp: 25 tài khoản + tài khoản liên quan của 5 máy nguồn", "",
          "Mốc cũ (ml/reports/risk_incidents.md, chỉ ML + máy bàn đạp): validation 94/97 tài khoản, 114/134 tài khoản-ngày, 47 tài khoản/ngày; "
          "test 12/26, 17/34, 40,8/ngày.", "",
          "| cách | tài khoản bắt (val) | tài khoản-ngày (val) | tài khoản phải xem/ngày (val) | tài khoản bắt (test, đã xem) | tài khoản-ngày (test) | tài khoản/ngày (test) |",
          "|---|---|---|---|---|---|---|"]
    for v, label in VARIANTS.items():
        x = res["lanl_combined"][v]
        L.append(f"| {label} | {x['val']['entities']}/{x['val']['bad_entities']} | {x['val']['entity_days']}/{x['val']['bad_entity_days']} | "
                 f"{x['val']['listed_per_day']} | {x['test']['entities']}/{x['test']['bad_entities']} | "
                 f"{x['test']['entity_days']}/{x['test']['bad_entity_days']} | {x['test']['listed_per_day']} |")
    c, u, h, e = res["lanl_combined"]["rules_ml"], res["lanl_user"], res["lanl_host"], res["cert_user"]
    L += ["", "## Nhận xét", "",
          f"- LANL gộp, luật + ML: validation {c['val']['entities']}/{c['val']['bad_entities']} tài khoản với "
          f"{c['val']['listed_per_day']} tài khoản/ngày (mốc cũ 94/97 với 47/ngày); test (đã xem) "
          f"{c['test']['entities']}/{c['test']['bad_entities']} (mốc cũ 12/26). Phần tăng đến từ hàng đợi máy nguồn: "
          f"luật đưa máy độc hại vào hàng đợi nhiều ngày hơn (máy nguồn-ngày test {h['rules_ml']['test']['entity_days']}/"
          f"{h['rules_ml']['test']['bad_entity_days']}, chỉ ML {h['ml']['test']['entity_days']}/{h['ml']['test']['bad_entity_days']}).",
          f"- Hàng đợi 25 tài khoản riêng: luật không thêm được tài khoản nào so với chỉ ML (validation "
          f"{u['rules_ml']['val']['entities']} và {u['ml']['val']['entities']}); hệ số luật được chọn nhỏ nhất. "
          "Các luật LANL kêu chủ yếu vào tài khoản không thuộc red team.",
          f"- CERT: chỉ luật {e['rules']['val']['entities']}/25 insider trên validation (luật riêng lẻ ở giai đoạn 2: 7/25), "
          f"chỉ ML và luật + ML đều {e['rules_ml']['val']['entities']}/25. Luật không làm tăng thêm ở hàng đợi 5 người/ngày.",
          "- Dòng \"chỉ ML\" của bảng gộp thấp hơn mốc cũ vì tham số hàng đợi máy được chọn theo số máy độc hại bắt được "
          "(nhiều cấu hình hoà 1/3, cấu hình được chọn có ngưỡng 0,99 và cộng dồn), không phải xếp thẳng theo host_score như "
          "risk_incidents.py; mốc cũ mới là con số so sánh đúng cho chỉ ML.",
          "- Hệ số độ ồn: không đổi kết quả đo được trên validation ở cả ba hàng đợi.",
          "- Lưới hệ số luật ban đầu là 0,5/1/2; sau lần chạy đầu (luật + ML thua chỉ ML ở hàng đợi tài khoản LANL) mở rộng thêm 0,1 và 0,25. "
          "Lựa chọn vẫn chỉ dựa trên validation; test của lần chạy đầu đã được in ra nên ghi là đã xem."]
    (REPORTS / "risk_v3.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


def incidents(chosen, rules, tuned, alerts, ml) -> list[dict]:
    """Incident của cách "luật + ML" (mọi ngày, mọi hàng đợi), dạng tài liệu của soc-incidents."""
    out = []
    for target, (product, etype) in TARGETS.items():
        params, q = chosen[(target, "rules_ml")]
        al = alerts[product][alerts[product]["entity_type"] == etype]
        rp = rule_points(al, rules, tuned, True, params["rule_scale"]).set_index(["entity", "day"])
        hours = al["hour"] if "hour" in al.columns else pd.Series([None] * len(al), index=al.index)
        aids = {}
        for rule, ent, d, hr in zip(al["rule"], al["entity"], al["day"], hours):
            hr = int(hr) if pd.notna(hr) else None
            aids.setdefault((ent, int(d)), []).append(str(uuid.uuid5(ALERT_NS, f"{rule}|{ent}|{d}|{hr}")))
        mls = ml[target].set_index(["entity", "day"])["score"]
        base = BASES[product]
        kind = "user" if etype == "user.name" else "host"
        for r in q.itertuples(index=False):
            day = int(r.day)
            iid = str(uuid.uuid5(NS, f"{product}|{kind}|{r.entity}|{day}"))
            info = rp.loc[(r.entity, day)] if (r.entity, day) in rp.index else None
            out.append({
                "@timestamp": (base + timedelta(days=day)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "visible_at": (base + timedelta(days=day + 1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "incident_id": iid, "entity": {"type": kind, "id": str(r.entity)}, "event": {"dataset": product},
                "day": day, "risk": {"score": round(float(r.risk), 3), "rank": int(r.rank)}, "status": "new",
                "alert_ids": sorted(set(aids.get((r.entity, day), []))),
                "contributors": {"rules": list(info["rules"]) if info is not None else [],
                                 "rule_alerts": int(info["n_alerts"]) if info is not None else 0,
                                 "ml_score": float(mls.get((r.entity, day), 0.0)) if (r.entity, day) in mls.index else None},
                "params": params})
    return out


def push(docs: list[dict]):
    """Ghi incident vào soc-incidents (tài khoản soc_pipeline)."""
    sys.path.insert(0, str(ROOT / "platform" / "siem"))
    from elasticsearch.helpers import bulk
    from setup_siem import connect

    es = connect("soc_pipeline", os.environ["SOC_PIPELINE_PASSWORD"])
    ops = ({"_index": "soc-incidents", "_id": d["incident_id"], "_source": d} for d in docs)
    ok, errors = bulk(es.options(request_timeout=180), ops, chunk_size=2000, raise_on_error=False)
    print(f"pushed {ok} incidents to soc-incidents, {len(errors)} errors")


if __name__ == "__main__":
    main()
