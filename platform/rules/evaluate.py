"""Đo các luật trên validation (và test, ghi rõ "đã xem"), với ngưỡng và allowlist đã chọn trên train.

Mỗi luật: số cảnh báo/ngày, precision (cảnh báo trúng thực thể-ngày độc hại), số thực thể-ngày độc hại bắt được,
số tài khoản/insider bắt được. Gộp mọi luật: lượng việc/ngày và số tài khoản/insider bắt được khi CHỈ dùng luật.
CERT chỉ ghi chỉ số tổng hợp (giấy phép). Chẩn đoán: số thực thể độc hại nằm trong allowlist (allowlist chọn không dùng nhãn).

  python evaluate.py              -> ml/reports/rules_eval.md, rules_eval.json
  python evaluate.py --push       và ghi cảnh báo vào index soc-alerts (tài khoản soc_pipeline)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd

import datasets as D
import engine as E
import labels

HERE = Path(__file__).resolve().parent
REPORTS = HERE.parents[1] / "ml" / "reports"
NS = uuid.UUID("0b7d6a52-3c1e-4e0f-9a8b-7c6d5e4f3a21")
LANL_BASE = datetime(2026, 10, 1, tzinfo=timezone.utc)
CERT_BASE = datetime(2010, 1, 1, tzinfo=timezone.utc)


def run_all(rules: dict[str, E.Rule]) -> dict[str, pd.DataFrame]:
    """Cảnh báo của mọi luật trên toàn bộ ngày đánh giá (train, validation, test) theo từng sản phẩm."""
    out = {}
    for product in ("lanl", "cert"):
        rs = [r for r in rules.values() if r.logsource["product"] == product]
        frames = D.load(product, {r.logsource["service"] for r in rs})
        sp = D.SPLITS[product]
        span = (sp["train"][0], sp["test"][1])
        parts = []
        for r in rs:
            a = E.alerts(r, frames[r.logsource["service"]], span, ioc=set())
            a["entity_type"] = r.entity
            parts.append(a)
        out[product] = pd.concat(parts, ignore_index=True)
    return out


def split_of(day: int, sp: dict) -> str | None:
    for k, (a, b) in sp.items():
        if a <= day <= b:
            return k
    return None


def metrics(a: pd.DataFrame, truth: dict[str, set], sp: dict, rules: dict) -> tuple[list[dict], dict]:
    a = a.assign(split=a["day"].map(lambda d: split_of(int(d), sp)))
    a["tp"] = [(e, int(d)) in truth.get(t, set()) for e, d, t in zip(a["entity"], a["day"], a["entity_type"])]
    rows, total = [], {}
    for split in ("val", "test"):
        lo, hi = sp[split]
        days = hi - lo + 1
        x = a[a["split"] == split]
        for etype, ts in truth.items():
            bad = {(e, d) for e, d in ts if lo <= d <= hi}
            ents = {e for e, _ in bad}
            y = x[x["entity_type"] == etype]
            caught = {(e, int(d)) for e, d in zip(y["entity"], y["day"])} & bad
            ed = y.drop_duplicates(["entity", "day"])
            total[(split, etype)] = {"alerts": len(y), "alerts_per_day": round(len(y) / days, 2),
                                     "entity_days_per_day": round(len(ed) / days, 2), "bad_entity_days": len(bad),
                                     "caught_entity_days": len(caught), "bad_entities": len(ents),
                                     "caught_entities": len({e for e, _ in caught})}
        for name, r in rules.items():
            y = x[x["rule"] == name]
            ts = truth.get(r.entity, set())
            bad = {(e, d) for e, d in ts if lo <= d <= hi}
            caught = {(e, int(d)) for e, d in zip(y["entity"], y["day"])} & bad
            rows.append({"split": split, "rule": name, "entity": r.entity, "alerts": len(y), "per_day": round(len(y) / days, 2),
                         "tp": int(y["tp"].sum()), "precision": round(y["tp"].mean(), 3) if len(y) else None,
                         "caught_entity_days": len(caught), "bad_entity_days": len(bad),
                         "caught_entities": len({e for e, _ in caught}), "bad_entities": len({e for e, _ in bad})})
    return rows, total


def allowlisted_bad(rules: dict, truth: dict[str, set]) -> dict[str, int]:
    """Chẩn đoán: số thực thể độc hại (bất kỳ ngày nào) có mã băm trong allowlist của luật."""
    out = {}
    for name, r in rules.items():
        bad = {E.entity_hash(e) for e, _ in truth.get(r.entity, set())}
        n = len(bad & r.allowlist)
        if n:
            out[name] = n
    return out


def push(alerts: dict[str, pd.DataFrame], rules: dict):
    sys.path.insert(0, str(HERE.parent / "siem"))
    from elasticsearch.helpers import bulk
    from setup_siem import connect

    es = connect("soc_pipeline", os.environ["SOC_PIPELINE_PASSWORD"])

    def docs():
        for product, a in alerts.items():
            base = LANL_BASE if product == "lanl" else CERT_BASE
            for row in a.itertuples(index=False):
                r = rules[row.rule]
                hour = int(row.hour) if "hour" in a.columns and pd.notna(row.hour) else None
                ts = base + timedelta(days=int(row.day), hours=hour or 0)
                aid = str(uuid.uuid5(NS, f"{row.rule}|{row.entity}|{row.day}|{hour}"))
                ent = {"user.name": "user", "source.address": "host"}[r.entity]
                yield {"_index": "soc-alerts", "_id": aid, "_source": {
                    "@timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "alert_id": aid,
                    "entity": {"type": ent, "id": row.entity}, "event": {"dataset": f"{product}.{r.logsource['service']}"},
                    "rule": {"id": r.name, "name": r.title, "type": "sigma-" + r.corr["type"], "severity": r.level},
                    **({"user": {"name": row.entity}} if ent == "user" else {"source": {"address": row.entity}}),
                    "threat": {"tactic": {"name": r.tactics}, "technique": {"id": r.techniques}},
                    "count": int(row.value), "evidence": json.loads(row.group)}}

    ok, errors = bulk(es.options(request_timeout=180), docs(), chunk_size=2000, raise_on_error=False)
    print(f"pushed {ok} alerts to soc-alerts, {len(errors)} errors")


def fmt(v) -> str:
    return "—" if v is None else f"{v:.1%}" if isinstance(v, float) else f"{v:,}"


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("--push", action="store_true")
    a = ap.parse_args()
    rules = E.load_rules()
    tuned = json.loads(E.THRESHOLDS.read_text(encoding="utf-8"))
    alerts = run_all(rules)
    truth = {"lanl": labels.lanl(), "cert": labels.cert()}
    res = {}
    for product in ("lanl", "cert"):
        rs = {k: r for k, r in rules.items() if r.logsource["product"] == product}
        rows, total = metrics(alerts[product], truth[product], D.SPLITS[product], rs)
        res[product] = {"rules": rows, "total": {f"{s}|{e}": v for (s, e), v in total.items()},
                        "allowlisted_bad": allowlisted_bad(rs, truth[product])}
    (REPORTS / "rules_eval.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")

    names = {"user.name": "tài khoản", "source.address": "máy nguồn"}
    L = ["# Đánh giá luật phát hiện (tự sinh bởi platform/rules/evaluate.py)", "",
         "Ngưỡng và allowlist chọn **chỉ trên train, theo lưu lượng cảnh báo** (tune.py, không dùng nhãn). "
         "LANL: train ngày 2–7, validation 8–19, test 20–29 (**đã xem**), chạy trên toàn bộ log (1,05 tỷ sự kiện), không phải mẫu. "
         "CERT r4.2: train 02–06/2010, validation 07–08/2010, test từ 09/2010 (**đã xem**); chỉ chỉ số tổng hợp.", "",
         "Cảnh báo trúng = thực thể của cảnh báo có hoạt động red team (LANL) hoặc hoạt động độc hại của insider (CERT) trong cùng ngày.", ""]
    for product, title in (("lanl", "LANL"), ("cert", "CERT r4.2")):
        L += [f"## {title}", "", "### Gộp mọi luật (chỉ dùng luật, chưa có ML)", "",
              "| tập | thực thể | cảnh báo/ngày | thực thể-ngày/ngày | thực thể-ngày độc hại bắt được | thực thể độc hại bắt được |", "|---|---|---|---|---|---|"]
        for k, v in res[product]["total"].items():
            s, e = k.split("|")
            L.append(f"| {'validation' if s == 'val' else 'test (đã xem)'} | {names[e]} | {v['alerts_per_day']} | {v['entity_days_per_day']} | "
                     f"{v['caught_entity_days']}/{v['bad_entity_days']} | {v['caught_entities']}/{v['bad_entities']} |")
        L += ["", "### Từng luật (validation)", "",
              "| luật | thực thể | ngưỡng | allowlist | cảnh báo/ngày (train) | cảnh báo/ngày | precision | thực thể-ngày bắt | thực thể bắt |",
              "|---|---|---|---|---|---|---|---|---|"]
        for row in [x for x in res[product]["rules"] if x["split"] == "val"]:
            t = tuned.get(row["rule"], {})
            L.append(f"| {row['rule']} | {names[row['entity']]} | {rules[row['rule']].threshold} | {len(t.get('allowlist', []))} | "
                     f"{t.get('train_alerts_per_day', '—')} | {row['per_day']} | {fmt(row['precision'])} | "
                     f"{row['caught_entity_days']}/{row['bad_entity_days']} | {row['caught_entities']}/{row['bad_entities']} |")
        L += ["", "### Từng luật (test, đã xem)", "", "| luật | cảnh báo/ngày | precision | thực thể-ngày bắt | thực thể bắt |", "|---|---|---|---|---|"]
        for row in [x for x in res[product]["rules"] if x["split"] == "test"]:
            L.append(f"| {row['rule']} | {row['per_day']} | {fmt(row['precision'])} | {row['caught_entity_days']}/{row['bad_entity_days']} | "
                     f"{row['caught_entities']}/{row['bad_entities']} |")
        ab = res[product]["allowlisted_bad"]
        L += ["", "Chẩn đoán allowlist (dùng nhãn chỉ để báo cáo): " +
              (", ".join(f"{k}: {v} thực thể độc hại nằm trong allowlist" for k, v in ab.items()) if ab else "không thực thể độc hại nào nằm trong allowlist.") , ""]
    (REPORTS / "rules_eval.md").write_text("\n".join(L), encoding="utf-8")
    print("\n".join(L))
    if a.push:
        push(alerts, rules)


if __name__ == "__main__":
    main()
