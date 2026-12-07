"""Chọn ngưỡng cho các luật `gte: auto` CHỈ theo lưu lượng cảnh báo ở giai đoạn train, không dùng nhãn.

Với mỗi luật và mỗi ngưỡng ứng viên: allowlist = thực thể vượt ngưỡng trong >= `allowlist_min_share` số ngày train
(hành vi lặp lại hằng ngày, coi là đã biết); lưu lượng = số cảnh báo/ngày trên train sau khi bỏ allowlist.
Chọn ngưỡng nhỏ nhất có lưu lượng <= `tuning.max_alerts_per_day`. Không ứng viên nào đạt thì lấy ứng viên lớn nhất
và đánh dấu over_budget. Allowlist chỉ lưu mã băm của thực thể.

  python tune.py        -> thresholds.json
"""
from __future__ import annotations

import json
import math
import sys
from datetime import datetime, timezone

import datasets as D
import engine as E


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    rules = E.load_rules(thresholds=None)
    out, private = {}, {}
    for product in ("lanl", "cert"):
        rs = [r for r in rules.values() if r.logsource["product"] == product and r.corr["condition"]["gte"] == "auto"]
        frames = D.load(product, {r.logsource["service"] for r in rs})
        span = D.SPLITS[product]["train"]
        days = D.n_days(span)
        for r in rs:
            s = E.scores(r, frames[r.logsource["service"]], span)
            tun = r.extra["tuning"]
            min_days = math.ceil(tun.get("allowlist_min_share", 1.0) * days)
            vols, allows = {}, {}
            for c in tun["candidates"]:
                allows[c] = E.allowlist_from(s, r.entity, c, min_days) if "allowlist_min_share" in tun else set()
                hit = s[s["value"] >= c]
                hit = hit[~hit[r.entity].astype(str).map(E.entity_hash).isin(allows[c])]
                vols[c] = float(len(hit) / days)
            ok = [c for c in tun["candidates"] if vols[c] <= tun["max_alerts_per_day"]]
            pick = ok[0] if ok else tun["candidates"][-1]
            out[r.name] = {"threshold": pick, "train_alerts_per_day": round(vols[pick], 3), "over_budget": not ok,
                           "budget": tun["max_alerts_per_day"], "train_days": list(span), "allowlist_min_days": min_days,
                           "allowlist_size": len(allows[pick])}
            if product == "cert":  # mã nhân viên CERT (dù đã băm) không đưa vào repo: lưu ở data/processed (gitignore)
                private[r.name] = sorted(allows[pick])
            else:
                out[r.name]["allowlist"] = sorted(allows[pick])
            print(f"{r.name:34s} gte {pick:<5} train {vols[pick]:6.2f}/day  allowlist {len(allows[pick]):4d}"
                  f"{'  OVER BUDGET' if not ok else ''}", flush=True)
    E.THRESHOLDS.write_text(json.dumps({"_meta": {"chosen_on": "train only, alert volume, no labels",
                                                  "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d")}, **out},
                                       indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    E.PRIVATE_ALLOWLIST.write_text(json.dumps(private, indent=2), encoding="utf-8")
    print(f"-> {E.THRESHOLDS}, {E.PRIVATE_ALLOWLIST}")


if __name__ == "__main__":
    main()
