"""MTTD theo incident (giai đoạn 3–4) và MTTA/MTTR/thời gian chờ lead (giai đoạn 5) theo giờ phát lại.

MTTD: từ sự kiện độc hại đầu tiên tới lúc incident chứa thực thể đó hiện ra (cuối ngày incident, vì điểm rủi ro tính theo ngày).
  LANL, tài khoản được coi là có trong incident nếu là thực thể của hàng đợi 25 tài khoản, hoặc nằm trong chuỗi
  (tài khoản liên quan) của một incident máy nguồn trong hàng đợi 5 máy.
  - mức tài khoản-ngày: mốc = sự kiện red team đầu tiên trong ngày; chỉ tính nếu có incident cùng ngày;
  - mức tài khoản: mốc = sự kiện red team đầu tiên của tài khoản trong tập; phát hiện = incident đầu tiên từ ngày đó, trong tập.
  CERT, mức insider: mốc = sự kiện độc hại đầu tiên của insider trong tập; phát hiện = incident đầu tiên của nhân viên từ ngày đó.
MTTA/MTTR: đọc soc-incidents (tài khoản soc_pipeline), tính bằng approval.response_times(); chỉ có số khi đã có người xử lý
incident trên web ở chế độ phát lại.
Nhãn chỉ dùng để đo. CERT chỉ ghi số tổng hợp.

  python soc_times_v3.py [--es]     -> ml/reports/soc_times_v3.md, .json (--es: thêm MTTA/MTTR từ soc-incidents)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PLAYBOOKS = ROOT / "ml" / "data" / "processed" / "playbooks_v3.jsonl"
REPORTS = ROOT / "ml" / "reports"
sys.path.insert(0, str(ROOT / "platform" / "rules"))
sys.path.insert(0, str(ROOT / "platform" / "api"))
import datasets as D  # noqa: E402

DAY = 86400


def listed(incs: list[dict], product: str) -> dict[str, list[int]]:
    """thực thể (tài khoản/nhân viên) -> các ngày có incident chứa nó."""
    out: dict[str, set] = {}
    for i in incs:
        if i["event"]["dataset"] != product:
            continue
        ents = [i["entity"]["id"]] if i["entity"]["type"] == "user" else list((i.get("playbook") or {}).get("chain", {}).get("accounts") or [])
        for e in ents:
            out.setdefault(e, set()).add(i["day"])
    return {k: sorted(v) for k, v in out.items()}


def stat(v: list[float], total: int) -> dict:
    h = np.array(v) / 3600
    return {"detected": len(v), "total": total, "median_hours": round(float(np.median(h)), 2) if len(h) else None,
            "p90_hours": round(float(np.percentile(h, 90)), 2) if len(h) else None}


def mttd(events, days: dict[str, list[int]], span: tuple[int, int], user_day: bool) -> dict:
    """events: DataFrame user, ts (giây). Trả thống kê độ trễ phát hiện (giờ)."""
    lo, hi = span
    ev = events[(events["ts"] >= lo * DAY) & (events["ts"] < (hi + 1) * DAY)].copy()
    ev["day"] = (ev["ts"] // DAY).astype(int)
    keys = ["user", "day"] if user_day else ["user"]
    first = ev.sort_values("ts").drop_duplicates(keys)
    out = []
    for r in first.itertuples(index=False):
        ds = days.get(r.user, [])
        hit = [d for d in ds if (d == r.day if user_day else r.day <= d <= hi)]
        if hit:
            out.append((min(hit) + 1) * DAY - r.ts)
    return stat(out, len(first))


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("--es", action="store_true")
    a = ap.parse_args()
    incs = [json.loads(x) for x in PLAYBOOKS.read_text(encoding="utf-8").splitlines() if x.strip()]
    import labels  # chỉ để đo
    import pandas as pd
    raw = pd.read_csv(labels.RAW / "redteam.txt.gz", header=None, names=["time", "user", "src", "dst"])
    lanl_ev = pd.DataFrame({"user": raw["user"], "ts": raw["time"].astype(float)})  # chỉ dùng trong khoảng ngày của tập (<= 29)
    cert_ev = labels.cert_events()
    lanl_days, cert_days = listed(incs, "lanl"), listed(incs, "cert")
    res = {}
    for split in ("val", "test"):
        res[split] = {
            "lanl_user_day": mttd(lanl_ev, lanl_days, D.SPLITS["lanl"][split], True),
            "lanl_account": mttd(lanl_ev, lanl_days, D.SPLITS["lanl"][split], False),
            "cert_insider": mttd(cert_ev, cert_days, D.SPLITS["cert"][split], False),
        }
        print(split, res[split], flush=True)
    if a.es:
        import approval as AP
        sys.path.insert(0, str(ROOT / "platform" / "siem"))
        from setup_siem import connect
        es = connect("soc_pipeline", os.environ["SOC_PIPELINE_PASSWORD"])
        docs, after = [], None
        while True:
            r = es.search(index="soc-incidents", size=1000, sort=[{"incident_id": "asc"}], query={"match_all": {}},
                          source=["visible_at", "status", "verdict", "actions"], **({"search_after": after} if after else {}))
            h = r["hits"]["hits"]
            docs += [x["_source"] for x in h]
            if len(h) < 1000:
                break
            after = h[-1]["sort"]
        res["response"] = AP.response_times(docs)
        print("response", res["response"])
    (REPORTS / "soc_times_v3.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    write_report(res)


def write_report(res: dict):
    f = lambda v: "—" if v is None else f"{v:.2f}".replace(".", ",")  # noqa: E731
    L = ["# MTTD theo incident, MTTA/MTTR (tự sinh bởi platform/risk/soc_times_v3.py)", "",
         "MTTD: từ sự kiện độc hại đầu tiên tới lúc incident chứa thực thể hiện ra. Điểm rủi ro tính theo ngày nên incident chỉ hiện ra "
         "ở cuối ngày: MTTD theo incident vì vậy dài hơn MTTD của cảnh báo theo giờ (ml/reports/soc_times.md, mô hình v1). "
         "LANL: tài khoản của hàng đợi 25 tài khoản/ngày hoặc trong chuỗi của 5 máy nguồn/ngày. Test đã xem.", "",
         "Số phát hiện có thể lệch nhẹ so với ml/reports/risk_v3.md: ở đây tài khoản của máy nguồn lấy từ chuỗi playbook "
         "(risk_v3 dùng danh sách của lanl_pivot.py), và mức tài khoản/insider tính incident ở bất kỳ ngày nào từ sự kiện đầu tiên "
         "(risk_v3 chỉ tính incident đúng ngày độc hại).", "",
         "| tập | mức | phát hiện | MTTD trung vị (giờ) | MTTD p90 (giờ) |", "|---|---|---|---|---|"]
    names = {"lanl_user_day": "LANL, tài khoản-ngày", "lanl_account": "LANL, tài khoản", "cert_insider": "CERT r4.2, insider"}
    for s in ("val", "test"):
        for k, n in names.items():
            x = res[s][k]
            L.append(f"| {'validation' if s == 'val' else 'test (đã xem)'} | {n} | {x['detected']}/{x['total']} | {f(x['median_hours'])} | {f(x['p90_hours'])} |")
    L += ["", "## MTTA, MTTR, thời gian chờ lead", ""]
    r = res.get("response")
    if not r:
        L.append("Chưa đọc soc-incidents (chạy với --es).")
    else:
        L += ["Theo giờ phát lại, mốc là lúc incident hiện ra. Chỉ tính các bước làm trên web ở chế độ phát lại.", "",
              "| chỉ số | số incident/hành động | trung vị (giờ) |", "|---|---|---|",
              f"| MTTA (tới bước đầu tiên của người) | {r['mtta']['n']} | {f(r['mtta']['median_hours'])} |",
              f"| MTTR (tới kết luận, incident đã đóng) | {r['mttr']['n']} | {f(r['mttr']['median_hours'])} |",
              f"| Chờ lead duyệt | {r['approval_wait']['n']} | {f(r['approval_wait']['median_hours'])} |"]
        if r["mtta"]["n"] == 0:
            L += ["", "Chưa có incident nào được xử lý trên web nên chưa có số đo. Số sẽ có sau khi analyst và lead xử lý incident "
                  "ở chế độ phát lại (ví dụ trong buổi demo); không tự tạo số liệu giả."]
    (REPORTS / "soc_times_v3.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
