"""MÔ PHỎNG vòng phản hồi IOC bằng phát lại (không phải vận hành thật): sau khi lead duyệt "chặn máy nguồn",
luật IOC bắt được bao nhiêu lần quay lại của red team, và tốn bao nhiêu cảnh báo lành tính.

Giả định lead (ghi rõ trong báo cáo):
  duyệt tất cả: lead duyệt mọi đề xuất block_host của playbook, ngay khi incident hiện ra (cuối ngày incident);
  duyệt đúng:   chỉ duyệt khi máy đúng là máy nguồn red team trong ngày (cận trên, lead không bao giờ sai).
IOC có hiệu lực từ ngày sau ngày incident, áp luật IOC thật (detections/lanl_ioc_source_activity.yml) trên log tới ngày 29.
Không dùng ngày 30–57 (dành cho test sạch). Nhãn chỉ dùng để giả lập "duyệt đúng" và để đo.

  python ioc_replay.py     -> ml/reports/ioc_replay.md, ioc_replay.json (cần ml/data/processed/playbooks_v3.jsonl)
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

import data_lanl
import datasets as D
import engine as E
import labels
from ioc import RULE, ioc_alerts

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PLAYBOOKS = ROOT / "ml" / "data" / "processed" / "playbooks_v3.jsonl"
REPORTS = ROOT / "ml" / "reports"
LAST = data_lanl.LAST_DAY


def proposals(split: tuple[int, int]) -> list[dict]:
    out = []
    for line in PLAYBOOKS.read_text(encoding="utf-8").splitlines():
        inc = json.loads(line)
        if inc["event"]["dataset"] != "lanl" or not split[0] <= inc["day"] <= split[1]:
            continue
        for a in inc.get("actions") or []:
            if a["type"] == "block_host":
                out.append({"host": a["target"], "day": inc["day"], "start": inc["day"] + 1, "entity": inc["entity"]["id"]})
    return out


def measure(al: pd.DataFrame, iocs: dict[str, int], red: pd.DataFrame, queued: set) -> dict:
    hit = pd.DataFrame([json.loads(g) for g in al["group"]]) if len(al) else pd.DataFrame(columns=["source.address", "user.name"])
    hit["day"] = al["day"].to_numpy() if len(al) else []
    keys = set(zip(hit["user.name"], hit["source.address"], hit["day"].astype(int))) if len(hit) else set()
    ret = red[red["src"].map(iocs).le(red["day"]) & red["src"].isin(iocs)]
    rk = set(zip(ret["user"], ret["src"], ret["day"]))
    caught = rk & keys
    red_keys = set(zip(red["user"], red["src"], red["day"]))
    benign = keys - red_keys
    first = min(iocs.values()) if iocs else LAST + 1
    days = max(LAST - first + 1, 1)
    caught_ud = {(u, d) for u, _, d in caught}
    return {"ioc_hosts": len(iocs), "red_ioc_hosts": len({h for h in iocs if h in set(red["src"])}),
            "red_returns_events": int(len(ret)), "red_returns_user_days": len({(u, d) for u, _, d in rk}),
            "caught_user_days": len(caught_ud), "caught_user_days_not_in_queue": len(caught_ud - queued),
            "ioc_alerts": len(keys), "benign_ioc_alerts": len(benign), "benign_per_day": round(len(benign) / days, 1)}


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    rules = E.load_rules()
    rule = rules[RULE]
    auth = data_lanl.auth()
    red = labels.lanl_events()
    red = red[red["day"] <= LAST]
    red_src_day = set(zip(red["src"], red["day"]))
    queued = set()
    for line in PLAYBOOKS.read_text(encoding="utf-8").splitlines():
        inc = json.loads(line)
        if inc["event"]["dataset"] == "lanl" and inc["entity"]["type"] == "user":
            queued.add((inc["entity"]["id"], inc["day"]))
    res = {}
    for split in ("val", "test"):
        props = proposals(D.SPLITS["lanl"][split])
        res[split] = {"proposals": len(props)}
        for policy in ("all", "correct"):
            iocs = {}
            for p in props:
                if policy == "correct" and (p["host"], p["day"]) not in red_src_day:
                    continue
                iocs[p["host"]] = min(p["start"], iocs.get(p["host"], p["start"]))
            al = ioc_alerts(rule, auth, iocs)
            res[split][policy] = measure(al, iocs, red, queued)
            print(split, policy, res[split][policy], flush=True)
    (REPORTS / "ioc_replay.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    write_report(res)


def write_report(res: dict):
    L = ["# Mô phỏng vòng phản hồi IOC bằng phát lại (tự sinh bởi platform/rules/ioc_replay.py)", "",
         "**Đây là mô phỏng**, không phải vận hành thật: giả định cách lead duyệt rồi phát lại log LANL tới ngày 29 "
         "(không dùng ngày 30–57 của test sạch). IOC lấy từ đề xuất block_host của playbook (giai đoạn 4) cho incident trong tập, "
         "có hiệu lực từ ngày sau ngày incident; luật IOC là luật thật trong `detections/`.", "",
         "- **duyệt tất cả**: lead duyệt mọi đề xuất chặn máy;",
         "- **duyệt đúng**: lead chỉ duyệt khi máy đúng là máy nguồn red team trong ngày incident (cận trên).", "",
         "Lần quay lại = sự kiện red team từ máy đã thành IOC, vào ngày IOC có hiệu lực hoặc sau đó.", "",
         "| tập | cách duyệt | đề xuất chặn | máy IOC | máy IOC là máy red team | lần quay lại (sự kiện) | tài khoản-ngày quay lại | tài khoản-ngày bị IOC bắt | trong đó không có trong hàng đợi tài khoản | cảnh báo IOC lành tính | lành tính/ngày |",
         "|---|---|---|---|---|---|---|---|---|---|---|"]
    for s in ("val", "test"):
        for p, name in (("all", "duyệt tất cả"), ("correct", "duyệt đúng")):
            x = res[s][p]
            L.append(f"| {'validation' if s == 'val' else 'test (đã xem)'} | {name} | {res[s]['proposals']} | {x['ioc_hosts']} | {x['red_ioc_hosts']} | "
                     f"{x['red_returns_events']} | {x['red_returns_user_days']} | {x['caught_user_days']} | {x['caught_user_days_not_in_queue']} | "
                     f"{x['benign_ioc_alerts']} | {x['benign_per_day']} |")
    va, vc, ta = res["val"]["all"], res["val"]["correct"], res["test"]["all"]
    L += ["", "## Nhận xét", "",
          f"- Validation, duyệt đúng: {vc['ioc_hosts']} máy IOC bắt {vc['caught_user_days']}/{vc['red_returns_user_days']} tài khoản-ngày "
          f"red team quay lại, {vc['caught_user_days_not_in_queue']} trong số đó không nằm trong hàng đợi 25 tài khoản/ngày; "
          f"giá {vc['benign_per_day']} cảnh báo lành tính/ngày.",
          f"- Validation, duyệt tất cả: {va['ioc_hosts'] - va['red_ioc_hosts']}/{va['ioc_hosts']} máy IOC là máy lành tính, sinh "
          f"{va['benign_per_day']} cảnh báo lành tính/ngày. Đề xuất chặn của playbook không đủ chính xác để biến thẳng thành IOC: "
          "bước lead duyệt là cần thiết, không phải hình thức.",
          f"- Test (đã xem): {ta['ioc_hosts']} máy IOC, không máy nào là máy red team, không có lần quay lại để bắt; "
          "kết quả vòng IOC dựa trên một máy duy nhất ở validation, chưa đủ để khái quát."]
    (REPORTS / "ioc_replay.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
