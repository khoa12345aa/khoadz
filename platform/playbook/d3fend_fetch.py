"""Tải một lần bảng ánh xạ ATT&CK -> D3FEND chính thức (MITRE D3FEND API) cho mọi kỹ thuật ATT&CK mà luật dùng.

Nguồn: https://d3fend.mitre.org/api/offensive-technique/attack/<ID>.json
Kết quả rút gọn (mỗi kỹ thuật ATT&CK: danh sách kỹ thuật phòng thủ D3FEND, chiến thuật, artifact) ghi vào d3fend_map.json.
Chỉ chạy lại khi thêm kỹ thuật mới; playbook đọc file này, không gọi mạng.

  python d3fend_fetch.py
"""
from __future__ import annotations

import json
import re
import sys
import urllib.request
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
RULES = HERE.parent / "rules" / "detections"
OUT = HERE / "d3fend_map.json"
API = "https://d3fend.mitre.org/api/offensive-technique/attack/{}.json"
EXTRA = ["T1021.002", "T1003", "T1550.003", "T1048", "T1052", "T1114", "T1567.002"]  # các bước trong playbook chưa có luật riêng


def techniques() -> list[str]:
    ids = set(EXTRA)
    for p in RULES.glob("*.yml"):
        ids |= {m.upper() for m in re.findall(r"attack\.(t\d{4}(?:\.\d{3})?)", p.read_text(encoding="utf-8"))}
    return sorted(ids)


def fetch(tid: str) -> list[dict]:
    req = urllib.request.Request(API.format(tid), headers={"User-Agent": "soc-ueba-d3fend-fetch"})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = json.load(r)
    seen = {}
    for b in data["off_to_def"]["results"]["bindings"]:
        if "def_tech_id" not in b:
            continue
        v = lambda k: b.get(k, {}).get("value")  # noqa: E731
        key = v("def_tech_id")
        e = seen.setdefault(key, {"id": key, "label": v("def_tech_label"), "tactic": v("def_tactic_label"), "artifacts": set()})
        if v("def_artifact_label"):
            e["artifacts"].add(v("def_artifact_label"))
    return sorted(({**e, "artifacts": sorted(e["artifacts"])} for e in seen.values()), key=lambda e: e["id"])


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    out = {"_meta": {"source": API.format("<ATT&CK ID>"), "fetched": date.today().isoformat(),
                     "note": "MITRE D3FEND, rút gọn: kỹ thuật phòng thủ, chiến thuật, artifact"}, "map": {}}
    for tid in techniques():
        out["map"][tid] = fetch(tid)
        print(tid, len(out["map"][tid]), flush=True)
    OUT.write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print("->", OUT)


if __name__ == "__main__":
    main()
