"""Playbook điều tra cho incident của giai đoạn 3, kèm hành động đề xuất gắn mã MITRE D3FEND. Không tự thực thi.

LANL: chuỗi di chuyển ngang (lanl_chain.py). CERT: dòng thời gian nội gián theo pha (cert_timeline.py).
Hành động có tác động (chặn máy, thu hồi thông tin xác thực, khoá tài khoản, chặn USB/lưu lượng ra) chỉ được đề xuất khi
độ tin cậy >= ngưỡng; dưới ngưỡng chỉ đề xuất theo dõi. Mọi hành động ở trạng thái "proposed": cần lead duyệt (giai đoạn 5).
Mỗi hành động gắn một kỹ thuật ATT&CK và một kỹ thuật D3FEND; check_actions() bảo đảm mã D3FEND nằm trong ánh xạ
chính thức của kỹ thuật ATT&CK đó (d3fend_map.json).

Ngưỡng chọn trên validation: ngưỡng nhỏ nhất để tỉ lệ incident lành tính bị đề xuất hành động có tác động <= 10%.
Nhãn chỉ dùng để chọn ngưỡng và đo (validation), test ghi là đã xem.

  python playbook.py [--push]    -> ml/reports/playbook_eval.md, .json; --push ghi playbook + actions vào soc-incidents
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PROC = ROOT / "ml" / "data" / "processed"
REPORTS = ROOT / "ml" / "reports"
INCIDENTS = PROC / "risk_incidents_v3.jsonl"
D3FEND = json.loads((HERE / "d3fend_map.json").read_text(encoding="utf-8"))["map"]
sys.path.insert(0, str(ROOT / "platform" / "rules"))
import datasets as D  # noqa: E402
import engine as E  # noqa: E402

NS = uuid.UUID("5d1c2b3a-4e5f-4a6b-8c7d-9e0f1a2b3c4d")
BENIGN_MAX = 0.10
MAX_ACTION_TARGETS = 10

# loại hành động -> (kỹ thuật ATT&CK, kỹ thuật D3FEND, có tác động, mô tả)
ACTIONS = {
    "block_host": ("T1021", "D3-NTF", True, "Chặn lưu lượng mạng của máy nguồn"),
    "revoke_credentials": ("T1550", "D3-CR", True, "Thu hồi thông tin xác thực (vé Kerberos, hash) của tài khoản"),
    "lock_account": ("T1078", "D3-AL", True, "Khoá tài khoản"),
    "restrict_usb": ("T1052.001", "D3-IOPR", True, "Chặn cổng USB trên máy của nhân viên"),
    "block_outbound": ("T1567", "D3-OTF", True, "Lọc lưu lượng ra ngoài tới domain hiếm"),
    "filter_email": ("T1114", "D3-EF", True, "Lọc email kèm tệp gửi ra ngoài công ty"),
    "monitor_account": ("T1078", "D3-DAM", False, "Theo dõi hoạt động của tài khoản"),
    "monitor_host": ("T1021", "D3-CAA", False, "Theo dõi các kết nối từ máy"),
}
LANL_BASE_TECH = ["T1021", "T1078", "T1550"]
CERT_BASE_TECH = ["T1078", "T1052.001", "T1567", "T1114"]


def check_actions(actions: list[dict]) -> None:
    """Mã D3FEND của mỗi hành động phải nằm trong ánh xạ chính thức của kỹ thuật ATT&CK gắn với nó."""
    for a in actions:
        ids = {d["id"] for d in D3FEND.get(a["attack"], [])}
        if a["d3fend"] not in ids:
            raise ValueError(f"{a['type']}: {a['d3fend']} không nằm trong ánh xạ D3FEND của {a['attack']}")


def action(inc: dict, kind: str, target: str, note: str) -> dict:
    attack, d3, impact, label = ACTIONS[kind]
    return {"action_id": str(uuid.uuid5(NS, f"{inc['incident_id']}|{kind}|{target}")), "type": kind, "target": target,
            "attack": attack, "d3fend": d3, "d3fend_label": next(d["label"] for d in D3FEND[attack] if d["id"] == d3),
            "impact": impact, "status": "proposed", "description": label,
            "proposed": {"by": "playbook", "at": inc["visible_at"], "note": note}}


def techniques(inc: dict, rules: dict, base: list[str]) -> list[str]:
    t = set(base)
    for r in inc.get("contributors", {}).get("rules", []):
        if r in rules:
            t |= {x.upper() for x in rules[r].techniques}
    return sorted(t)


def lanl_playbook(inc: dict, chains, rules: dict, tau: float) -> dict:
    ent = inc["entity"]
    c = chains.for_host(ent["id"], inc["day"]) if ent["type"] == "host" else chains.for_user(ent["id"], inc["day"])
    strong = c.pivot is not None and c.confidence >= tau
    acts = []
    if strong:
        acts.append(action(inc, "block_host", c.pivot, f"độ tin cậy {c.confidence:.3f} >= {tau}"))
        acts += [action(inc, "revoke_credentials", u, "tài khoản đăng nhập lần đầu từ máy pivot") for u in c.accounts[:MAX_ACTION_TARGETS]]
    else:
        if c.pivot:
            acts.append(action(inc, "monitor_host", c.pivot, f"độ tin cậy {c.confidence:.3f} < {tau}"))
        acts += [action(inc, "monitor_account", u, "chưa đủ độ tin cậy để chặn") for u in c.accounts[:MAX_ACTION_TARGETS]]
    steps = [
        f"Xác nhận máy nguồn {c.pivot}: các tài khoản đăng nhập lần đầu từ máy này trong ngày" if c.pivot else
        "Không có máy nguồn mới: kiểm tra các máy đích mới của tài khoản",
        f"Rà {c.n_accounts} tài khoản liên quan: chủ sở hữu, thời điểm, kiểu xác thực (NTLM trên cặp máy mới là dấu hiệu pass-the-hash)",
        f"Kiểm tra {len(c.hop1)} máy bị chạm ở bước 1 và {len(c.hop2)} máy ở bước 2 (bán kính ảnh hưởng)",
        "Đối chiếu với các incident cùng máy nguồn trong 7 ngày trước",
    ]
    pb = {"kind": "lanl_lateral_movement", "attack": techniques(inc, rules, LANL_BASE_TECH),
          "chain": {"pivot": c.pivot, "accounts": c.accounts, "hop1": c.hop1, "hop2": c.hop2,
                    "n_accounts": c.n_accounts, "n_hosts": c.n_hosts, "score": round(c.score, 4)},
          "confidence": round(c.confidence, 4), "threshold": tau, "containment": strong, "notes": c.notes, "steps": steps}
    return {"playbook": pb, "actions": acts}


def cert_playbook(inc: dict, tls, rules: dict, tau: int) -> dict:
    user = inc["entity"]["id"]
    t = tls.for_user(user, inc["day"])
    strong = t.confidence >= tau
    acts = []
    if strong:
        if "usb" in t.channels:
            acts.append(action(inc, "restrict_usb", user, "bước mới qua USB"))
        if "web" in t.channels:
            acts.append(action(inc, "block_outbound", user, "bước mới tới domain hiếm"))
        if "email" in t.channels:
            acts.append(action(inc, "filter_email", user, "bước mới gửi email kèm tệp ra ngoài"))
        acts.append(action(inc, "lock_account", user, f"{t.confidence} pha có bước mới >= {tau}"))
    else:
        acts.append(action(inc, "monitor_account", user, f"{t.confidence} pha có bước mới < {tau}"))
    steps = ["Xem dòng thời gian 7 ngày, ưu tiên các bước đánh dấu mới so với 30 ngày trước của chính nhân viên",
             "Truy cập: đăng nhập ngoài giờ, máy lạ", "Chuẩn bị: domain hiếm (tìm việc, lưu trữ đám mây, công cụ)",
             "Cài đặt: USB, file thực thi", "Đưa dữ liệu ra: chép file ra USB, email kèm tệp ra ngoài",
             "Trao đổi với quản lý trực tiếp trước khi khoá tài khoản"]
    pb = {"kind": "cert_insider_timeline", "attack": techniques(inc, rules, CERT_BASE_TECH), "timeline": t.steps,
          "new_phases": t.new_phases, "confidence": t.confidence, "threshold": tau, "containment": strong, "steps": steps}
    return {"playbook": pb, "actions": acts}


def is_bad(inc: dict, truth: dict) -> bool:
    key = "user.name" if inc["entity"]["type"] == "user" else "source.address"
    return (inc["entity"]["id"], inc["day"]) in truth[inc["event"]["dataset"]].get(key, set())


def pick_threshold(conf: np.ndarray, bad: np.ndarray, grid) -> float:
    """Ngưỡng nhỏ nhất để tỉ lệ incident lành tính bị đề xuất hành động có tác động <= BENIGN_MAX (validation)."""
    for t in sorted(grid):
        if (~bad).sum() == 0 or (conf[~bad] >= t).mean() <= BENIGN_MAX:
            return t
    return max(grid)


def containment_stats(conf, bad, tau) -> dict:
    s = conf >= tau
    return {"incidents": int(len(conf)), "bad_incidents": int(bad.sum()),
            "bad_contained": int((s & bad).sum()), "benign_contained": int((s & ~bad).sum()),
            "benign_contained_rate": round(float((s & ~bad).sum() / max((~bad).sum(), 1)), 4)}


def chain_quality(incs: list[dict], out: dict, red: pd.DataFrame) -> dict:
    """Trên incident LANL độc hại có pivot: pivot đúng, tài khoản liên quan đúng, máy bước 1 đúng."""
    by = red.groupby(["src", "day"])
    red_users_day = red.groupby("day")["user"].apply(set).to_dict()
    n = piv_ok = 0
    prec, rec, hop_rec = [], [], []
    for inc in incs:
        ch = out[inc["incident_id"]]["playbook"]["chain"]
        if ch["pivot"] is None:
            continue
        n += 1
        d = inc["day"]
        if (ch["pivot"], d) in by.groups:
            piv_ok += 1
            g = by.get_group((ch["pivot"], d))
            tu, td = set(g["user"]), set(g["dst"]) - {ch["pivot"]}
            rec.append(len(set(ch["accounts"]) & tu) / len(tu))
            if td:
                hop_rec.append(len(set(ch["hop1"]) & td) / len(td))
        if ch["accounts"]:
            prec.append(len(set(ch["accounts"]) & red_users_day.get(d, set())) / len(ch["accounts"]))
    m = lambda x: round(float(np.mean(x)), 3) if x else None  # noqa: E731
    return {"bad_incidents_with_pivot": n, "pivot_is_red_source": piv_ok, "account_precision": m(prec),
            "account_recall": m(rec), "hop1_recall": m(hop_rec)}


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("--push", action="store_true")
    a = ap.parse_args()
    from cert_timeline import CertTimelines, steps_table
    from lanl_chain import LanlChains, edges

    incs = [json.loads(x) for x in INCIDENTS.read_text(encoding="utf-8").splitlines() if x.strip()]
    rules = E.load_rules()
    chains = LanlChains(edges())
    print("lanl graph ready", flush=True)
    tls = CertTimelines(steps_table())
    print("cert steps ready", flush=True)
    import labels  # chỉ để chọn ngưỡng và đo
    truth = {"lanl": labels.lanl(), "cert": labels.cert()}
    red = labels.lanl_events()

    res, out = {}, {}
    for product, build, grid in (("lanl", lambda i, t: lanl_playbook(i, chains, rules, t), [0.9, 0.95, 0.98, 0.99, 0.995, 0.999, 1.01]),
                                 ("cert", lambda i, t: cert_playbook(i, tls, rules, t), [1, 2, 3, 4, 5])):
        sp = D.SPLITS[product]
        mine = [i for i in incs if i["event"]["dataset"] == product]
        tmp = {i["incident_id"]: build(i, max(grid)) for i in mine}  # độ tin cậy không phụ thuộc ngưỡng
        conf = {k: v["playbook"]["confidence"] for k, v in tmp.items()}
        part = {}
        for split in ("val", "test"):
            xs = [i for i in mine if sp[split][0] <= i["day"] <= sp[split][1]]
            part[split] = (np.array([conf[i["incident_id"]] for i in xs], float), np.array([is_bad(i, truth) for i in xs]), xs)
        tau = pick_threshold(part["val"][0], part["val"][1], grid)
        for i in mine:
            out[i["incident_id"]] = build(i, tau)
            check_actions(out[i["incident_id"]]["actions"])
        res[product] = {"threshold": tau, "grid": grid}
        for split, (c, b, xs) in part.items():
            res[product][split] = containment_stats(c, b, tau)
            if product == "lanl":
                res[product][split]["chain"] = chain_quality([i for i, bb in zip(xs, b) if bb], out, red)
        print(product, res[product], flush=True)

    acts = [x for v in out.values() for x in v["actions"]]
    res["actions"] = {"total": len(acts), "by_type": pd.Series([x["type"] for x in acts]).value_counts().to_dict(),
                      "d3fend_checked": len(acts)}
    (REPORTS / "playbook_eval.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    write_report(res)
    if a.push:
        push(incs, out)


def write_report(res: dict):
    L = ["# Playbook điều tra và D3FEND (tự sinh bởi platform/playbook/playbook.py)", "",
         "Playbook dựng cho mọi incident của giai đoạn 3 (cách luật + ML), chỉ với log tới hết ngày của incident, không đọc nhãn. "
         "Hành động có tác động chỉ được đề xuất khi độ tin cậy >= ngưỡng; ngưỡng chọn trên validation: nhỏ nhất để tỉ lệ incident "
         f"lành tính bị đề xuất hành động có tác động <= {BENIGN_MAX:.0%}. Không hành động nào tự thực thi. Test đã xem. CERT chỉ ghi số tổng hợp.", "",
         "| bộ dữ liệu | ngưỡng | tập | incident | incident độc hại | độc hại được đề xuất chặn | lành tính bị đề xuất chặn | tỉ lệ lành tính bị đề xuất chặn |",
         "|---|---|---|---|---|---|---|---|"]
    for p, name in (("lanl", "LANL (độ tin cậy: phân vị chuỗi so với train)"), ("cert", "CERT r4.2 (số pha có bước mới)")):
        for s in ("val", "test"):
            x = res[p][s]
            L.append(f"| {name} | {res[p]['threshold']} | {'validation' if s == 'val' else 'test (đã xem)'} | {x['incidents']} | {x['bad_incidents']} | "
                     f"{x['bad_contained']} | {x['benign_contained']} | {x['benign_contained_rate']:.1%} |")
    L += ["", "## Chuỗi LANL trên incident độc hại", "",
          "| tập | incident độc hại có pivot | pivot là máy nguồn red team | tài khoản liên quan đúng (precision) | tài khoản red team tìm được (recall) | máy bước 1 tìm được (recall) |",
          "|---|---|---|---|---|---|"]
    for s in ("val", "test"):
        c = res["lanl"][s]["chain"]
        L.append(f"| {'validation' if s == 'val' else 'test (đã xem)'} | {c['bad_incidents_with_pivot']} | {c['pivot_is_red_source']} | "
                 f"{c['account_precision']} | {c['account_recall']} | {c['hop1_recall']} |")
    L += ["", "Precision: tỉ lệ tài khoản trong chuỗi là tài khoản red team trong ngày. Recall: trên các incident có pivot đúng, tỉ lệ tài khoản "
          "(máy đích) red team đi từ pivot trong ngày có trong chuỗi.", "",
          "## Hành động đề xuất", "", f"Tổng {res['actions']['total']} hành động, mọi mã D3FEND đã được kiểm tra với ánh xạ chính thức "
          "(`platform/playbook/d3fend_map.json`).", "", "| loại | ATT&CK | D3FEND | có tác động | số lượng |", "|---|---|---|---|---|"]
    for k, n in res["actions"]["by_type"].items():
        att, d3, imp, _ = ACTIONS[k]
        L.append(f"| {k} | {att} | {d3} | {'có' if imp else 'không'} | {n} |")
    lv, lt, cv, ct = res["lanl"]["val"], res["lanl"]["test"], res["cert"]["val"], res["cert"]["test"]
    L += ["", "## Nhận xét", "",
          f"- LANL, validation: đề xuất chặn {lv['bad_contained']}/{lv['bad_incidents']} incident độc hại, "
          f"{lv['benign_contained_rate']:.1%} incident lành tính bị đề xuất chặn; chuỗi tìm đúng phần lớn tài khoản red team "
          f"(precision {lv['chain']['account_precision']}, recall {lv['chain']['account_recall']}).",
          f"- LANL, test (đã xem): {lt['bad_contained']}/{lt['bad_incidents']} incident độc hại được đề xuất chặn và recall tài khoản "
          f"{lt['chain']['account_recall']} (chỉ {lt['chain']['pivot_is_red_source']}/{lt['chain']['bad_incidents_with_pivot']} incident "
          "có pivot là máy nguồn red team): ngưỡng và cách dựng chuỗi chọn trên validation không tổng quát sang test. "
          "Các incident này vẫn có playbook theo dõi.",
          f"- CERT: đề xuất chặn khi cả 4 pha đều có bước mới; validation {cv['bad_contained']}/{cv['bad_incidents']}, "
          f"test (đã xem) {ct['bad_contained']}/{ct['bad_incidents']} incident độc hại.",
          "- Máy bước 1 có recall thấp: chuỗi chỉ tính máy đích mới của tài khoản, còn red team cũng dùng các cặp đã có."]
    (REPORTS / "playbook_eval.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


def push(incs: list[dict], out: dict):
    sys.path.insert(0, str(ROOT / "platform" / "siem"))
    from elasticsearch.helpers import bulk
    from setup_siem import connect

    es = connect("soc_pipeline", os.environ["SOC_PIPELINE_PASSWORD"])
    ops = ({"_op_type": "update", "_index": "soc-incidents", "_id": i["incident_id"], "doc": out[i["incident_id"]]} for i in incs)
    ok, errors = bulk(es.options(request_timeout=180), ops, chunk_size=1000, raise_on_error=False)
    print(f"updated {ok} incidents with playbooks, {len(errors)} errors")


if __name__ == "__main__":
    main()
