"""Đo Agent và bước Bằng chứng trên alert validation và test. Cần ELASTIC_PASSWORD và .env có LLM_API_KEY.

  python eval_agent.py --calibrate   # chọn ngưỡng trên validation, không gọi model
  python eval_agent.py --evidence    # báo cáo bước Bằng chứng trên validation và test, không gọi model
  python eval_agent.py --run         # gọi model, tối đa 60 lượt, có tính phí

Nhãn red team chỉ dùng trong file này để chấm, Agent không thấy.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

os.environ.setdefault("ALERTS_INDEX", "alerts-ueba-eval")
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE), str(HERE.parent / "api"), str(ROOT / "ml" / "src")]

import main as M  # noqa: E402
import evidence as Ev  # noqa: E402
import logic as L  # noqa: E402
import ueba_agent as U  # noqa: E402

MAX_RUNS = 60
REPORTS = ROOT / "ml" / "reports"
PROC = ROOT / "ml" / "data" / "processed"
ATTACK, BENIGN, UNSURE = "Suspected attack", "Likely false positive", "Insufficient evidence"


def load_alerts():
    r = M.es.search(index=M.ALERTS, size=10000, query={"match_all": {}})
    al = [h["_source"] for h in r["hits"]["hits"]]
    s = pd.read_parquet(PROC / "scores.parquet", columns=["user", "win", "label", "split"])
    s["user"] = s.user.astype(str)
    idx = {(u, w): (l, sp) for u, w, l, sp in zip(s.user, s.win, s.label, s.split)}
    out = []
    for a in al:
        win = L.window_start(a["timestamp"], M.BASE) // 3600
        label, split = idx[(a["user"], win)]
        out.append({"a": a, "win": win, "tp": bool(label > 0), "split": split})
    return out


def red_edges():
    r = pd.read_parquet(PROC / "redteam_subset.parquet")
    r = r.assign(user=r.user.astype(str), win=r.time // 3600, s=r.src_comp.astype(str), d=r.dst_comp.astype(str))
    return {k: set(zip(g.s, g.d)) for k, g in r.groupby(["user", "win"])}


def prf(y, pred):
    y, pred = np.asarray(y, bool), np.asarray(pred, bool)
    tp = int((y & pred).sum())
    p = tp / max(pred.sum(), 1)
    r = tp / max(y.sum(), 1)
    return {"n": len(y), "dương thật": int(y.sum()), "báo": int(pred.sum()), "đúng": tp, "accuracy": round(float((y == pred).mean()), 3),
            "precision": round(p, 3), "recall": round(r, 3), "F1": round(2 * p * r / max(p + r, 1e-9), 3)}


def hits(rows, red):
    out = {1: 0, 3: 0, 5: 0}
    n = 0
    for x in rows:
        if not x["tp"]:
            continue
        n += 1
        target = red.get((x["a"]["user"], x["win"]), set())
        rank = next((i + 1 for i, p in enumerate(x["ev"]["ranked_pairs"]) if tuple(p) in target), None)
        for k in out:
            out[k] += bool(rank and rank <= k)
    return {f"hit@{k}": f"{v}/{n}" for k, v in out.items()}


def with_evidence(items):
    rows = []
    for i, x in enumerate(items):
        rows.append({**x, "ev": Ev.fetch_evidence(M.es, M.LOGS, x["a"], M.BASE)})
        if (i + 1) % 100 == 0:
            print(f"  {i + 1}/{len(items)}", flush=True)
    return rows


def calibrate():
    rows = with_evidence([x for x in load_alerts() if x["split"] == "val"])
    y = [x["tp"] for x in rows]
    n = [x["ev"]["new_ntlm_edges"] for x in rows]
    print("Validation:", len(rows), "alert,", sum(y), "khớp red team")
    best = max((1, 2, 3), key=lambda k: prf(y, [v >= k for v in n])["F1"])
    for k in (1, 2, 3):
        print(f"  k={k}", prf(y, [v >= k for v in n]))
    print("  critical", prf(y, [x["a"]["severity"] == "critical" for x in rows]))
    print("  hit theo cạnh", hits(rows, red_edges()))
    print("K chọn theo F1 trên validation:", best)


def evidence_report():
    k = Ev.PRIORITY_K
    items, red = load_alerts(), red_edges()
    out = {}
    for s in ("val", "test"):
        rows = with_evidence([x for x in items if x["split"] == s])
        y = [x["tp"] for x in rows]
        out[s] = {"Mức 'Cần xem ngay'": prf(y, [x["ev"]["new_ntlm_edges"] >= k for x in rows]), "critical": prf(y, [x["a"]["severity"] == "critical" for x in rows]), "hit": hits(rows, red)}
        print(s, json.dumps(out[s], ensure_ascii=False))
    (REPORTS / "evidence_eval.json").write_text(json.dumps({"k": k, **out}, ensure_ascii=False, indent=2), encoding="utf-8")


def verdict(summary: str) -> str:
    for v in (ATTACK, BENIGN, UNSURE):
        if summary.strip().startswith(v):
            return v
    return "khác"


NUM = re.compile(r"(?<![A-Za-z@\d])\d[\d.,]*\d|(?<![A-Za-z@\d.,])\d(?![\d.,])")
HOST = re.compile(r"\bC\d{1,6}\b")


def parse_vi(t: str) -> float | None:
    t = t.strip(".,")
    if re.fullmatch(r"\d{1,3}(\.\d{3})+", t):
        t = t.replace(".", "")
    t = t.replace(",", ".")
    try:
        return float(t)
    except ValueError:
        return None


def grounding(text: str, tool_text: str) -> dict:
    """Ước lượng tự động: máy và con số trong kết luận có xuất hiện trong dữ liệu Agent đã đọc không."""
    known_hosts = set(HOST.findall(tool_text))
    hosts = set(HOST.findall(text))
    src = re.sub(r"\b[CDTU]\d+(\.\d+)?\b", " ", text)
    tool_nums = [float(x) for x in re.findall(r"-?\d+(?:\.\d+)?", tool_text)]
    arr = np.array(tool_nums or [0.0])
    claims = [v for v in (parse_vi(m) for m in NUM.findall(src)) if v is not None and v > 1]
    ok = sum(bool((np.abs(arr - v) <= max(0.06, abs(v) * 0.01)).any() or (np.abs(arr * 100 - v) <= 0.6).any()) for v in claims)
    return {"hosts": len(hosts), "hosts_ok": len(hosts & known_hosts), "nums": len(claims), "nums_ok": ok}


def pick(items):
    rng = random.Random(7)
    g = lambda s, tp: sorted((x for x in items if x["split"] == s and x["tp"] == tp), key=lambda x: x["a"]["alert_id"])  # noqa: E731
    sel = rng.sample(g("val", True), 15) + rng.sample(g("val", False), 15) + g("test", True)[:4] + rng.sample(g("test", False), 10)
    vt, vf, tt = sel[:15], sel[15:30], sel[30:34]
    stable = vt[:2] + vf[:2] + tt[:1]
    return sel, stable


def causal(rows):
    """Alert khớp nhãn nào thực sự kêu vì các dòng red team (bỏ đi thì điểm tụt dưới ngưỡng)."""
    from robustness import ALERT_SCORE, Rescorer  # dùng đúng pipeline đã train
    df = pd.read_parquet(PROC / "scores.parquet")
    df["user"] = df.user.astype(str)
    rs, red = Rescorer(df), pd.read_parquet(PROC / "redteam_subset.parquet")
    red = red.assign(user=red.user.astype(str), win=red.time // 3600)
    out = {}
    for x in rows:
        if not x["tp"]:
            continue
        user, win = x["a"]["user"], x["win"]
        ev = pd.read_parquet(PROC / "auth_subset.parquet", filters=[("user", "==", user)])
        ev["user"] = ev.user.astype(str)
        rr = red[(red.user == user) & (red.win == win)]
        keys = set(zip(rr.time, rr.src_comp.astype(str), rr.dst_comp.astype(str)))
        w = (ev.time // 3600 == win).to_numpy()
        drop = np.array([bool(a) and (t, s, d) in keys for a, t, s, d in zip(w, ev.time, ev.src_comp.astype(str), ev.dst_comp.astype(str))])
        out[x["a"]["alert_id"]] = rs.score(ev[~drop], user, win) < ALERT_SCORE
    return out


def run():
    if M.AGENT is None:
        raise SystemExit("Thiếu LLM_API_KEY")
    sel, stable = pick(load_alerts())
    red = red_edges()
    plan = [(x, 0) for x in sel] + [(x, i) for x in stable for i in range(1, 4)]
    if len(plan) > MAX_RUNS:
        raise SystemExit(f"Vượt ngân sách: {len(plan)} lượt")
    print(f"{len(plan)} lượt: {len(sel)} alert, lặp {len(stable)} alert", flush=True)
    rows, path = [], REPORTS / "agent_eval_runs.json"
    for n, (x, rep) in enumerate(plan, 1):
        a = x["a"]
        t0 = time.monotonic()
        row = {"alert": a["alert_id"], "user": a["user"], "split": x["split"], "tp": x["tp"], "repeat": rep, "severity": a["severity"]}
        try:
            r = M.AGENT.run(a)
            x_ = r["analysis"]
            text = " ".join((x_["summary"], x_["explanation"], x_["recommended_action"]))
            mentioned = set(HOST.findall(text))
            target = red.get((a["user"], x["win"]), set())
            row.update(ok=True, verdict=verdict(x_["summary"]), confidence=x_["confidence"], summary=x_["summary"],
                       secs=round(time.monotonic() - t0, 1), rounds=r["run"]["rounds"], tokens=r["run"]["tokens"], queries=len(r["run"]["queries"]),
                       max_time=max((q["upper"] for q in r["run"]["queries"] if q["index"] == M.LOGS), default=None), window_end=L.window_start(a["timestamp"], M.BASE) + 3600,
                       edge_both=any(s in mentioned and d in mentioned for s, d in target), edge_any=any(s in mentioned or d in mentioned for s, d in target), **grounding(text, r["tool_text"]))
        except U.AgentError as e:
            row.update(ok=False, error=str(e))
        rows.append(row)
        path.write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"[{n}/{len(plan)}] {a['user']} {x['split']} tp={x['tp']} -> {row.get('verdict', row.get('error'))} {row.get('secs', '')}s", flush=True)
    report(rows, sel)


def report(rows, sel):
    ok = [r for r in rows if r["ok"]]
    first = [r for r in ok if r["repeat"] == 0]
    cause = causal(sel)
    ev = {x["a"]["alert_id"]: Ev.fetch_evidence(M.es, M.LOGS, x["a"], M.BASE) for x in sel}
    L_ = ["# Đo AI Agent (tự sinh bởi eval_agent.py)", "", f"{len(rows)} lượt, lỗi {len(rows) - len(ok)}. Model: `{M.env('LLM_MODEL')}`. Tập alert chọn ngẫu nhiên có seed, Agent không thấy nhãn.", ""]
    table = []
    for s in ("val", "test"):
        rs = [r for r in first if r["split"] == s]
        y = [r["tp"] for r in rs]
        for name, pred in (("Agent: nghi tấn công", [r["verdict"] == ATTACK for r in rs]),
                           ("Agent: nghi hoặc chưa đủ căn cứ", [r["verdict"] in (ATTACK, UNSURE) for r in rs]),
                           ("Luật: critical", [r["severity"] == "critical" for r in rs]),
                           (f"Luật: {Ev.PRIORITY_K}+ cặp máy mới NTLM", [ev[r["alert"]]["new_ntlm_edges"] >= Ev.PRIORITY_K for r in rs])):
            table.append({"tập": s, "cách": name, **prf(y, pred)})
    t = pd.DataFrame(table)
    L_ += ["## Độ khớp với nhãn red team theo cửa sổ", M_table(t), ""]
    vc = pd.DataFrame(first).groupby(["split", "tp", "verdict"]).size().rename("n").reset_index()
    L_ += ["## Phân bố kết luận", M_table(vc), ""]
    tp = [r for r in first if r["tp"]]
    causal_tp = [r for r in tp if cause.get(r["alert"])]
    L_ += ["## Chỉ đúng máy và khớp theo bằng chứng", M_table(pd.DataFrame([
        {"nhóm": "Mọi alert khớp nhãn", "n": len(tp), "nhắc đúng cặp máy red": sum(r["edge_both"] for r in tp), "nhắc ít nhất 1 máy red": sum(r["edge_any"] for r in tp), "kết luận nghi tấn công": sum(r["verdict"] == ATTACK for r in tp)},
        {"nhóm": "Alert kêu vì chính dòng red team", "n": len(causal_tp), "nhắc đúng cặp máy red": sum(r["edge_both"] for r in causal_tp), "nhắc ít nhất 1 máy red": sum(r["edge_any"] for r in causal_tp), "kết luận nghi tấn công": sum(r["verdict"] == ATTACK for r in causal_tp)}])), ""]
    L_ += ["## Độ bám dữ liệu (ước lượng tự động)", f"Máy được nhắc có trong dữ liệu đã đọc: {sum(r['hosts_ok'] for r in ok)}/{sum(r['hosts'] for r in ok)}. "
           f"Con số được nhắc có trong dữ liệu: {sum(r['nums_ok'] for r in ok)}/{sum(r['nums'] for r in ok)}. Con số tự tính lại (tỉ lệ, cộng dồn) có thể bị tính là không khớp.", ""]
    stab = []
    for aid, g in pd.DataFrame(ok).groupby("alert"):
        if len(g) > 1:
            stab.append({"user": g.user.iloc[0], "tập": g.split.iloc[0], "khớp nhãn": bool(g.tp.iloc[0]), "các kết luận": " / ".join(g.verdict), "giữ nguyên": g.verdict.nunique() == 1,
                         "độ tin cậy": " / ".join(str(c) for c in g.confidence)})
    L_ += ["## Độ ổn định (4 lần chạy mỗi alert)", M_table(pd.DataFrame(stab)), ""]
    tok = [r["tokens"]["input"] + r["tokens"]["output"] for r in ok]
    bad = sum(r["max_time"] is not None and r["max_time"] > r["window_end"] for r in ok)
    L_ += ["## Chi phí và kiểm chứng rò rỉ", f"Trung bình {np.mean(tok):,.0f} token, {np.mean([r['secs'] for r in ok]):.1f} giây, {np.mean([r['rounds'] for r in ok]):.1f} vòng, {np.mean([r['queries'] for r in ok]):.1f} truy vấn ES mỗi alert.",
           f"Số lượt có truy vấn log vượt quá hết giờ alert: {bad}/{len(ok)} (lớp AuditedES chặn truy vấn vi phạm và không cho đọc trường redteam)."]
    (REPORTS / "agent_eval.md").write_text("\n".join(L_), encoding="utf-8")
    print("\n".join(L_))


def M_table(df: pd.DataFrame) -> str:
    cols = list(df.columns)
    return "\n".join(["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)] + ["| " + " | ".join(str(v) for v in r) + " |" for r in df.itertuples(index=False)])


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser()
    p.add_argument("--calibrate", action="store_true")
    p.add_argument("--evidence", action="store_true")
    p.add_argument("--run", action="store_true")
    a_ = p.parse_args()
    if a_.calibrate:
        calibrate()
    if a_.evidence:
        evidence_report()
    if a_.run:
        run()
