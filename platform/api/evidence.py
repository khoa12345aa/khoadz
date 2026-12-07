"""Bằng chứng và IOC ứng viên của một alert, rút trực tiếp từ log trong giờ alert.

Tất định, không gọi LLM. Model chỉ biết một cửa sổ bất thường; phần này quay lại log để chỉ ra
cụ thể cặp máy nào, kiểu xác thực nào. IOC ở đây là ứng viên để analyst xác minh, không phải kết luận.
Mọi truy vấn chỉ đọc tới hết giờ alert và không lấy trường redteam.
"""
from __future__ import annotations

import logic as L

PRIORITY_K = 1  # số cặp máy mới dùng NTLM thành công để xếp "Cần xem ngay", chọn trên validation
SERVICE_IDS = ("SYSTEM@", "LOCAL SERVICE@", "NETWORK SERVICE@", "ANONYMOUS LOGON@")
LEVELS = {"high": "Priority", "medium": "Watchlist", "low": "Low signal"}


def _is_service_id(name: str) -> bool:
    return name.startswith(SERVICE_IDS) or name.split("@")[0].endswith("$")


def build_evidence(events: list[dict], history: dict, user: str, truncated: bool = False, k: int = PRIORITY_K, top: int = 8) -> dict:
    """`history`: (src, dst) -> {auth_type: số lần trước giờ alert}."""
    edges, others = {}, {}
    for e in events:
        s, d = e["src_comp"], e["dst_comp"]
        if e["dst_user"] != user and not _is_service_id(e["dst_user"]):
            key = (e["dst_user"], s, d)
            others[key] = others.get(key, 0) + 1
        if s == d or "?" in (s, d):
            continue
        r = edges.setdefault((s, d), {"src": s, "dst": d, "n": 0, "n_success": 0, "ntlm_success": 0, "first_t": e["time"], "auth": set()})
        r["n"] += 1
        r["n_success"] += int(e["success"])
        r["ntlm_success"] += int(e["success"] and e["auth_type"] == "NTLM")
        r["first_t"] = min(r["first_t"], e["time"])
        r["auth"].add(e["auth_type"])
    for key, r in edges.items():
        past = history.get(key)
        r["is_new"] = past is None
        r["auth_shift"] = past is not None and r["ntlm_success"] > 0 and past.get("NTLM", 0) == 0
        r["auth"] = sorted(r["auth"])
        flags = []
        if r["is_new"]:
            flags.append("New host pair for this user")
        if r["ntlm_success"]:
            flags.append(f"NTLM success x{r['ntlm_success']}")
        if r["auth_shift"]:
            flags.append("NTLM never used on this pair before")
        r["flags"] = flags
    ranked = sorted(edges.values(), key=lambda r: (not r["is_new"], not r["ntlm_success"], r["n"], r["src"], r["dst"]))
    new_ntlm = [r for r in ranked if r["is_new"] and r["ntlm_success"]]
    n_new = sum(r["is_new"] for r in ranked)
    level = "high" if len(new_ntlm) >= k else "medium" if n_new or others else "low"
    basis = (f"{len(new_ntlm)} new host pair(s) with successful NTLM" if level == "high"
             else f"{n_new} new host pair(s), {len(others)} other identity use(s)" if level == "medium"
             else "No new host pairs or other identities in this hour")
    pick = (new_ntlm or [r for r in ranked if r["is_new"] and r["n_success"]])[:3]
    iocs = []
    for r in pick:
        why = f"{r['src']} → {r['dst']}: " + ", ".join(r["flags"])
        iocs += [{"type": "Source host", "value": r["src"], "field": "src_comp", "why": why}, {"type": "Destination host", "value": r["dst"], "field": "dst_comp", "why": why}]
    seen, unique = set(), []
    for i in iocs:
        if i["value"] not in seen:
            seen.add(i["value"])
            unique.append(i)
    if pick:
        unique.append({"type": "Account", "value": user, "field": "user", "why": "Account used on the host pairs above"})
    return {"priority": level, "priority_label": LEVELS[level], "basis": basis, "total_edges": len(ranked), "new_edges": n_new,
            "new_ntlm_edges": len(new_ntlm), "truncated": truncated,
            "edges": [{**r, "clock": f"{r['first_t'] % 86400 // 3600:02d}:{r['first_t'] % 3600 // 60:02d}"} for r in ranked[:top]],
            "ranked_pairs": [[r["src"], r["dst"]] for r in ranked],
            "identity_changes": [{"dst_user": u, "src": s, "dst": d, "n": n} for (u, s, d), n in sorted(others.items(), key=lambda x: -x[1])[:5]],
            "iocs": unique}


def edge_history(es, logs_index: str, user: str, before: int, pages: int = 30) -> dict:
    """Số lần theo kiểu xác thực của từng cặp máy trước mốc `before`, tối đa 30.000 tổ hợp."""
    hist, after = {}, None
    F = L.LF
    query = {"bool": {"filter": [{"term": {F["user"]: user}}, {"range": {F["time"]: {"lt": before}}}]}}
    for _ in range(pages):
        comp = {"size": 1000, "sources": [{"s": {"terms": {"field": F["src_comp"]}}}, {"d": {"terms": {"field": F["dst_comp"]}}},
                                          {"a": {"terms": {"field": F["auth_type"]}}}]}
        if after:
            comp["after"] = after
        c = es.search(index=logs_index, size=0, query=query, aggs={"e": {"composite": comp}})["aggregations"]["e"]
        for b in c["buckets"]:
            hist.setdefault((b["key"]["s"], b["key"]["d"]), {})[b["key"]["a"]] = b["doc_count"]
        after = c.get("after_key")
        if not after or len(c["buckets"]) < 1000:
            break
    return hist


def fetch_evidence(es, logs_index: str, alert: dict, base, k: int = PRIORITY_K) -> dict:
    start = L.window_start(alert["timestamp"], base)
    F = L.LF
    query = {"bool": {"filter": [{"term": {F["user"]: alert["user"]}}, {"range": {F["time"]: {"gte": start, "lt": start + 3600}}}]}}
    r = es.search(index=logs_index, query=query, sort=[{F["time"]: "asc"}], size=10000, track_total_hits=True,
                  source_excludes=list(L.LABEL_FIELDS))
    total = r["hits"]["total"]["value"]
    return build_evidence([L.flat(h["_source"]) for h in r["hits"]["hits"]], edge_history(es, logs_index, alert["user"], start), alert["user"], total > 10000, k)
