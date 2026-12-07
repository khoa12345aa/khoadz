"""Logic thuần của API (không gọi Elasticsearch) để kiểm thử độc lập."""
from __future__ import annotations

import math
from collections import defaultdict
from datetime import datetime, timedelta, timezone

STATUSES = ("new", "in_progress", "approved", "rejected")
DECIDED = ("approved", "rejected")

ALERT_FIELDS = {"severity": "severity", "status": "status", "tactic": "mitre.tactic",
                "rule": "rule_id", "user": "user", "priority": "priority"}
# Tên trường log: khoá logic (dùng trong code và trên web) -> tên trường trong Elasticsearch.
# "legacy": index lanl-auth cũ (phẳng). "ecs": index soc-events-lanl (platform/siem/ecs.py).
# Nhãn red team không bao giờ là trường log: index ECS không có nhãn, index cũ thì bị lọc bỏ khi đọc.
LOG_KEYS = ("user", "dst_user", "src_comp", "dst_comp", "auth_type", "logon_type", "auth_orient", "success", "time", "day")
SCHEMAS = {
    "legacy": {k: k for k in LOG_KEYS},
    "ecs": {"user": "user.name", "dst_user": "user.target.name", "src_comp": "source.address",
            "dst_comp": "destination.address", "auth_type": "lanl.auth_type", "logon_type": "lanl.logon_type",
            "auth_orient": "lanl.auth_orient", "success": "lanl.success", "time": "lanl.time", "day": "lanl.day"},
}
LF: dict = {}          # bảng đang dùng, đổi bằng use_schema()
LOG_FIELDS: dict = {}  # các trường lọc được trên web
LOG_TEXT_FIELDS: tuple = ()
LABEL_FIELDS = ("redteam",)


def use_schema(name: str) -> None:
    global LOG_TEXT_FIELDS
    if name not in SCHEMAS:
        raise ValueError(f"unknown log schema: {name}")
    LF.clear()
    LF.update(SCHEMAS[name])
    LF["_schema"] = name
    LOG_FIELDS.clear()
    LOG_FIELDS.update({k: LF[k] for k in LOG_KEYS if k not in ("time", "day")})
    LOG_TEXT_FIELDS = tuple(LF[k] for k in ("user", "dst_user", "src_comp", "dst_comp", "auth_type", "logon_type", "auth_orient"))


def schema_for(index: str) -> str:
    return "ecs" if index.startswith("soc-events") else "legacy"


use_schema("legacy")


def _get(doc: dict, path: str):
    for part in path.split("."):
        if not isinstance(doc, dict) or part not in doc:
            return None
        doc = doc[part]
    return doc


def flat(doc: dict) -> dict:
    """Một sự kiện log (_source) về dạng phẳng theo khoá logic; luôn bỏ trường nhãn."""
    if LF["_schema"] == "legacy":
        return {k: v for k, v in doc.items() if k not in LABEL_FIELDS}
    out = {k: _get(doc, LF[k]) for k in LOG_KEYS}
    out["@timestamp"] = doc.get("@timestamp")
    return out


# Giá trị đại diện cho "trường chưa có" trong alert
MISSING = {"status": "new", "rule": "(none)"}
ALERT_TEXT_FIELDS = ("alert_id", "user", "src_host", "dst_host", "rule_id", "mitre.technique_id")


def parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def lanl_seconds(ts: str, base: datetime) -> int:
    return int((parse_ts(ts) - base).total_seconds())


def window_start(ts: str, base: datetime) -> int:
    """Đầu giờ của cửa sổ alert (timestamp alert có thể là sự kiện đầu tiên trong giờ, không tròn giờ)."""
    sec = lanl_seconds(ts, base)
    return sec - sec % 3600


def day_bounds(d1: int, d2: int, base: datetime) -> tuple[str, str]:
    """Khoảng [gte, lt) theo timestamp mô phỏng của alert, từ ngày LANL d1 đến hết d2."""
    return iso(base + timedelta(days=d1)), iso(base + timedelta(days=d2 + 1))


def split_pairs(values: list[str] | None) -> list[tuple[str, str]]:
    out = []
    for v in values or []:
        field, sep, value = v.partition(":")
        if not sep or not value:
            raise ValueError(f"filter must be field:value, got: {v}")
        out.append((field, value))
    return out


def _clause(field: str, values: list[str], allowed: dict) -> dict:
    es_field = allowed[field]
    terms = {"terms": {es_field: values}}
    if MISSING.get(field) in values:
        return {"bool": {"should": [terms, {"bool": {"must_not": {"exists": {"field": es_field}}}}],
                         "minimum_should_match": 1}}
    return terms


def filter_clauses(pos, neg, allowed: dict, skip: str | None = None) -> tuple[list, list]:
    """Cùng trường là OR, khác trường là AND. `skip` bỏ một trường khi đếm facet của chính nó."""
    groups = {True: defaultdict(list), False: defaultdict(list)}
    for flag, pairs in ((True, pos), (False, neg)):
        for field, value in pairs:
            if field not in allowed:
                raise ValueError(f"unsupported field: {field}")
            if field != skip:
                groups[flag][field].append(value)
    return ([_clause(f, v, allowed) for f, v in groups[True].items()],
            [_clause(f, v, allowed) for f, v in groups[False].items()])


def text_clauses(q: str | None, fields) -> list[dict]:
    """Mỗi từ phải khớp đầu giá trị ở ít nhất một trường (prefix, không phân biệt hoa thường)."""
    out = []
    for token in (q or "").split():
        if token.upper().startswith("A-") and len(token) > 2:
            token = token[2:]
        out.append({"bool": {"minimum_should_match": 1, "should": [
            {"prefix": {f: {"value": token, "case_insensitive": True}}} for f in fields]}})
    return out


def number(n) -> str:
    return f"{int(n):,}"


FEATURE_NAMES = {"new_dst": "User Login to New Destination Host", "new_src": "User Login from New Source Host",
                 "distinct_dst": "Multiple Destination Hosts Anomaly", "distinct_src": "Multiple Source Hosts Login Anomaly",
                 "distinct_dst_user": "Multiple Target Accounts Anomaly", "n_events": "Authentication Volume Spike",
                 "peak_per_min": "Authentication Burst", "n_fail": "Login Failure Anomaly", "fail_ratio": "Login Failure Ratio Anomaly",
                 "ntlm_ratio": "NTLM Usage Ratio Anomaly", "offhours_ratio": "Off-Hours Activity Anomaly",
                 "remote_interactive_ratio": "Remote Interactive Logon Anomaly"}


def alert_name(a: dict, rules: dict) -> str:
    """Tên alert mô tả hành vi quan sát được, không khẳng định là tấn công."""
    if a.get("new_ntlm_edges"):
        return "NTLM Login Between New Host Pair"
    rule = rules.get(a.get("rule_id") or "")
    if rule:
        return rule["title"]
    return FEATURE_NAMES.get((a.get("features") or {}).get("top_feature"), "Anomalous Authentication Behavior")


def count(n, word: str) -> str:
    """Số kèm danh từ đúng số ít/số nhiều: 1 failure, 2 failures."""
    return f"{number(n)} {word}" + ("" if int(n) == 1 else "s")


def describe(a: dict, rules: dict) -> tuple[str, str]:
    """Tên và mô tả của alert, chỉ dùng số đo thật trong alert."""
    f = a.get("features") or {}
    title = alert_name(a, rules)
    desc = (f"{title} · {count(f.get('n_fail') or 0, 'failure')} / {count(f.get('n_events') or 0, 'event')}"
            f" · {count(f.get('distinct_dst') or 0, 'destination host')}")
    return title, desc


def to_row(a: dict, rules: dict, base: datetime) -> dict:
    sec = lanl_seconds(a["timestamp"], base)
    title, desc = describe(a, rules)
    return {
        "id": a["alert_id"], "short": "A-" + a["alert_id"][:8].upper(),
        "day": sec // 86400, "hour": sec % 86400 // 3600, "timestamp": a["timestamp"],
        "severity": a["severity"], "user": a["user"], "src": a.get("src_host"), "dst": a.get("dst_host"),
        "title": title, "desc": desc, "mitre": a.get("mitre") or {}, "rule_id": a.get("rule_id"),
        "score": a["anomaly_score"], "status": a.get("status") or "new",
        "has_agent": bool(a.get("agent_analysis")), "priority": a.get("priority"),
    }


def feature_table(a: dict, baseline: dict | None) -> tuple[list[dict], str]:
    """So sánh feature của alert với baseline. Công thức z giống StatBaseline (thang log1p).

    User không đủ cửa sổ train thì model dùng peer thay cho baseline cá nhân, bảng cũng vậy.
    """
    if not baseline:
        return [], "none"
    f = a["features"]
    log = set(baseline["log1p_features"])
    enough = baseline["user_windows"].get(a["user"], 0) >= baseline["min_windows"]
    peer = str(f.get("peer_group"))
    pm, ps = baseline["peer_mean"].get(peer), baseline["peer_std"].get(peer)
    um, us = (baseline["user_mean"].get(a["user"]), baseline["user_std"].get(a["user"])) if enough else (None, None)
    rows = []
    for i, name in enumerate(baseline["features"]):
        v = f.get(name)
        if v is None or pm is None:
            continue
        tv = math.log1p(v) if name in log else v
        back = math.expm1 if name in log else (lambda x: x)
        z = (tv - um[i]) / us[i] if um else (tv - pm[i]) / ps[i]
        rows.append({"name": name, "value": v, "user": round(back(um[i]), 3) if um else None,
                     "peer": round(back(pm[i]), 3), "z": round(z, 1)})
    rows.sort(key=lambda r: -r["z"])
    return rows, "user" if um else "peer"


REASON_LABELS = {"new_dst": "new destination host", "new_src": "new source host", "distinct_dst": "destination host", "distinct_src": "source host",
                 "n_fail": "failure", "n_events": "event", "peak_per_min": "event/min at peak",
                 "fail_ratio": "failure rate", "ntlm_ratio": "NTLM share", "offhours_ratio": "off-hours share"}
RATIO_FEATURES = ("fail_ratio", "ntlm_ratio", "offhours_ratio")


def _plain(v: float) -> str:
    """Số gọn: 7,912 hoặc 0.5."""
    return number(v) if abs(v - round(v)) < 0.05 else f"{v:.1f}"


def reason(a: dict, baseline: dict | None, limit: int = 2) -> str:
    """Giải thích bằng lời vì sao alert bị phát hiện, từ các feature lệch baseline nhiều nhất."""
    rows, source = feature_table(a, baseline)
    parts = []
    for r in [x for x in rows if x["z"] >= 2][:limit]:
        base = r["user"] if source == "user" else r["peer"]
        ratio = r["name"] in RATIO_FEATURES
        value = f"{_plain(r['value'] * 100)}%" if ratio else _plain(r["value"])
        usual = f"{_plain(base * 100)}%" if ratio else _plain(base)
        name = REASON_LABELS.get(r["name"], r["name"])
        who = "usually" if source == "user" else "peer group usually"
        if not ratio:
            name = name.replace("event/min", "events/min") if value != "1" else name
            name = name if value == "1" or "/" in name else name + "s"
        parts.append(f"{name} {value}, {who} {usual}" if ratio else f"{value} {name}, {who} {usual}")
    return "; ".join(parts) if parts else "Several behaviors deviate slightly from the usual pattern"


SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def group_queue(rows: list[dict]) -> list[dict]:
    """Gộp hàng đợi theo user-ngày. Mỗi nhóm đại diện bằng alert nặng nhất; nhóm nặng và mới hơn lên trước."""
    groups = {}
    for r in rows:
        key = (r["user"], r["day"])
        g = groups.get(key)
        if g is None:
            groups[key] = {**r, "n": 1}
            continue
        n = g["n"] + 1
        worse = (SEV_RANK[r["severity"]], -r["hour"]) < (SEV_RANK[g["severity"]], -g["hour"])
        groups[key] = {**(r if worse else g), "n": n}
    return sorted(groups.values(), key=lambda x: (SEV_RANK[x["severity"]], -x["day"], -x["hour"]))


def _clock(t: int) -> str:
    return f"{t % 86400 // 3600:02d}:{t % 3600 // 60:02d}"


def _edges(events: list[dict]) -> list[dict]:
    """Cạnh src→dst thành công, giữ lần đầu trong cửa sổ, xếp theo thời gian."""
    first = {}
    for e in sorted(events, key=lambda x: x["time"]):
        s, d = e["src_comp"], e["dst_comp"]
        if e["success"] and s != d and "?" not in (s, d):
            first.setdefault((s, d), e)
    return list(first.values())


def longest_chain(edges: list[dict]) -> list[dict]:
    """Chuỗi dài nhất a→b→c có thời gian tăng dần và không quay lại máy đã đi qua."""
    best, parent, length = {}, {}, {}
    top = None

    def nodes_of(i):
        out = set()
        while i is not None:
            out.update((edges[i]["src_comp"], edges[i]["dst_comp"]))
            i = parent[i]
        return out

    for i, e in enumerate(edges):
        prev = best.get(e["src_comp"])
        usable = (prev is not None and edges[prev]["time"] < e["time"]
                  and e["dst_comp"] not in nodes_of(prev))
        parent[i] = prev if usable else None
        length[i] = length[prev] + 1 if usable else 1
        if e["dst_comp"] not in best or length[i] > length[best[e["dst_comp"]]]:
            best[e["dst_comp"]] = i
        if top is None or length[i] > length[top]:
            top = i
    chain = []
    while top is not None:
        chain.append(edges[top])
        top = parent[top]
    return chain[::-1]


def _hop(e: dict, user: str, seen: set) -> dict:
    is_new = (e["src_comp"], e["dst_comp"]) not in seen
    other = e["dst_user"] != user
    ntlm = e["auth_type"] == "NTLM"
    flags = []
    if is_new:
        flags.append("New host pair for this user")
    if other:
        flags.append(f"Identity switched to {e['dst_user']}")
    if ntlm:
        flags.append("Uses NTLM")
    return {"t": _clock(e["time"]), "time": e["time"], "src": e["src_comp"], "dst": e["dst_comp"],
            "what": f"{e['logon_type']} {e['auth_orient']} via {e['auth_type']}",
            "flag": " · ".join(flags) or "Known host pair",
            "level": "bad" if other or (ntlm and is_new) else "warn" if is_new or ntlm else "ok"}


def build_trace(events: list[dict], seen: set, user: str, max_hops: int = 8) -> dict:
    """Dựng đường đi trong cửa sổ: ưu tiên chuỗi pivot, nếu không có thì một máy toả ra nhiều máy."""
    edges = _edges(events)
    if not edges:
        return {"kind": "empty", "summary": "No successful authentication between two different hosts in this window.",
                "nodes": [], "hops": []}
    chain = longest_chain(edges)
    if len(chain) >= 2:
        kind, picked = "chain", chain[:max_hops]
        mins = (picked[-1]["time"] - picked[0]["time"]) // 60
        summary = f"{len(chain)} hops in {mins} minutes"
        if len(chain) > max_hops:
            summary += f", showing the first {max_hops}"
    else:
        by_src = defaultdict(list)
        for e in edges:
            by_src[e["src_comp"]].append(e)
        src, out = max(by_src.items(), key=lambda kv: len(kv[1]))
        kind, picked = "fanout", out[:max_hops]
        summary = f"No pivot chain. Host {src} fanned out to {len(out)} destination hosts"
    hops = [_hop(e, user, seen) for e in picked]
    if kind == "chain":
        names = [picked[0]["src_comp"]] + [e["dst_comp"] for e in picked]
        roles = ["source"] + [f"pivot {i + 1}" for i in range(len(picked) - 1)] + ["destination"]
    else:
        names = [picked[0]["src_comp"]] + [e["dst_comp"] for e in picked]
        roles = ["source"] + ["destination"] * len(picked)
    nodes = [{"name": n, "role": r} for n, r in zip(names, roles)]
    for node, hop in zip(nodes[1:], hops):
        node.update(edge=hop["what"], time=hop["t"], level=hop["level"])
    return {"kind": kind, "summary": summary, "nodes": nodes, "hops": hops}
