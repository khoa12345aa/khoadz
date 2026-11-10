"""API của web SOC/UEBA: đọc alert và log LANL từ Elasticsearch, ghi quyết định của analyst.

  cd platform/api
  ../../ml/.venv/Scripts/uvicorn main:app --port 8000

Cấu hình qua biến môi trường hoặc file .env ở gốc repo: ELASTIC_PASSWORD (bắt buộc), ES_URL,
ELASTIC_USER, ES_CA_CERT, ALERTS_INDEX, LOGS_INDEX, ANALYST_NAME, BASE_DATE.
API không có đăng nhập, chỉ nên chạy ở 127.0.0.1.
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import yaml
from elasticsearch import ApiError, Elasticsearch, NotFoundError, TransportError
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import logic as L

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def env(key: str, default: str | None = None) -> str | None:
    if key in os.environ:
        return os.environ[key]
    f = ROOT / ".env"
    if f.exists():
        for line in f.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith(f"{key}="):
                return line.split("=", 1)[1].strip()
    return default


password = env("ELASTIC_PASSWORD")
if not password:
    raise SystemExit("Thiếu ELASTIC_PASSWORD (biến môi trường hoặc file .env ở gốc repo)")
ca = env("ES_CA_CERT")
es = Elasticsearch(env("ES_URL", "https://192.168.157.134:9200"),
                   basic_auth=(env("ELASTIC_USER", "elastic"), password),
                   ca_certs=ca, verify_certs=bool(ca), ssl_show_warn=False, request_timeout=60)
ALERTS = env("ALERTS_INDEX", "alerts-ueba")
LOGS = env("LOGS_INDEX", "lanl-auth")
ANALYST = env("ANALYST_NAME", "analyst")
BASE = L.parse_ts(env("BASE_DATE", "2026-10-01T00:00:00Z"))
ID_RE = re.compile(r"^[0-9a-f-]{36}$")
PAGE = 50

RULES = {}
for p in sorted((HERE.parent / "rules").glob("sigma_*.yml")):
    r = yaml.safe_load(p.read_text(encoding="utf-8"))
    RULES[r["name"]] = r
_bl = ROOT / "ml" / "reports" / "baseline.json"
BASELINE = json.loads(_bl.read_text(encoding="utf-8")) if _bl.exists() else None

app = FastAPI(title="SOC UEBA API")


@app.exception_handler(TransportError)
async def _es_down(_: Request, __: TransportError):
    return JSONResponse({"detail": "Không kết nối được Elasticsearch"}, status_code=502)


@app.exception_handler(ApiError)
async def _es_error(_: Request, e: ApiError):
    return JSONResponse({"detail": f"Elasticsearch báo lỗi: {e.message}"}, status_code=502)


@app.exception_handler(ValueError)
async def _bad_input(_: Request, e: ValueError):
    return JSONResponse({"detail": str(e)}, status_code=400)


def _alert_days() -> tuple[int, int]:
    r = es.search(index=ALERTS, size=0, aggs={"a": {"min": {"field": "timestamp"}},
                                              "b": {"max": {"field": "timestamp"}}})
    a, b = r["aggregations"]["a"].get("value_as_string"), r["aggregations"]["b"].get("value_as_string")
    return (L.lanl_seconds(a, BASE) // 86400, L.lanl_seconds(b, BASE) // 86400) if a else (0, 0)


def _get_alert(alert_id: str) -> dict:
    if not ID_RE.match(alert_id):
        raise HTTPException(400, "Alert ID không hợp lệ")
    try:
        return es.get(index=ALERTS, id=alert_id)["_source"]
    except NotFoundError:
        raise HTTPException(404, "Không tìm thấy alert") from None


def _sources(r: dict) -> list[dict]:
    return [h["_source"] for h in r["hits"]["hits"]]


def _terms(agg: dict) -> dict:
    return {str(b.get("key_as_string", b["key"])): b["doc_count"] for b in agg["buckets"]}


def _user_filters(pos, neg) -> tuple[list, list]:
    """Chip của dashboard: chỉ `user` áp dụng được cho log, các trường khác là của alert."""
    return L.filter_clauses([x for x in pos if x[0] == "user"], [x for x in neg if x[0] == "user"], L.LOG_FIELDS)


@app.get("/api/health")
def health():
    days = _alert_days()
    return {"es": es.cluster.health()["status"], "agent_ready": False, "analyst": ANALYST,
            "alert_days": days, "baseline": BASELINE is not None}


@app.get("/api/dashboard")
def dashboard(day: int | None = None, f: list[str] = Query(default=[]), nf: list[str] = Query(default=[])):
    pos, neg = L.split_pairs(f), L.split_pairs(nf)
    amin, amax = _alert_days()
    d1, d2 = (day, day) if day is not None else (amin, amax)
    h1, h2 = (max(0, day - 6), day) if day is not None else (d1, d2)
    gte, lt = L.day_bounds(d1, d2, BASE)
    a_must, a_not = L.filter_clauses(pos, neg, L.ALERT_FIELDS)
    period = {"range": {"timestamp": {"gte": gte, "lt": lt}}}
    open_only = {"bool": {"must_not": {"terms": {"status": list(L.DECIDED)}}}}
    critical = {"term": {"severity": "critical"}}

    alerts = es.search(index=ALERTS, size=0, query={"bool": {"must": a_must, "must_not": a_not}}, aggs={
        "period": {"filter": period, "aggs": {
            "severity": {"terms": {"field": "severity"}},
            "open": {"filter": open_only},
            "open_critical": {"filter": {"bool": {"filter": [critical, open_only]}}},
            "new_dst": {"sum": {"field": "features.new_dst"}},
            "tactic": {"terms": {"field": "mitre.tactic", "size": 20},
                       "aggs": {"tech": {"terms": {"field": "mitre.technique_id", "size": 5}}}},
            "users": {"terms": {"field": "user", "size": 6}, "aggs": {"score": {"max": {"field": "anomaly_score"}}}},
            "recent": {"top_hits": {"size": 5, "sort": [{"timestamp": "desc"}, {"anomaly_score": "desc"}]}},
        }},
        "daily": {"date_histogram": {"field": "timestamp", "calendar_interval": "day", "min_doc_count": 0}, "aggs": {
            "critical": {"filter": critical}, "new_dst": {"sum": {"field": "features.new_dst"}}}},
    })["aggregations"]

    l_must, l_not = _user_filters(pos, neg)
    fail = {"term": {"success": False}}
    interval = 1800 if day is not None else 21600
    logs = es.search(index=LOGS, size=0, query={"bool": {"must": l_must, "must_not": l_not}}, aggs={
        "period": {"filter": {"range": {"day": {"gte": d1, "lte": d2}}}, "aggs": {
            "fail": {"filter": fail},
            "users": {"cardinality": {"field": "user"}},
            "timeline": {"histogram": {
                "field": "time", "interval": interval, "min_doc_count": 0,
                "extended_bounds": {"min": d1 * 86400, "max": (d2 + 1) * 86400 - interval}},
                "aggs": {"fail": {"filter": fail}}},
            "auth": {"terms": {"field": "auth_type", "size": 12}},
            "logon": {"terms": {"field": "logon_type", "size": 12}},
            "hosts": {"terms": {"field": "dst_comp", "size": 6}},
        }},
        "heat": {"filter": {"bool": {"filter": [fail, {"range": {"day": {"gte": h1, "lte": h2}}}]}},
                 "aggs": {"h": {"histogram": {"field": "time", "interval": 3600, "min_doc_count": 1}}}},
        "daily": {"terms": {"field": "day", "size": 60, "order": {"_key": "asc"}},
                  "aggs": {"fail": {"filter": fail}}},
    })["aggregations"]

    p, lp = alerts["period"], logs["period"]
    return {
        "period": [d1, d2], "heat_days": [h1, h2], "interval": interval,
        "alerts": {
            "total": p["doc_count"], "severity": _terms(p["severity"]), "open": p["open"]["doc_count"],
            "open_critical": p["open_critical"]["doc_count"], "new_dst": int(p["new_dst"]["value"]),
            "tactics": [{"name": b["key"], "n": b["doc_count"], "tech": [t["key"] for t in b["tech"]["buckets"]]}
                        for b in p["tactic"]["buckets"]],
            "users": [{"name": b["key"], "n": b["doc_count"], "score": b["score"]["value"]}
                      for b in p["users"]["buckets"]],
            "recent": [L.to_row(h["_source"], RULES, BASE) for h in p["recent"]["hits"]["hits"]],
            "daily": [{"n": b["doc_count"], "critical": b["critical"]["doc_count"], "new_dst": b["new_dst"]["value"]}
                      for b in alerts["daily"]["buckets"]],
        },
        "logs": {
            "total": lp["doc_count"], "fail": lp["fail"]["doc_count"], "users": lp["users"]["value"],
            "timeline": [{"t": b["key"], "n": b["doc_count"], "fail": b["fail"]["doc_count"]}
                         for b in lp["timeline"]["buckets"]],
            "auth": _terms(lp["auth"]), "logon": _terms(lp["logon"]), "hosts": _terms(lp["hosts"]),
            "heat": [{"t": b["key"], "n": b["doc_count"]} for b in logs["heat"]["h"]["buckets"]],
            "daily": [{"day": b["key"], "n": b["doc_count"], "fail": b["fail"]["doc_count"]}
                      for b in logs["daily"]["buckets"]],
        },
    }


FACETS = {"severity": None, "status": "new", "tactic": None, "rule": "(none)"}
SORTS = {"time": [{"timestamp": "desc"}, {"anomaly_score": "desc"}],
         "score": [{"anomaly_score": "desc"}, {"timestamp": "desc"}]}


def _alert_query(q, pos, neg, skip=None) -> dict:
    must, must_not = L.filter_clauses(pos, neg, L.ALERT_FIELDS, skip)
    return {"bool": {"must": must + L.text_clauses(q, L.ALERT_TEXT_FIELDS), "must_not": must_not}}


@app.get("/api/alerts")
def alerts(q: str | None = None, f: list[str] = Query(default=[]), nf: list[str] = Query(default=[]),
           sort: str = "time", page: int = Query(default=0, ge=0, le=199),
           size: int = Query(default=PAGE, ge=1, le=PAGE)):
    pos, neg = L.split_pairs(f), L.split_pairs(nf)
    if sort not in SORTS:
        raise ValueError("sort chỉ nhận time hoặc score")
    aggs = {}
    for name, missing in FACETS.items():
        terms = {"field": L.ALERT_FIELDS[name], "size": 30}
        if missing:
            terms["missing"] = missing
        aggs[name] = {"filter": _alert_query(q, pos, neg, skip=name), "aggs": {"v": {"terms": terms}}}
    r = es.search(index=ALERTS, query=_alert_query(q, pos, neg), sort=SORTS[sort], from_=page * size, size=size,
                  track_total_hits=True, aggs=aggs)
    return {"total": r["hits"]["total"]["value"], "page": page, "size": size,
            "rows": [L.to_row(a, RULES, BASE) for a in _sources(r)],
            "facets": {k: _terms(v["v"]) for k, v in r["aggregations"].items()}}


@app.get("/api/alerts.csv")
def alerts_csv(q: str | None = None, f: list[str] = Query(default=[]), nf: list[str] = Query(default=[])):
    r = es.search(index=ALERTS, query=_alert_query(q, L.split_pairs(f), L.split_pairs(nf)),
                  sort=SORTS["time"], size=10000)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["alert_id", "day", "hour", "severity", "user", "src_host", "dst_host", "rule_id",
                "tactic", "technique", "score", "status", "description"])
    for a in _sources(r):
        x = L.to_row(a, RULES, BASE)
        w.writerow([x["id"], x["day"], x["hour"], x["severity"], x["user"], x["src"], x["dst"], x["rule_id"],
                    x["mitre"].get("tactic"), x["mitre"].get("technique_id"), x["score"], x["status"], x["desc"]])
    return Response("﻿" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="alerts.csv"'})


@app.get("/api/alerts/{alert_id}")
def alert_detail(alert_id: str):
    a = _get_alert(alert_id)
    row = L.to_row(a, RULES, BASE)
    start = L.window_start(a["timestamp"], BASE)
    d = row["day"]
    q = {"term": {"user": a["user"]}}
    hist = es.search(index=LOGS, size=0, query=q, aggs={
        "w": {"filter": {"range": {"day": {"gte": max(0, d - 13), "lte": d}}},
              "aggs": {"d": {"terms": {"field": "day", "size": 20}}}}})["aggregations"]["w"]["d"]
    counts = {b["key"]: b["doc_count"] for b in hist["buckets"]}
    window = {"bool": {"filter": [q, {"range": {"time": {"gte": start, "lt": start + 3600}}}]}}
    ev = es.search(index=LOGS, query=window, sort=[{"time": "desc"}], size=8, track_total_hits=True)
    table, source = L.feature_table(a, BASELINE)
    rule = RULES.get(a.get("rule_id") or "")
    return {
        "alert": row,
        "features": a["features"], "is_human_prob": a.get("is_human_prob"),
        "table": table, "baseline_source": source,
        "history": [{"day": x, "n": counts.get(x, 0)} for x in range(max(0, d - 13), d + 1)],
        "events": _sources(ev), "events_total": ev["hits"]["total"]["value"],
        "rule": {"id": a["rule_id"], "title": rule["title"], "description": rule["description"],
                 "falsepositives": rule.get("falsepositives", [])} if rule else None,
        "agent_analysis": a.get("agent_analysis"),
        "reviewed_by": a.get("reviewed_by"), "reviewed_at": a.get("reviewed_at"),
        "audit": a.get("audit") or [],
    }


class StatusChange(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=200)
    status: str
    note: str = Field(default="", max_length=2000)


STATUS_SCRIPT = """
String prev = ctx._source.status == null ? 'new' : ctx._source.status;
if (prev == params.status) { ctx.op = 'none'; return; }
if (ctx._source.audit == null) { ctx._source.audit = []; }
ctx._source.audit.add(['ts': params.ts, 'actor': params.actor, 'from': prev, 'to': params.status, 'note': params.note]);
ctx._source.status = params.status;
if (params.decided) { ctx._source.reviewed_by = params.actor; ctx._source.reviewed_at = params.ts; }
else { ctx._source.remove('reviewed_by'); ctx._source.remove('reviewed_at'); }
"""


@app.post("/api/alerts/status")
def change_status(body: StatusChange):
    if body.status not in L.STATUSES:
        raise ValueError(f"Trạng thái không hợp lệ: {body.status}")
    ts = L.iso(datetime.now(timezone.utc))
    changed = 0
    for alert_id in body.ids:
        if not ID_RE.match(alert_id):
            raise HTTPException(400, "Alert ID không hợp lệ")
        try:
            r = es.update(index=ALERTS, id=alert_id, script={"lang": "painless", "source": STATUS_SCRIPT, "params": {
                "status": body.status, "note": body.note.strip(), "ts": ts, "actor": ANALYST,
                "decided": body.status in L.DECIDED}})
        except NotFoundError:
            raise HTTPException(404, f"Không tìm thấy alert {alert_id}") from None
        changed += r["result"] == "updated"
    es.indices.refresh(index=ALERTS)
    return {"changed": changed}


def _log_query(q, pos, neg, day, h1, h2, skip=None) -> dict:
    must, must_not = L.filter_clauses(pos, neg, L.LOG_FIELDS, skip)
    must += L.text_clauses(q, L.LOG_TEXT_FIELDS)
    if day is not None:
        if not 0 <= h1 < h2 <= 24:
            raise ValueError("Khoảng giờ không hợp lệ")
        must.append({"range": {"time": {"gte": day * 86400 + h1 * 3600, "lt": day * 86400 + h2 * 3600}}})
    return {"bool": {"must": must, "must_not": must_not}}


def _hist_spec(day, h1, h2) -> tuple[int, int, int]:
    if day is None:
        return 86400, 0, 29 * 86400
    span = (h2 - h1) * 3600
    step = 120 if span <= 3600 else 900 if span <= 6 * 3600 else 3600
    start = day * 86400 + h1 * 3600
    return step, start, start + span - step


@app.get("/api/logs")
def logs_search(q: str | None = None, f: list[str] = Query(default=[]), nf: list[str] = Query(default=[]),
                day: int | None = Query(default=None, ge=0, le=60), h1: int = 0, h2: int = 24,
                page: int = Query(default=0, ge=0, le=199)):
    pos, neg = L.split_pairs(f), L.split_pairs(nf)
    query = _log_query(q, pos, neg, day, h1, h2)
    step, lo, hi = _hist_spec(day, h1, h2)
    aggs = {"h": {"histogram": {"field": "time", "interval": step, "min_doc_count": 0,
                                "extended_bounds": {"min": lo, "max": hi}}}}
    for k, field in L.LOG_FIELDS.items():
        if k not in ("success", "redteam"):
            aggs["c_" + k] = {"cardinality": {"field": field}}
    r = es.search(index=LOGS, query=query, sort=[{"time": "desc"}], from_=page * PAGE, size=PAGE,
                  track_total_hits=True, aggs=aggs)
    a = r["aggregations"]
    return {"total": r["hits"]["total"]["value"], "page": page, "size": PAGE, "rows": _sources(r), "step": step,
            "histogram": [{"t": b["key"], "n": b["doc_count"]} for b in a["h"]["buckets"]],
            "distinct": {k[2:]: v["value"] for k, v in a.items() if k.startswith("c_")}}


@app.get("/api/logs/values")
def log_values(field: str, q: str | None = None, f: list[str] = Query(default=[]), nf: list[str] = Query(default=[]),
               day: int | None = Query(default=None, ge=0, le=60), h1: int = 0, h2: int = 24):
    if field not in L.LOG_FIELDS:
        raise ValueError(f"trường không hỗ trợ: {field}")
    r = es.search(index=LOGS, size=0, query=_log_query(q, L.split_pairs(f), L.split_pairs(nf), day, h1, h2, skip=field),
                  aggs={"v": {"terms": {"field": L.LOG_FIELDS[field], "size": 50}}})
    return [{"v": k, "n": n} for k, n in _terms(r["aggregations"]["v"]).items()]


def _seen_edges(user: str, before: int) -> set:
    """Các cặp src→dst user đã dùng trước cửa sổ, tối đa 20.000 cặp."""
    seen, after = set(), None
    query = {"bool": {"filter": [{"term": {"user": user}}, {"range": {"time": {"lt": before}}}]}}
    for _ in range(20):
        comp = {"size": 1000, "sources": [{"s": {"terms": {"field": "src_comp"}}}, {"d": {"terms": {"field": "dst_comp"}}}]}
        if after:
            comp["after"] = after
        c = es.search(index=LOGS, size=0, query=query, aggs={"e": {"composite": comp}})["aggregations"]["e"]
        seen.update((b["key"]["s"], b["key"]["d"]) for b in c["buckets"])
        after = c.get("after_key")
        if not after or len(c["buckets"]) < 1000:
            break
    return seen


@app.get("/api/trace")
def trace(alert: str):
    a = _get_alert(alert)
    start = L.window_start(a["timestamp"], BASE)
    query ={"bool": {"filter": [{"term": {"user": a["user"]}}, {"range": {"time": {"gte": start, "lt": start + 3600}}}]}}
    r = es.search(index=LOGS, query=query, sort=[{"time": "asc"}], size=10000, track_total_hits=True)
    out = L.build_trace(_sources(r), _seen_edges(a["user"], start), a["user"])
    out.update(alert=L.to_row(a, RULES, BASE), events=r["hits"]["total"]["value"], truncated=r["hits"]["total"]["value"] > 10000)
    return out


app.mount("/", StaticFiles(directory=HERE.parent / "web", html=True), name="web")
