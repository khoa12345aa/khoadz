"""API của web SOC/UEBA: đọc alert và log LANL từ Elasticsearch, ghi quyết định của analyst.

  cd platform/api
  ../../ml/.venv/Scripts/uvicorn main:app --port 8000

Cấu hình qua biến môi trường hoặc file .env ở gốc repo: ELASTIC_PASSWORD (bắt buộc), ES_URL,
ELASTIC_USER, ES_CA_CERT, ALERTS_INDEX, LOGS_INDEX, BASE_DATE, SECURE_COOKIE, AUDIT_STORE (es|file|off).
Cấu hình đích sau giai đoạn 1 (platform/siem/README.md): ELASTIC_USER=soc_app, LOGS_INDEX=soc-events-lanl, AUDIT_STORE=es.
Cần đăng nhập (security.py): tạo tài khoản bằng `python security.py add <tên> <viewer|analyst|lead|admin>`.
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml
from elasticsearch import ApiError, Elasticsearch, NotFoundError, TransportError
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import approval as AP
import evidence as Ev
import logic as L
from security import Security

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent / "siem"))
import audit as A  # noqa: E402


def env(key: str, default: str | None = None) -> str | None:
    if key in os.environ:
        return os.environ[key]
    f = ROOT / ".env"
    if f.exists():
        for line in f.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith(f"{key}="):
                return line.split("=", 1)[1].strip()
    return default


es_user = env("ELASTIC_USER", "elastic")
pw_var = "SOC_APP_PASSWORD" if es_user == "soc_app" else "ELASTIC_PASSWORD"
password = env(pw_var)
if not password:
    raise SystemExit(f"Missing {pw_var} (environment variable or .env at the repo root)")
ca = env("ES_CA_CERT")
es = Elasticsearch(env("ES_URL", "https://192.168.157.134:9200"),
                   basic_auth=(es_user, password),
                   ca_certs=ca, verify_certs=bool(ca), ssl_show_warn=False, request_timeout=60)
ALERTS = env("ALERTS_INDEX", "alerts-ueba")
LOGS = env("LOGS_INDEX", "lanl-auth")
L.use_schema(L.schema_for(LOGS))
F = L.LF  # khoá logic -> tên trường log trong ES
BASE = L.parse_ts(env("BASE_DATE", "2026-10-01T00:00:00Z"))
ID_RE = re.compile(r"^[0-9a-f-]{36}$")
PAGE = 50

RULES = {}
for p in sorted((HERE.parent / "rules").glob("sigma_*.yml")):
    r = yaml.safe_load(p.read_text(encoding="utf-8"))
    RULES[r["name"]] = r
_bl = ROOT / "ml" / "reports" / "baseline.json"
BASELINE = json.loads(_bl.read_text(encoding="utf-8")) if _bl.exists() else None

AGENT = None
if env("LLM_API_KEY"):  # chưa có key thì web vẫn chạy, chỉ khoá nút Agent
    sys.path.insert(0, str(HERE.parent / "agent"))
    import ueba_agent

    AGENT = ueba_agent.UebaAgent(
        es, LOGS, ALERTS, BASE, BASELINE, RULES,
        json.loads((ROOT / "ml" / "src" / "mitre_mapping.json").read_text(encoding="utf-8")),
        model=env("LLM_MODEL", "claude-opus-5-5"), api_key=env("LLM_API_KEY"), base_url=env("LLM_BASE_URL"))
_running, _running_lock = set(), threading.Lock()

app = FastAPI(title="SOC UEBA API", docs_url=None, redoc_url=None, openapi_url=None)
_store = env("AUDIT_STORE", "file")
if _store not in ("es", "file", "off"):
    raise SystemExit("AUDIT_STORE must be es, file or off")
AUDIT = (A.AuditLog(A.ESStore(es, env("AUDIT_INDEX", "soc-audit")), fallback=HERE / "audit_fallback.jsonl") if _store == "es"
         else A.AuditLog(A.FileStore(HERE / "audit.jsonl")) if _store == "file" else None)
SEC = Security(users_file=Path(env("USERS_FILE", str(HERE / "users.json"))), secure_cookie=env("SECURE_COOKIE", "0") == "1", audit=AUDIT)


def audit(action: str, request: Request, target: str | None = None, outcome: str = "success", **detail):
    if AUDIT is not None:
        ip = request.client.host if request.client else None
        AUDIT.write(action, request.state.user, role=request.state.role, target=target, outcome=outcome, ip=ip, **detail)
# Quy tắc quyền: khớp đầu tiên thắng; còn lại cần ít nhất viewer. Quy tắc hai người kiểm tra thêm trong approval.py.
SEC.install(app, [("POST", "/api/alerts/status", "analyst"), ("POST", "/api/alerts/", "analyst"),
                  ("POST", "/api/soc/approvals/", "lead"), ("GET", "/api/soc/approvals", "lead"), ("POST", "/api/soc/ioc/", "lead"), ("GET", "/api/soc/audit", "lead"),
                  ("POST", "/api/soc/", "analyst")])


@app.exception_handler(TransportError)
async def _es_down(_: Request, __: TransportError):
    return JSONResponse({"detail": "Cannot connect to Elasticsearch"}, status_code=502)


@app.exception_handler(ApiError)
async def _es_error(_: Request, e: ApiError):
    return JSONResponse({"detail": f"Elasticsearch error: {e.message}"}, status_code=502)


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
        raise HTTPException(400, "Invalid alert ID")
    try:
        return es.get(index=ALERTS, id=alert_id)["_source"]
    except NotFoundError:
        raise HTTPException(404, "Alert not found") from None


def _sources(r: dict) -> list[dict]:
    return [h["_source"] for h in r["hits"]["hits"]]


def _logs(r: dict) -> list[dict]:
    """Sự kiện log về dạng phẳng theo khoá logic, không có trường nhãn."""
    return [L.flat(h["_source"]) for h in r["hits"]["hits"]]


def _terms(agg: dict) -> dict:
    return {str(b.get("key_as_string", b["key"])): b["doc_count"] for b in agg["buckets"]}


def _user_filters(pos, neg) -> tuple[list, list]:
    """Chip của dashboard: chỉ `user` áp dụng được cho log, các trường khác là của alert."""
    return L.filter_clauses([x for x in pos if x[0] == "user"], [x for x in neg if x[0] == "user"], L.LOG_FIELDS)


@app.get("/api/health")
def health(request: Request):
    days = _alert_days()
    return {"es": es.cluster.health()["status"], "agent_ready": AGENT is not None, "analyst": request.state.user, "role": request.state.role,
            "alert_days": days, "baseline": BASELINE is not None}


def _before(asof: int | None) -> list[dict]:
    """Phát lại: alert chỉ hiện sau khi giờ của nó đã kết thúc; alert incident (tính theo cả ngày) chỉ hiện khi ngày đã kết thúc."""
    if asof is None:
        return []
    now = L.iso(BASE + timedelta(seconds=asof))
    return [{"range": {"timestamp": {"lt": now}}},
            {"bool": {"should": [{"bool": {"must_not": {"exists": {"field": "incident.visible_at"}}}},
                                 {"range": {"incident.visible_at": {"lte": now}}}], "minimum_should_match": 1}}]


NOT_INCIDENT = {"bool": {"must_not": {"term": {"source": "incident"}}}}  # incident có hàng đợi riêng (tab Incidents)


OPEN_ONLY = {"bool": {"must_not": {"terms": {"status": list(L.DECIDED)}}}}


@app.get("/api/overview")
def overview(asof: int | None = Query(default=None, ge=0)):
    """Trang chính: cần xem ai trước và vì sao, tính tới thời điểm phát lại."""
    now = asof if asof is not None else (_alert_days()[1] + 1) * 86400
    critical = {"term": {"severity": "critical"}}
    since = lambda h: {"range": {"timestamp": {"gte": L.iso(BASE + timedelta(seconds=now - h * 3600))}}}
    t0 = int(BASE.timestamp() * 1000) + (now - 48 * 3600) * 1000
    high = {"term": {"priority": "high"}}
    high_q = {"bool": {"filter": _before(now) + [OPEN_ONLY, high, NOT_INCIDENT]}}
    watch_q = {"bool": {"filter": _before(now) + [OPEN_ONLY, NOT_INCIDENT], "must_not": [high]}}
    a = es.search(index=ALERTS, size=0, query={"bool": {"filter": _before(now)}}, track_total_hits=True, aggs={
        "open": {"filter": OPEN_ONLY, "aggs": {
            "critical": {"filter": critical},
            "users": {"terms": {"field": "user", "size": 6}, "aggs": {"score": {"max": {"field": "anomaly_score"}}}},
            "tactic": {"terms": {"field": "mitre.tactic", "size": 10}}}},
        "last24": {"filter": since(24)},
        "analyzed": {"filter": {"exists": {"field": "agent_analysis.summary"}}},
        "trend": {"filter": since(48), "aggs": {"h": {
            "date_histogram": {"field": "timestamp", "fixed_interval": "1h", "min_doc_count": 0,
                               "extended_bounds": {"min": t0, "max": t0 + 47 * 3600000}},
            "aggs": {"critical": {"filter": critical}}}}},
    })
    def row(a):
        return {**L.to_row(a, RULES, BASE), "reason": L.reason(a, BASELINE), "agent_summary": (a.get("agent_analysis") or {}).get("summary")}

    q = es.search(index=ALERTS, query=high_q, size=1000, sort=[{"timestamp": "desc"}])
    grouped = L.group_queue([row(h["_source"]) for h in q["hits"]["hits"]])
    w = es.search(index=ALERTS, query=watch_q, size=30, track_total_hits=True, sort=[
        {"_script": {"type": "number", "order": "asc", "script": {
            "lang": "painless", "params": {"m": L.SEV_RANK},
            "source": "((Number) params.m[doc['severity'].value]).doubleValue()"}}},
        {"timestamp": "desc"}, {"anomaly_score": "desc"}])
    x, base_ms = a["aggregations"], BASE.timestamp() * 1000
    return {
        "asof": now, "total": a["hits"]["total"]["value"], "open": x["open"]["doc_count"],
        "open_critical": x["open"]["critical"]["doc_count"], "last24": x["last24"]["doc_count"],
        "analyzed": x["analyzed"]["doc_count"],
        "high_groups": len(grouped), "queue": grouped[:15],
        "watch": [row(h["_source"]) for h in w["hits"]["hits"]], "watch_total": w["hits"]["total"]["value"],
        "users": [{"name": b["key"], "n": b["doc_count"], "score": b["score"]["value"]} for b in x["open"]["users"]["buckets"]],
        "tactics": _terms(x["open"]["tactic"]),
        "trend": [{"t": int((b["key"] - base_ms) / 1000), "n": b["doc_count"], "critical": b["critical"]["doc_count"]}
                  for b in x["trend"]["h"]["buckets"]],
    }


FACETS = {"severity": None, "priority": None, "status": "new", "tactic": None}
SORTS = {"time": [{"timestamp": "desc"}, {"anomaly_score": "desc"}],
         "score": [{"anomaly_score": "desc"}, {"timestamp": "desc"}]}


def _alert_query(q, pos, neg, skip=None, asof=None) -> dict:
    must, must_not = L.filter_clauses(pos, neg, L.ALERT_FIELDS, skip)
    return {"bool": {"must": must + L.text_clauses(q, L.ALERT_TEXT_FIELDS) + _before(asof), "must_not": must_not}}


@app.get("/api/alerts")
def alerts(q: str | None = None, f: list[str] = Query(default=[]), nf: list[str] = Query(default=[]),
           sort: str = "time", page: int = Query(default=0, ge=0, le=199),
           size: int = Query(default=PAGE, ge=1, le=PAGE), asof: int | None = Query(default=None, ge=0)):
    pos, neg = L.split_pairs(f), L.split_pairs(nf)
    if sort not in SORTS:
        raise ValueError("sort must be time or score")
    aggs = {}
    for name, missing in FACETS.items():
        terms = {"field": L.ALERT_FIELDS[name], "size": 30}
        if missing:
            terms["missing"] = missing
        aggs[name] = {"filter": _alert_query(q, pos, neg, skip=name, asof=asof), "aggs": {"v": {"terms": terms}}}
    r = es.search(index=ALERTS, query=_alert_query(q, pos, neg, asof=asof), sort=SORTS[sort], from_=page * size, size=size,
                  track_total_hits=True, aggs=aggs)
    return {"total": r["hits"]["total"]["value"], "page": page, "size": size,
            "rows": [L.to_row(a, RULES, BASE) for a in _sources(r)],
            "facets": {k: _terms(v["v"]) for k, v in r["aggregations"].items()}}


@app.get("/api/alerts.csv")
def alerts_csv(q: str | None = None, f: list[str] = Query(default=[]), nf: list[str] = Query(default=[]),
               asof: int | None = Query(default=None, ge=0)):
    r = es.search(index=ALERTS, query=_alert_query(q, L.split_pairs(f), L.split_pairs(nf), asof=asof),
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
    q = {"term": {F["user"]: a["user"]}}
    hist = es.search(index=LOGS, size=0, query=q, aggs={
        "w": {"filter": {"range": {F["day"]: {"gte": max(0, d - 13), "lte": d}}},
              "aggs": {"d": {"terms": {"field": F["day"], "size": 20}}}}})["aggregations"]["w"]["d"]
    counts = {b["key"]: b["doc_count"] for b in hist["buckets"]}
    window = {"bool": {"filter": [q, {"range": {F["time"]: {"gte": start, "lt": start + 3600}}}]}}
    ev = es.search(index=LOGS, query=window, sort=[{F["time"]: "desc"}], size=8, track_total_hits=True)
    table, source = L.feature_table(a, BASELINE)
    rule = RULES.get(a.get("rule_id") or "")
    return {
        "alert": row,
        "features": a["features"], "is_human_prob": a.get("is_human_prob"),
        "table": table, "baseline_source": source,
        "history": [{"day": x, "n": counts.get(x, 0)} for x in range(max(0, d - 13), d + 1)],
        "events": _logs(ev), "events_total": ev["hits"]["total"]["value"],
        "rule": {"id": a["rule_id"], "title": rule["title"], "description": rule["description"],
                 "falsepositives": rule.get("falsepositives", [])} if rule else None,
        "evidence": Ev.fetch_evidence(es, LOGS, a, BASE),
        "agent_analysis": a.get("agent_analysis"), "agent_run": a.get("agent_run"),
        "reviewed_by": a.get("reviewed_by"), "reviewed_at": a.get("reviewed_at"),
        "audit": a.get("audit") or [], "incident": a.get("incident"),
    }


class StatusChange(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=200)
    status: str
    note: str = Field(default="", max_length=2000)
    asof: int | None = Field(default=None, ge=0)  # giờ phát lại lúc analyst quyết định, để tính MTTA/MTTR


STATUS_SCRIPT = """
String prev = ctx._source.status == null ? 'new' : ctx._source.status;
if (prev == params.status) { ctx.op = 'none'; return; }
if (ctx._source.audit == null) { ctx._source.audit = []; }
Map e = ['ts': params.ts, 'actor': params.actor, 'from': prev, 'to': params.status, 'note': params.note];
if (params.replay_ts != null) { e.replay_ts = params.replay_ts; }
ctx._source.audit.add(e);
ctx._source.status = params.status;
if (params.decided) { ctx._source.reviewed_by = params.actor; ctx._source.reviewed_at = params.ts; }
else { ctx._source.remove('reviewed_by'); ctx._source.remove('reviewed_at'); }
"""


@app.post("/api/alerts/status")
def change_status(body: StatusChange, request: Request):
    if body.status not in L.STATUSES:
        raise ValueError(f"Invalid status: {body.status}")
    ts = L.iso(datetime.now(timezone.utc))
    changed = 0
    for alert_id in body.ids:
        if not ID_RE.match(alert_id):
            raise HTTPException(400, "Invalid alert ID")
        try:
            r = es.update(index=ALERTS, id=alert_id, script={"lang": "painless", "source": STATUS_SCRIPT, "params": {
                "status": body.status, "note": body.note.strip(), "ts": ts, "actor": request.state.user,
                "replay_ts": None if body.asof is None else L.iso(BASE + timedelta(seconds=body.asof)),
                "decided": body.status in L.DECIDED}})
        except NotFoundError:
            raise HTTPException(404, f"Alert not found: {alert_id}") from None
        changed += r["result"] == "updated"
        if r["result"] == "updated":
            audit("alert_status", request, target=alert_id, status=body.status, note=body.note.strip() or None,
                  replay_ts=None if body.asof is None else L.iso(BASE + timedelta(seconds=body.asof)))
    es.indices.refresh(index=ALERTS)
    return {"changed": changed}


class AgentRequest(BaseModel):
    force: bool = False  # chạy lại dù alert đã có kết quả (tính phí API)


AGENT_SCRIPT = """
String prev = ctx._source.status == null ? 'new' : ctx._source.status;
if (ctx._source.audit == null) { ctx._source.audit = []; }
ctx._source.audit.add(['ts': params.run.ts, 'actor': 'agent', 'by': params.by, 'action': 'agent', 'from': prev, 'to': prev, 'note': params.note]);
ctx._source.agent_analysis = params.analysis;
ctx._source.agent_run = params.run;
"""


@app.post("/api/alerts/{alert_id}/agent")
def run_agent(alert_id: str, body: AgentRequest, request: Request):
    if body.force and request.state.role != "admin":
        raise HTTPException(403, "Re-running the Agent (paid API call) requires role admin")
    if AGENT is None:
        raise HTTPException(503, "AI Agent is not configured (missing LLM_API_KEY)")
    a = _get_alert(alert_id)
    if a.get("agent_analysis") and not body.force:  # bộ nhớ theo alert: không gọi model lần nữa
        return {"cached": True, "agent_analysis": a["agent_analysis"]}
    with _running_lock:
        if alert_id in _running:
            raise HTTPException(409, "The Agent is already analyzing this alert")
        _running.add(alert_id)
    try:
        result = AGENT.run(a)
    except ueba_agent.AgentError as e:
        raise HTTPException(502, str(e)) from None
    finally:
        with _running_lock:
            _running.discard(alert_id)
    run = {**result["run"], "ts": L.iso(datetime.now(timezone.utc))}
    x = result["analysis"]
    note = f"{x['summary']} (confidence {x['confidence']})"
    es.update(index=ALERTS, id=alert_id, refresh=True,
              script={"lang": "painless", "source": AGENT_SCRIPT, "params": {"analysis": x, "run": run, "note": note, "by": request.state.user}})
    audit("agent_run", request, target=alert_id, forced=body.force, confidence=x.get("confidence"),
          recommended_action=x.get("recommended_action"), model=run.get("model"), tokens=run.get("tokens"), queries=len(run.get("queries") or []))
    return {"cached": False, "agent_analysis": x, "agent_run": run}


def _log_query(q, pos, neg, day, h1, h2, skip=None, asof=None) -> dict:
    must, must_not = L.filter_clauses(pos, neg, L.LOG_FIELDS, skip)
    must += L.text_clauses(q, L.LOG_TEXT_FIELDS)
    if asof is not None:
        must.append({"range": {F["time"]: {"lt": asof}}})
    if day is not None:
        if not 0 <= h1 < h2 <= 24:
            raise ValueError("Invalid hour range")
        must.append({"range": {F["time"]: {"gte": day * 86400 + h1 * 3600, "lt": day * 86400 + h2 * 3600}}})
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
                page: int = Query(default=0, ge=0, le=199), asof: int | None = Query(default=None, ge=0)):
    pos, neg = L.split_pairs(f), L.split_pairs(nf)
    query = _log_query(q, pos, neg, day, h1, h2, asof=asof)
    step, lo, hi = _hist_spec(day, h1, h2)
    aggs = {"h": {"histogram": {"field": F["time"], "interval": step, "min_doc_count": 0,
                                "extended_bounds": {"min": lo, "max": hi}}}}
    for k, field in L.LOG_FIELDS.items():
        if k != "success":
            aggs["c_" + k] = {"cardinality": {"field": field}}
    r = es.search(index=LOGS, query=query, sort=[{F["time"]: "desc"}], from_=page * PAGE, size=PAGE,
                  track_total_hits=True, aggs=aggs, source_excludes=list(L.LABEL_FIELDS))
    a = r["aggregations"]
    return {"total": r["hits"]["total"]["value"], "page": page, "size": PAGE, "rows": _logs(r), "step": step,
            "histogram": [{"t": b["key"], "n": b["doc_count"]} for b in a["h"]["buckets"]],
            "distinct": {k[2:]: v["value"] for k, v in a.items() if k.startswith("c_")}}


@app.get("/api/logs/values")
def log_values(field: str, q: str | None = None, f: list[str] = Query(default=[]), nf: list[str] = Query(default=[]),
               day: int | None = Query(default=None, ge=0, le=60), h1: int = 0, h2: int = 24,
               asof: int | None = Query(default=None, ge=0)):
    if field not in L.LOG_FIELDS:
        raise ValueError(f"unsupported field: {field}")
    r = es.search(index=LOGS, size=0, query=_log_query(q, L.split_pairs(f), L.split_pairs(nf), day, h1, h2, skip=field, asof=asof),
                  aggs={"v": {"terms": {"field": L.LOG_FIELDS[field], "size": 50}}})
    return [{"v": k, "n": n} for k, n in _terms(r["aggregations"]["v"]).items()]


def _seen_edges(user: str, before: int) -> set:
    """Các cặp src→dst user đã dùng trước cửa sổ, tối đa 20.000 cặp."""
    seen, after = set(), None
    query = {"bool": {"filter": [{"term": {F["user"]: user}}, {"range": {F["time"]: {"lt": before}}}]}}
    for _ in range(20):
        comp = {"size": 1000, "sources": [{"s": {"terms": {"field": F["src_comp"]}}}, {"d": {"terms": {"field": F["dst_comp"]}}}]}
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
    query = {"bool": {"filter": [{"term": {F["user"]: a["user"]}}, {"range": {F["time"]: {"gte": start, "lt": start + 3600}}}]}}
    r = es.search(index=LOGS, query=query, sort=[{F["time"]: "asc"}], size=10000, track_total_hits=True,
                  source_excludes=list(L.LABEL_FIELDS))
    out = L.build_trace(_logs(r), _seen_edges(a["user"], start), a["user"])
    out.update(alert=L.to_row(a, RULES, BASE), events=r["hits"]["total"]["value"], truncated=r["hits"]["total"]["value"] > 10000)
    return out


SOC_TIMES = ROOT / "ml" / "reports" / "soc_times.json"
INCIDENTS = ROOT / "ml" / "reports" / "incidents.json"
CERT_RESULTS = ROOT / "ml" / "reports" / "cert2.json"


@app.get("/api/cert")
def cert_results():
    """Kết quả CERT r4.2 (ml/src/cert_eval2.py). Chỉ chỉ số tổng hợp, không có user hay sự kiện (giấy phép CERT)."""
    if not CERT_RESULTS.exists():
        return {"available": False}
    d = json.loads(CERT_RESULTS.read_text(encoding="utf-8"))
    return {"available": True, "selected": d["selected"], "gain_val": d["gain_val"], "selection": d["selection"], "test": d["test"]}


@app.get("/api/incidents")
def incidents(asof: int | None = Query(default=None, ge=0)):
    """Incident theo ngày (ml/src/risk_incidents.py): user rủi ro cao nhất + máy bàn đạp.
    Điểm tính theo cả ngày nên chỉ hiện incident của những ngày đã kết thúc."""
    if not INCIDENTS.exists():
        return {"available": False, "day": None, "users": [], "hosts": []}
    d = json.loads(INCIDENTS.read_text(encoding="utf-8"))
    done = [x for x in d["items"] if asof is None or (x["day"] + 1) * 86400 <= asof]
    if not done:
        return {"available": True, "day": None, "users": [], "hosts": [], "params": d["params"]}
    day = max(x["day"] for x in done)
    users = sorted([x for x in done if x["day"] == day and x["kind"] == "user"], key=lambda x: x["rank"])
    r = es.search(index=ALERTS, size=100, query={"bool": {"filter": [{"term": {"source": "incident"}}, {"term": {"incident.day": day}}]}},
                  source=["alert_id", "user", "status"])
    ids = {h["_source"]["user"]: (h["_source"]["alert_id"], h["_source"].get("status") or "new") for h in r["hits"]["hits"]}
    users = [{**x, "alert_id": ids.get(x["entity"], (None, None))[0], "status": ids.get(x["entity"], (None, None))[1]} for x in users]
    hosts = sorted([x for x in done if x["day"] == day and x["kind"] == "host"], key=lambda x: (x["watch"], -x["host_score"]))
    return {"available": True, "day": day, "users": users, "hosts": hosts, "params": d["params"],
            "user_budget": d["user_budget"], "host_budget": d["host_budget"], "watch_days": d["watch_days"]}


@app.get("/api/metrics")
def soc_metrics():
    """MTTA/MTTR theo giờ phát lại, tính từ nhật ký quyết định; MTTD lấy từ ml/reports/soc_times.json.

    Alert chỉ có thể được phát hiện khi giờ của nó kết thúc, nên mốc của alert là cuối cửa sổ.
    MTTA: tới lần đổi trạng thái đầu tiên. MTTR: tới lúc chốt (approved/rejected). Chỉ tính các bước có replay_ts."""
    # audit không được index (mapping dynamic: false) nên không lọc bằng exists được; số alert nhỏ, đọc hết rồi lọc
    r = es.search(index=ALERTS, size=10000, query={"match_all": {}}, source=["timestamp", "audit", "status"])
    ack, res = [], []
    for h in r["hits"]["hits"]:
        a = h["_source"]
        end = L.window_start(a["timestamp"], BASE) + 3600
        steps = [x for x in a.get("audit") or [] if x.get("replay_ts") and x.get("actor") != "agent"]
        if steps:
            ack.append(L.lanl_seconds(steps[0]["replay_ts"], BASE) - end)
            done = [x for x in steps if x.get("to") in L.DECIDED]
            if done:
                res.append(L.lanl_seconds(done[-1]["replay_ts"], BASE) - end)
    stat = lambda v: {"n": len(v), "median_hours": round(sorted(v)[len(v) // 2] / 3600, 2) if v else None}  # noqa: E731
    mttd = json.loads(SOC_TIMES.read_text(encoding="utf-8")) if SOC_TIMES.exists() else None
    # Theo incident (giai đoạn 5): chỉ incident đã có người xử lý (gửi duyệt hoặc kết luận đổi trạng thái khỏi "new")
    try:
        touched = _sources(es.search(index=SOC_INCIDENTS, size=10000, source=["visible_at", "status", "verdict", "actions"],
                                     query={"terms": {"status": ["investigating", "closed"]}}))
    except NotFoundError:
        touched = []
    mttd_v3 = ROOT / "ml" / "reports" / "soc_times_v3.json"
    return {"mtta": stat(ack), "mttr": stat(res), "mttd": mttd,
            "incident": AP.response_times(touched),
            "mttd_incident": json.loads(mttd_v3.read_text(encoding="utf-8")) if mttd_v3.exists() else None}


# ---------- Incident, duyệt hai người, IOC (giai đoạn 5) ----------
SOC_INCIDENTS = env("INCIDENTS_INDEX", "soc-incidents")
SOC_IOC = env("IOC_INDEX", "soc-ioc")
REPLAY_BASE = {"lanl": L.parse_ts("2026-10-01T00:00:00Z"), "cert": L.parse_ts("2010-01-01T00:00:00Z")}
LIST_FIELDS = ["incident_id", "entity", "event", "day", "risk", "status", "verdict", "visible_at", "playbook.kind",
               "playbook.confidence", "playbook.containment", "actions.status", "actions.impact"]


class Note(BaseModel):
    note: str = Field(default="", max_length=2000)
    asof: int | None = Field(default=None, ge=0)  # giờ phát lại (giây từ mốc của bộ dữ liệu)


class Verdict(Note):
    value: str


class NewAction(Note):
    type: str
    target: str = Field(max_length=128)


class Decision(Note):
    decision: str


def _now() -> str:
    return L.iso(datetime.now(timezone.utc))


def _replay(inc: dict, asof: int | None) -> str | None:
    return None if asof is None else L.iso(REPLAY_BASE[inc["event"]["dataset"]] + timedelta(seconds=asof))


def _get_incident(incident_id: str) -> tuple[dict, dict]:
    if not ID_RE.match(incident_id):
        raise HTTPException(400, "Invalid incident ID")
    try:
        r = es.get(index=SOC_INCIDENTS, id=incident_id)
    except NotFoundError:
        raise HTTPException(404, "Incident not found") from None
    return r["_source"], {"if_seq_no": r["_seq_no"], "if_primary_term": r["_primary_term"]}


def _save_incident(inc: dict, version: dict):
    """Ghi lại cả tài liệu, chỉ khi chưa ai sửa từ lúc đọc (chống hai người duyệt cùng lúc)."""
    try:
        es.index(index=SOC_INCIDENTS, id=inc["incident_id"], document=inc, refresh="wait_for", **version)
    except ApiError as e:
        if getattr(e, "status_code", None) == 409:
            raise HTTPException(409, "The incident was changed by someone else, reload and try again") from None
        raise


def _workflow(request: Request, step: str, target: str, fn):
    """Chạy một bước của quy trình; lỗi quy tắc được ghi vào nhật ký kiểm toán."""
    try:
        return fn()
    except AP.Forbidden as e:
        audit(step, request, target=target, outcome="failure", reason=str(e))
        raise HTTPException(403, str(e)) from None
    except AP.Conflict as e:
        raise HTTPException(409, str(e)) from None
    except KeyError as e:
        raise HTTPException(404, str(e.args[0])) from None


def _summary(inc: dict) -> dict:
    acts = inc.get("actions") or []
    return {**{k: inc.get(k) for k in ("incident_id", "entity", "day", "risk", "status", "verdict", "visible_at")},
            "dataset": inc["event"]["dataset"], "kind": (inc.get("playbook") or {}).get("kind"),
            "confidence": (inc.get("playbook") or {}).get("confidence"), "containment": (inc.get("playbook") or {}).get("containment"),
            "pending": sum(a["status"] == "pending" for a in acts), "proposed_impact": sum(a["status"] == "proposed" and a.get("impact") for a in acts)}


@app.get("/api/soc/incidents")
def soc_incidents(dataset: str = "lanl", day: int | None = Query(default=None, ge=0, le=600), status: str | None = None,
                  asof: int | None = Query(default=None, ge=0), page: int = Query(default=0, ge=0, le=199)):
    """Incident của giai đoạn 3; khi phát lại chỉ hiện incident đã hiện ra (visible_at <= giờ phát lại)."""
    if dataset not in REPLAY_BASE:
        raise ValueError("dataset must be lanl or cert")
    if status is not None and status not in AP.INCIDENT_STATUS:
        raise ValueError(f"status must be one of {AP.INCIDENT_STATUS}")
    flt = [{"term": {"event.dataset": dataset}}]
    if day is not None:
        flt.append({"term": {"day": day}})
    if status:
        flt.append({"term": {"status": status}})
    if asof is not None:
        flt.append({"range": {"visible_at": {"lte": L.iso(REPLAY_BASE[dataset] + timedelta(seconds=asof))}}})
    r = es.search(index=SOC_INCIDENTS, query={"bool": {"filter": flt}}, sort=[{"day": "desc"}, {"risk.rank": "asc"}],
                  from_=page * PAGE, size=PAGE, track_total_hits=True, source=LIST_FIELDS + ["actions.action_id"])
    return {"total": r["hits"]["total"]["value"], "page": page, "rows": [_summary(x) for x in _sources(r)]}


@app.get("/api/soc/incidents/{incident_id}")
def soc_incident(incident_id: str):
    return _get_incident(incident_id)[0]


@app.post("/api/soc/incidents/{incident_id}/verdict")
def soc_verdict(incident_id: str, body: Verdict, request: Request):
    inc, ver = _get_incident(incident_id)
    new = _workflow(request, "incident_verdict", incident_id, lambda: AP.set_verdict(
        inc, body.value, request.state.user, request.state.role, _now(), body.note.strip(), _replay(inc, body.asof)))
    _save_incident(new, ver)
    audit("incident_verdict", request, target=incident_id, value=body.value, status=new["status"], replay_ts=_replay(inc, body.asof))
    return _summary(new)


@app.post("/api/soc/incidents/{incident_id}/actions")
def soc_add_action(incident_id: str, body: NewAction, request: Request):
    inc, ver = _get_incident(incident_id)
    new, a = _workflow(request, "action_proposed", incident_id, lambda: AP.add_action(
        inc, body.type, body.target.strip(), request.state.user, request.state.role, _now(), body.note.strip(), _replay(inc, body.asof)))
    _save_incident(new, ver)
    audit("action_proposed", request, target=a["action_id"], incident=incident_id, type=a["type"], d3fend=a["d3fend"], object=a["target"])
    return a


@app.post("/api/soc/incidents/{incident_id}/actions/{action_id}/submit")
def soc_submit(incident_id: str, action_id: str, body: Note, request: Request):
    inc, ver = _get_incident(incident_id)
    new, a = _workflow(request, "action_submitted", action_id, lambda: AP.submit(
        inc, action_id, request.state.user, request.state.role, _now(), body.note.strip(), _replay(inc, body.asof)))
    _save_incident(new, ver)
    audit("action_submitted", request, target=action_id, incident=incident_id, type=a["type"], status=a["status"], object=a["target"])
    return a


@app.get("/api/soc/approvals")
def soc_approvals(dataset: str | None = None):
    """Hàng đợi duyệt của lead: incident có hành động đang chờ duyệt."""
    flt = [{"nested": {"path": "actions", "query": {"term": {"actions.status": "pending"}}}}]
    if dataset:
        flt.append({"term": {"event.dataset": dataset}})
    r = es.search(index=SOC_INCIDENTS, query={"bool": {"filter": flt}}, size=200, sort=[{"day": "asc"}, {"risk.rank": "asc"}])
    out = []
    for inc in _sources(r):
        for a in inc.get("actions") or []:
            if a["status"] == "pending":
                out.append({"incident": _summary(inc), "action": a})
    return {"total": len(out), "rows": out}


@app.post("/api/soc/approvals/{incident_id}/{action_id}")
def soc_decide(incident_id: str, action_id: str, body: Decision, request: Request):
    inc, ver = _get_incident(incident_id)
    new, a, ioc = _workflow(request, "action_decided", action_id, lambda: AP.decide(
        inc, action_id, body.decision, request.state.user, request.state.role, _now(), body.note.strip(), _replay(inc, body.asof)))
    _save_incident(new, ver)
    audit("action_" + body.decision, request, target=action_id, incident=incident_id, type=a["type"], object=a["target"],
          proposed_by=a["proposed"]["by"], submitted_by=(a.get("submitted") or {}).get("by"))
    if ioc is not None:
        es.index(index=SOC_IOC, id=ioc["ioc_id"], document=ioc, refresh="wait_for")  # id cố định: ghi lại không tạo bản trùng
        audit("ioc_created", request, target=ioc["ioc_id"], indicator=ioc["indicator"], incident=incident_id, valid_from=ioc["valid_from"])
    return {"action": a, "ioc": ioc}


@app.get("/api/soc/ioc")
def soc_ioc_list(active: bool | None = None):
    q = {"term": {"active": active}} if active is not None else {"match_all": {}}
    r = es.search(index=SOC_IOC, query=q, size=500, sort=[{"@timestamp": "desc"}])
    return {"total": len(r["hits"]["hits"]), "rows": _sources(r)}


@app.post("/api/soc/ioc/{ioc_id}/revoke")
def soc_ioc_revoke(ioc_id: str, body: Note, request: Request):
    if not ID_RE.match(ioc_id):
        raise HTTPException(400, "Invalid IOC ID")
    try:
        r = es.get(index=SOC_IOC, id=ioc_id)
    except NotFoundError:
        raise HTTPException(404, "IOC not found") from None
    new = _workflow(request, "ioc_revoked", ioc_id, lambda: AP.revoke_ioc(r["_source"], request.state.user, request.state.role,
                                                                          _now(), body.note.strip()))
    es.index(index=SOC_IOC, id=ioc_id, document=new, refresh="wait_for", if_seq_no=r["_seq_no"], if_primary_term=r["_primary_term"])
    audit("ioc_revoked", request, target=ioc_id, indicator=new["indicator"], note=body.note.strip())
    return new


@app.get("/api/soc/audit")
def soc_audit(limit: int = Query(default=200, ge=1, le=2000)):
    """Nhật ký kiểm toán (lead): các bản ghi mới nhất và kết quả kiểm tra toàn bộ chuỗi băm."""
    if AUDIT is None:
        return {"available": False}
    rows = AUDIT.store.all()
    problems = A.verify(rows)
    return {"available": True, "total": len(rows), "chain_ok": not problems, "problems": problems[:20], "rows": rows[-limit:][::-1]}


app.mount("/", StaticFiles(directory=HERE.parent / "web", html=True), name="web")
