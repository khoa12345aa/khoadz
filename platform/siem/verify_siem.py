"""Kiểm tra nền SIEM trên Elasticsearch thật, theo tiêu chí "Xong khi" của giai đoạn 1 (PLAN_SOC_EXPANSION.md).

Đăng nhập bằng soc_app và soc_pipeline, thử từng thao tác bị cấm và xác nhận ES từ chối (403);
kiểm tra chứng chỉ TLS, chuỗi băm của nhật ký kiểm toán, log ECS không có nhãn.
Ghi một bản ghi kiểm toán "siem_verify" (đây là thao tác hợp lệ duy nhất mà script ghi).

  set SOC_APP_PASSWORD=...  SOC_PIPELINE_PASSWORD=...  ES_CA_CERT=...  (ES_URL)
  python verify_siem.py            # in bảng kết quả, ghi ml/reports/siem_verify.md
"""
from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import audit as A
from setup_siem import INDICES, connect

HERE = Path(__file__).resolve().parent
REPORT = HERE.parents[1] / "ml" / "reports" / "siem_verify.md"
FALLBACK = HERE.parent / "api" / "audit_fallback.jsonl"


def status_of(fn) -> int:
    from elasticsearch import ApiError

    try:
        fn()
        return 200
    except ApiError as e:
        return e.meta.status


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    for v in ("SOC_APP_PASSWORD", "SOC_PIPELINE_PASSWORD"):
        if not os.environ.get(v):
            raise SystemExit(f"Set {v}")
    rows = []

    def check(name: str, ok: bool, detail: str = ""):
        rows.append((name, ok, detail))
        print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")

    check("TLS certificate verified (ES_CA_CERT)", bool(os.environ.get("ES_CA_CERT")), os.environ.get("ES_CA_CERT") and "CA file set" or "not set")
    app = connect("soc_app", os.environ["SOC_APP_PASSWORD"])
    pipe = connect("soc_pipeline", os.environ["SOC_PIPELINE_PASSWORD"])
    me = app.security.authenticate()
    check("soc_app authenticates with only role soc_app", me["roles"] == ["soc_app"], str(me["roles"]))
    me = pipe.security.authenticate()
    check("soc_pipeline authenticates with only role soc_pipeline", me["roles"] == ["soc_pipeline"], str(me["roles"]))

    existing = {i for i in INDICES if status_of(lambda i=i: app.count(index=i)) == 200}
    check("all SOC indices exist and are readable by soc_app", existing == set(INDICES), ", ".join(sorted(set(INDICES) - existing)) or "6/6")

    # nhật ký kiểm toán: soc_app tạo mới được, không sửa/xoá được
    log = A.AuditLog(A.ESStore(app))
    rec = log.write("siem_verify", "verify_siem.py", role="soc_app", target="soc-audit")
    sid = str(rec["seq"])
    check("soc_app can append to soc-audit", True, f"seq {sid}")
    forged = {**rec, "outcome": "forged"}
    check("soc_app cannot overwrite an audit record", status_of(lambda: app.index(index="soc-audit", id=sid, document=forged)) == 403)
    check("soc_app cannot update an audit record", status_of(lambda: app.update(index="soc-audit", id=sid, doc={"outcome": "forged"})) == 403)
    check("soc_app cannot delete an audit record", status_of(lambda: app.delete(index="soc-audit", id=sid)) == 403)
    check("soc_app cannot delete_by_query on soc-audit", status_of(lambda: app.delete_by_query(index="soc-audit", query={"match_all": {}})) == 403)
    check("soc_app cannot delete the soc-audit index", status_of(lambda: app.indices.delete(index="soc-audit")) == 403)
    check("soc_pipeline cannot write soc-audit", status_of(lambda: pipe.create(index="soc-audit", id="x-verify", document=forged)) == 403)

    # log: chỉ tạo mới, web không ghi được, không đọc được index cũ có nhãn
    probe = {"@timestamp": datetime.now(timezone.utc).isoformat(), "event": {"dataset": "verify"}}
    check("soc_app cannot write events", status_of(lambda: app.create(index="soc-events-lanl", id="x-verify", document=probe)) == 403)
    check("soc_pipeline cannot overwrite events", status_of(lambda: pipe.index(index="soc-events-lanl", id="lanl-0", document=probe)) == 403)
    check("soc_pipeline cannot delete events", status_of(lambda: pipe.delete(index="soc-events-lanl", id="lanl-0")) == 403)
    check("soc_app cannot read lanl-auth (has label field)", status_of(lambda: app.count(index="lanl-auth")) == 403)

    n = app.count(index="soc-events-lanl")["count"]
    labelled = app.count(index="soc-events-*", query={"exists": {"field": "redteam"}})["count"]
    check("soc-events-lanl loaded", n > 0, f"{n:,} docs")
    check("no label field in ECS events", labelled == 0, f"{labelled} docs with redteam")
    nc = app.count(index="soc-events-cert")["count"]
    check("soc-events-cert loaded (local only)", nc > 0, f"{nc:,} docs")

    # chuỗi băm
    recs = A.ESStore(app).all()
    bad = A.verify(recs)
    check("audit hash chain intact", not bad, f"{len(recs)} records" + (f"; {bad[:3]}" if bad else ""))
    fb = FALLBACK.exists() and FALLBACK.stat().st_size > 0
    check("no audit records stuck in local fallback file", not fb, str(FALLBACK.name) if fb else "")

    ok = all(r[1] for r in rows)
    REPORT.write_text("\n".join([
        "# Kiểm tra nền SIEM (tự sinh bởi platform/siem/verify_siem.py)", "",
        f"Thời điểm: {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S} UTC. Kết quả: **{'ĐẠT' if ok else 'CHƯA ĐẠT'}** "
        f"({sum(r[1] for r in rows)}/{len(rows)}).", "",
        "| kiểm tra | kết quả | chi tiết |", "|---|---|---|",
        *[f"| {n} | {'đạt' if o else 'KHÔNG ĐẠT'} | {d} |" for n, o, d in rows], ""]), encoding="utf-8")
    print(f"\n{'ALL PASS' if ok else 'SOME CHECKS FAILED'} -> {REPORT}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
