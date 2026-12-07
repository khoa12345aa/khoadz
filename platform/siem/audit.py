"""Nhật ký kiểm toán chỉ ghi thêm, nối chuỗi băm.

Mỗi bản ghi có `seq` tăng dần và `hash = SHA-256(bản ghi không có hash)`, trong đó có `prev_hash` của bản trước.
Trên Elasticsearch, `_id = seq` và ghi bằng op_type=create: tài khoản soc_app chỉ có quyền create_doc nên không
ghi đè hay xoá được. Nếu ai đó dùng quyền cao hơn để sửa hoặc xoá, verify() phát hiện vì chuỗi băm bị đứt hoặc thiếu số thứ tự.

Nơi lưu: Elasticsearch (index soc-audit) hoặc file JSON Lines (khi chạy không có ES, ví dụ test).
Nếu ES lỗi lúc ghi, bản ghi được ghi tạm vào file dự phòng để không mất dấu vết; verify_siem.py báo nếu file này có dữ liệu.
"""
from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64
FIELDS = ("@timestamp", "seq", "actor", "role", "action", "target", "outcome", "source", "detail", "prev_hash")


def digest(rec: dict) -> str:
    body = {k: rec.get(k) for k in FIELDS}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def verify(records: list[dict]) -> list[str]:
    """Kiểm tra chuỗi (đã sắp theo seq). Rỗng là toàn vẹn."""
    out, prev, expect = [], GENESIS, 1
    for r in records:
        if r.get("seq") != expect:
            out.append(f"seq {expect} missing (found {r.get('seq')})")
            expect = r.get("seq") or expect
        if r.get("prev_hash") != prev:
            out.append(f"seq {r.get('seq')}: prev_hash does not match the previous record")
        if digest(r) != r.get("hash"):
            out.append(f"seq {r.get('seq')}: content was modified")
        prev, expect = r.get("hash"), expect + 1
    return out


class FileStore:
    def __init__(self, path: Path):
        self.path = Path(path)

    def tail(self) -> dict | None:
        if not self.path.exists():
            return None
        last = None
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                last = line
        return json.loads(last) if last else None

    def create(self, rec: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def all(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(x) for x in self.path.read_text(encoding="utf-8").splitlines() if x.strip()]


class ESStore:
    def __init__(self, es, index: str = "soc-audit"):
        self.es, self.index = es, index

    def tail(self) -> dict | None:
        r = self.es.search(index=self.index, size=1, sort=[{"seq": "desc"}], query={"match_all": {}})
        hits = r["hits"]["hits"]
        return hits[0]["_source"] if hits else None

    def create(self, rec: dict) -> None:
        self.es.create(index=self.index, id=str(rec["seq"]), document=rec, refresh="wait_for")

    def all(self, page: int = 5000) -> list[dict]:
        out, after = [], None
        while True:
            kw = {"search_after": after} if after else {}
            r = self.es.search(index=self.index, size=page, sort=[{"seq": "asc"}], query={"match_all": {}}, **kw)
            hits = r["hits"]["hits"]
            out += [h["_source"] for h in hits]
            if len(hits) < page:
                return out
            after = hits[-1]["sort"]


class AuditLog:
    def __init__(self, store, fallback: Path | None = None):
        self.store, self.fallback = store, (FileStore(fallback) if fallback else None)
        self.lock = threading.Lock()
        self._head = None  # (seq, hash) của bản ghi cuối, đọc lười lần đầu ghi

    def _load_head(self):
        t = self.store.tail()
        self._head = (t["seq"], t["hash"]) if t else (0, GENESIS)

    def write(self, action: str, actor: str | None, role: str | None = None, target: str | None = None,
              outcome: str = "success", ip: str | None = None, **detail) -> dict:
        with self.lock:
            for attempt in range(3):
                if self._head is None:
                    self._load_head()
                seq, prev = self._head
                rec = {"@timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "seq": seq + 1,
                       "actor": actor, "role": role, "action": action, "target": target, "outcome": outcome,
                       "source": {"ip": ip}, "detail": detail or None, "prev_hash": prev}
                rec["hash"] = digest(rec)
                try:
                    self.store.create(rec)
                except Exception as e:  # noqa: BLE001
                    if _is_conflict(e) and attempt < 2:  # tiến trình khác vừa ghi cùng seq: đọc lại đầu chuỗi
                        self._head = None
                        continue
                    if self.fallback is None:
                        raise
                    self._head = None
                    self.fallback.create({**rec, "fallback_error": type(e).__name__})
                    return rec
                self._head = (rec["seq"], rec["hash"])
                return rec
        raise RuntimeError("audit write failed")


def _is_conflict(e: Exception) -> bool:
    return getattr(e, "status_code", None) == 409 or getattr(getattr(e, "meta", None), "status", None) == 409
