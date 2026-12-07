"""Engine đánh giá luật phát hiện (Sigma v2: luật cơ sở + luật tương quan) trên log đã gộp theo ngày.

Mỗi file detections/*.yml có hai tài liệu YAML:
  1. luật cơ sở: `detection` (các khối điều kiện + `condition`), `logsource`;
  2. luật tương quan: `correlation` với `type`, `rules` (tên luật cơ sở), `group-by`, `timespan`, `condition`.

Hỗ trợ:
  event_count   tổng số sự kiện của nhóm trong cửa sổ >= ngưỡng
  value_count   số giá trị khác nhau của `condition.field` trong nhóm >= ngưỡng
  new_terms     số tổ hợp `fields` lần đầu xuất hiện (so với mọi ngày trước) trong nhóm >= ngưỡng
                (kiểu luật "new terms" của Elastic; Sigma v2 chưa có). Tuỳ chọn `known`: tổ hợp con phải đã từng
                xuất hiện trong log trước đó (ví dụ cặp máy cũ nhưng lần đầu dùng NTLM).
Tuỳ chọn `with`: nhóm phải có thêm ít nhất `min` sự kiện khớp một khối điều kiện khác (ví dụ thất bại rồi thành công).
Ngưỡng `gte: auto` được chọn bởi tune.py chỉ theo lưu lượng cảnh báo ở giai đoạn train (không dùng nhãn), kèm
allowlist: thực thể kích hoạt luật trong >= `allowlist_min_share` số ngày train được coi là hành vi đã biết và bỏ qua.
Allowlist lưu dạng mã băm (entity_hash), không lưu tên tài khoản.

Đầu vào: DataFrame có cột tên trường ECS, cột `day` (số nguyên), `n` (số sự kiện gộp), có thể có `hour`.
Gặp cú pháp không hỗ trợ thì báo lỗi thay vì đánh giá sai.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import pandas as pd
import yaml

HERE = Path(__file__).resolve().parent
DETECTIONS = HERE / "detections"
THRESHOLDS = HERE / "thresholds.json"
PRIVATE_ALLOWLIST = HERE.parents[1] / "ml" / "data" / "processed" / "rules_allowlist_cert.json"  # gitignore (giấy phép CERT)
MODIFIERS = {"gt", "gte", "lt", "lte", "startswith", "endswith", "contains", "ioc"}
TYPES = {"event_count", "value_count", "new_terms"}


@dataclass
class Rule:
    name: str
    title: str
    description: str
    level: str
    tags: list
    logsource: dict
    detection: dict
    corr: dict
    file: str
    extra: dict = field(default_factory=dict)

    @property
    def allowlist(self) -> set[str]:
        return set(self.extra.get("allowlist", []))

    @property
    def threshold(self):
        return self.corr["condition"]["gte"]

    @property
    def entity(self) -> str:
        return self.corr["soc_entity"]

    @property
    def techniques(self) -> list[str]:
        return [t.split(".", 1)[1].upper() for t in self.tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]

    @property
    def tactics(self) -> list[str]:
        return [t.split(".", 1)[1] for t in self.tags if t.startswith("attack.") and not re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]


def load_rules(folder: Path = DETECTIONS, thresholds: Path | None = THRESHOLDS) -> dict[str, Rule]:
    tuned = json.loads(thresholds.read_text(encoding="utf-8")) if thresholds and thresholds.exists() else {}
    private = json.loads(PRIVATE_ALLOWLIST.read_text(encoding="utf-8")) if thresholds and PRIVATE_ALLOWLIST.exists() else {}
    rules = {}
    for p in sorted(Path(folder).glob("*.yml")):
        docs = [d for d in yaml.safe_load_all(p.read_text(encoding="utf-8")) if d]
        if len(docs) != 2 or "detection" not in docs[0] or "correlation" not in docs[1]:
            raise ValueError(f"{p.name}: need a base rule and a correlation rule")
        base, corr = docs
        c = corr["correlation"]
        if c["type"] not in TYPES:
            raise ValueError(f"{p.name}: unsupported correlation type {c['type']}")
        if c["rules"] != [base["name"]]:
            raise ValueError(f"{p.name}: correlation must reference {base['name']}")
        if c["timespan"] not in ("1d", "1h"):
            raise ValueError(f"{p.name}: timespan must be 1d or 1h")
        if "soc_entity" not in c:
            raise ValueError(f"{p.name}: missing soc_entity")
        c = dict(c, condition=dict(c["condition"]))
        t = tuned.get(corr["name"], {})
        if c["condition"]["gte"] == "auto":
            c["condition"]["gte"] = t.get("threshold", "auto")
        _check_detection(p.name, base["detection"])
        rules[corr["name"]] = Rule(corr["name"], corr["title"], base.get("description", ""), corr.get("level", base.get("level", "medium")),
                                   base.get("tags", []), base["logsource"], base["detection"], c, p.name,
                                   {"base": base["name"], "falsepositives": base.get("falsepositives", []), "tuning": corr.get("tuning", {}),
                                    "allowlist": t.get("allowlist", private.get(corr["name"], []))})
    return rules


def _check_detection(fname: str, det: dict):
    for k, block in det.items():
        if k == "condition":
            continue
        for key in block:
            mod = key.partition("|")[2]
            if mod and mod not in MODIFIERS:
                raise ValueError(f"{fname}: unsupported modifier {mod}")
    _parse_condition(det["condition"], det)


def _parse_condition(cond: str, det: dict) -> list[tuple[bool, str]]:
    """'a', 'a and not b', 'a and b and not c' -> [(negate, name)]."""
    out = []
    for part in cond.split(" and "):
        tok = part.strip().split()
        neg = tok[0] == "not"
        name = tok[-1]
        if len(tok) != (2 if neg else 1) or name not in det or name == "condition":
            raise ValueError(f"unsupported condition: {cond}")
        out.append((neg, name))
    return out


def _block(df: pd.DataFrame, block: dict, ioc: set | None) -> pd.Series:
    m = pd.Series(True, index=df.index)
    for key, val in block.items():
        f, _, mod = key.partition("|")
        col = df[f]
        if mod == "ioc":
            m &= col.astype(str).isin(ioc or set())
        elif mod in ("gt", "gte", "lt", "lte"):
            m &= {"gt": col > val, "gte": col >= val, "lt": col < val, "lte": col <= val}[mod]
        elif mod in ("startswith", "endswith", "contains"):
            s = col.astype(str)
            vals = val if isinstance(val, list) else [val]
            hit = pd.Series(False, index=df.index)
            for v in vals:
                hit |= getattr(s.str, mod)(v) if mod != "contains" else s.str.contains(v, regex=False)
            m &= hit
        elif isinstance(val, list):
            m &= col.isin(val)
        else:
            m &= col == val
    return m


def select(df: pd.DataFrame, det: dict, name: str | None = None, ioc: set | None = None) -> pd.Series:
    if name is not None:
        return _block(df, det[name], ioc)
    m = pd.Series(True, index=df.index)
    for neg, n in _parse_condition(det["condition"], det):
        b = _block(df, det[n], ioc)
        m &= ~b if neg else b
    return m


def scores(rule: Rule, df: pd.DataFrame, days: tuple[int, int], ioc: set | None = None) -> pd.DataFrame:
    """Giá trị tương quan của mọi nhóm trong [days], chưa áp ngưỡng. Cột: day, (hour), group-by..., value."""
    c = rule.corr
    keys = ["day"] + (["hour"] if c["timespan"] == "1h" else []) + list(c["group-by"])
    sel = df[select(df, rule.detection, ioc=ioc)]
    if c["type"] == "new_terms":
        terms = list(c["fields"])
        first = sel.groupby(terms, observed=True)["day"].transform("min")
        new = sel[sel["day"] == first].drop_duplicates(terms)
        if c.get("known"):
            kn = list(c["known"])
            first_any = df.groupby(kn, observed=True)["day"].min().rename("_known_first").reset_index()
            new = new.merge(first_any, on=kn, how="left")
            new = new[new["_known_first"] < new["day"]].drop(columns="_known_first")
        part = new[new["day"].between(*days)]
        out = part.groupby(keys, observed=True).size().rename("value").reset_index()
    else:
        part = sel[sel["day"].between(*days)]
        if c["type"] == "event_count":
            out = part.groupby(keys, observed=True)["n"].sum().rename("value").reset_index()
        else:
            out = part.groupby(keys, observed=True)[c["condition"]["field"]].nunique().rename("value").reset_index()
    if c.get("with") and len(out):
        w = df[select(df, rule.detection, c["with"]["detection"], ioc) & df["day"].between(*days)]
        cnt = w.groupby(keys, observed=True)["n"].sum().rename("with_n").reset_index()
        out = out.merge(cnt, on=keys, how="inner")
        out = out[out["with_n"] >= c["with"].get("min", 1)].drop(columns="with_n")
    return out[out["value"] > 0].reset_index(drop=True)


def entity_hash(name) -> str:
    return hashlib.sha256(str(name).encode()).hexdigest()[:16]


def allowlist_from(s: pd.DataFrame, entity: str, threshold, min_days: int) -> set[str]:
    """Thực thể vượt ngưỡng trong >= min_days ngày khác nhau (tính trên điểm của giai đoạn train)."""
    hit = s[s["value"] >= threshold]
    days = hit.groupby(hit[entity].astype(str), observed=True)["day"].nunique()
    return {entity_hash(e) for e in days[days >= min_days].index}


def alerts(rule: Rule, df: pd.DataFrame, days: tuple[int, int], threshold=None, ioc: set | None = None,
           allowlist: set[str] | None = None) -> pd.DataFrame:
    """Cảnh báo: mỗi nhóm vượt ngưỡng trong một cửa sổ, trừ thực thể trong allowlist. Cột: rule, day, (hour), entity, value, group."""
    t = rule.threshold if threshold is None else threshold
    if t == "auto":
        raise ValueError(f"{rule.name}: threshold not tuned yet (run tune.py)")
    allow = rule.allowlist if allowlist is None else allowlist
    s = scores(rule, df, days, ioc)
    s = s[s["value"] >= t]
    if allow:
        s = s[~s[rule.entity].astype(str).map(entity_hash).isin(allow)]
    grp = list(rule.corr["group-by"])
    out = pd.DataFrame({"rule": rule.name, "day": s["day"].to_numpy(), "entity": s[rule.entity].astype(str).to_numpy(),
                        "value": s["value"].to_numpy()})
    if "hour" in s:
        out["hour"] = s["hour"].to_numpy()
    out["group"] = [json.dumps({k: str(v) for k, v in zip(grp, row)}, ensure_ascii=False) for row in s[grp].itertuples(index=False)]
    return out
