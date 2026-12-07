"""Chuỗi di chuyển ngang trên đồ thị đăng nhập LANL, dựng từ một incident, chỉ với log tới hết ngày của incident.

  máy nguồn đáng ngờ (pivot) -> tài khoản liên quan -> máy bị chạm tới (bước 1) -> máy bị chạm tới tiếp (bước 2)

- Đồ thị: đăng nhập thành công, từ xa (nguồn khác đích), của tài khoản người dùng (không gồm tài khoản máy và dịch vụ).
- "Mới" = cặp (tài khoản, máy nguồn) hoặc (tài khoản, máy đích) lần đầu xuất hiện trong ngày đó (lịch sử từ ngày 0).
- Tài khoản liên quan = tài khoản đăng nhập lần đầu từ máy pivot trong ngày; máy bị chạm = máy đích mới của các tài khoản
  đó đi từ pivot; bước 2 = máy đích mới đi từ các máy bước 1, cùng tài khoản liên quan.
- Incident theo tài khoản: pivot là máy nguồn mới của tài khoản trong ngày có nhiều tài khoản liên quan nhất
  (không có máy nguồn mới -> không có pivot, chỉ theo dõi tài khoản).
- Độ tin cậy = phân vị của điểm chuỗi log1p(số tài khoản) + log1p(số máy bước 1) so với mọi máy-ngày của train (ngày 2–7).
Không đọc nhãn.
"""
from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "rules"))
import data_lanl  # noqa: E402

MAX_LIST = 50  # số tài khoản / máy tối đa ghi trong playbook


@dataclass
class Chain:
    pivot: str | None
    accounts: list[str]
    hop1: list[str]
    hop2: list[str]
    score: float
    confidence: float
    n_accounts: int = 0
    n_hosts: int = 0
    notes: list[str] = field(default_factory=list)


def edges(last: int = data_lanl.LAST_DAY) -> pd.DataFrame:
    """Cạnh (user, src, dst, day) thành công, từ xa, tài khoản người dùng, kèm cờ cặp mới."""
    a = data_lanl.auth(last)
    a = a[(a["event.outcome"] == "success") & a["soc.remote"] & (a["soc.account_type"] == "user")]
    e = pd.DataFrame({"user": a["user.name"].astype(str), "src": a["source.address"].astype(str),
                      "dst": a["destination.address"].astype(str), "day": a["day"].astype(int)}).drop_duplicates()
    e["new_src"] = e["day"] == e.groupby(["user", "src"])["day"].transform("min")
    e["new_dst"] = e["day"] == e.groupby(["user", "dst"])["day"].transform("min")
    return e.reset_index(drop=True)


def chain_sizes(e: pd.DataFrame) -> pd.DataFrame:
    """Cho mọi máy-ngày: số tài khoản liên quan và số máy bước 1 (vector hoá, dùng cho phân bố train)."""
    acc = e[e["new_src"]][["src", "day", "user"]].drop_duplicates()
    h1 = e[e["new_dst"]].merge(acc, on=["src", "day", "user"])[["src", "day", "dst"]].drop_duplicates()
    s = acc.groupby(["src", "day"]).size().rename("n_acc").to_frame()
    s = s.join(h1.groupby(["src", "day"]).size().rename("n_hop1"), how="left").fillna(0).reset_index()
    s["score"] = np.log1p(s["n_acc"]) + np.log1p(s["n_hop1"])
    return s


class LanlChains:
    def __init__(self, e: pd.DataFrame, train: tuple[int, int] = data_lanl.TRAIN):
        self.e = e
        self.by_day = {d: x for d, x in e.groupby("day")}
        sz = chain_sizes(e)
        self.ref = np.sort(sz[sz["day"].between(*train)]["score"].to_numpy())
        self.sizes = sz.set_index(["src", "day"])

    def confidence(self, score: float) -> float:
        return float(np.searchsorted(self.ref, score, "left") + np.searchsorted(self.ref, score, "right")) / (2 * len(self.ref))

    def for_host(self, host: str, day: int) -> Chain:
        x = self.by_day.get(day, self.e.iloc[0:0])
        acc = sorted(set(x[(x["src"] == host) & x["new_src"]]["user"]))
        if not acc:
            return Chain(host, [], [], [], 0.0, 0.0, notes=["máy không có tài khoản mới trong ngày"])
        hop1 = sorted(set(x[(x["src"] == host) & x["new_dst"] & x["user"].isin(acc)]["dst"]) - {host})
        hop2 = sorted(set(x[x["src"].isin(hop1) & x["new_dst"] & x["user"].isin(acc)]["dst"]) - set(hop1) - {host})
        score = float(np.log1p(len(acc)) + np.log1p(len(hop1)))
        return Chain(host, acc[:MAX_LIST], hop1[:MAX_LIST], hop2[:MAX_LIST], score, self.confidence(score),
                     n_accounts=len(acc), n_hosts=len(hop1) + len(hop2))

    def for_user(self, user: str, day: int) -> Chain:
        x = self.by_day.get(day, self.e.iloc[0:0])
        srcs = sorted(set(x[(x["user"] == user) & x["new_src"]]["src"]))
        if not srcs:
            mine = sorted(set(x[(x["user"] == user) & x["new_dst"]]["dst"]))
            return Chain(None, [user], mine[:MAX_LIST], [], 0.0, 0.0, n_accounts=1, n_hosts=len(mine),
                         notes=["tài khoản không đăng nhập từ máy nguồn mới trong ngày: không có pivot"])
        best = max(srcs, key=lambda s: (self.sizes["score"].get((s, day), 0.0), s))
        c = self.for_host(best, day)
        if len(srcs) > 1:
            c.notes.append(f"{len(srcs)} máy nguồn mới, chọn máy có chuỗi lớn nhất")
        return c
