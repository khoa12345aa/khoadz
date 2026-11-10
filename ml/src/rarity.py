"""Độ hiếm có tần suất của cặp user–máy trên các đăng nhập từ xa (nguồn khác đích).

Đếm số lần user đã dùng từng máy, số đếm giảm một nửa sau mỗi 7 ngày. `new_dst` chỉ biết máy
"lần đầu" hay không, nên kẻ tấn công quay lại máy đã chạm sẽ không bị coi là lạ; độ hiếm thì vẫn cao.

Chống đầu độc lịch sử: cửa sổ đã bị cảnh báo vẫn được chấm nhưng không cộng vào số đếm.
Mọi giá trị chỉ dùng số đếm TRƯỚC cửa sổ đang tính nên không nhìn tương lai.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from common import RARITY_FEATURES


def _walk(keys: np.ndarray, wins: np.ndarray, counts: np.ndarray, flagged: np.ndarray, decay: float) -> np.ndarray:
    """Số đếm đã giảm dần ngay trước mỗi cửa sổ. Đầu vào đã xếp theo (cặp user–máy, win)."""
    prior = np.zeros(len(keys))
    c, prev_key, prev_win = 0.0, -1, 0
    for i in range(len(keys)):
        if keys[i] != prev_key:
            c = 0.0
        else:
            c *= decay ** (wins[i] - prev_win)
        prior[i] = c
        if not flagged[i]:
            c += counts[i]
        prev_key, prev_win = keys[i], wins[i]
    return prior


def rarity_table(events: pd.DataFrame, flagged: pd.DataFrame, window: int = 3600, half_life_hours: float = 168) -> pd.DataFrame:
    """Trả về bảng (user, win) với 4 cột RARITY_FEATURES. `flagged` có cột user, win của cửa sổ bị cảnh báo."""
    src, dst = events["src_comp"].astype("category"), events["dst_comp"].astype("category")
    hosts = src.cat.categories.union(dst.cat.categories)
    src, dst = src.cat.set_categories(hosts), dst.cat.set_categories(hosts)
    remote = (src.cat.codes != dst.cat.codes).to_numpy()
    base = pd.DataFrame({"user": events["user"].astype(str).to_numpy()[remote], "win": (events["time"].to_numpy() // window)[remote]})
    marks = flagged[["user", "win"]].astype({"user": str, "win": "int64"}).drop_duplicates().assign(_q=True)
    decay = 0.5 ** (window / 3600 / half_life_hours)
    parts = []
    for side, codes in (("dst", dst.cat.codes.to_numpy()[remote]), ("src", src.cat.codes.to_numpy()[remote])):
        g = base.assign(host=codes).groupby(["user", "host", "win"], sort=True).size().rename("n").reset_index()
        g = g.merge(marks, on=["user", "win"], how="left")
        pair = g.groupby(["user", "host"], sort=False).ngroup().to_numpy()
        g["prior"] = _walk(pair, g["win"].to_numpy(), g["n"].to_numpy(), g["_q"].notna().to_numpy(), decay)
        g["rare"] = 1 / (1 + g["prior"])
        g["seldom"] = g["prior"] < 1
        parts.append(g.groupby(["user", "win"], sort=False).agg(**{f"rare_{side}_max": ("rare", "max"), f"n_rare_{side}": ("seldom", "sum")}))
    return parts[0].join(parts[1], how="outer").fillna(0)[RARITY_FEATURES]
