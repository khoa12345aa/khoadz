"""Tín hiệu theo cặp máy: số cặp máy mới với user có đăng nhập NTLM thành công trong mỗi cửa sổ.

Định nghĩa giống bước Bằng chứng (platform/api/evidence.py): cặp nguồn khác đích, không có '?',
chưa từng xuất hiện với user trước cửa sổ, và trong cửa sổ có ít nhất một lần NTLM thành công.
Chỉ dùng quá khứ của chính user nên không nhìn tương lai.
"""
from __future__ import annotations

import pandas as pd


def new_ntlm_pairs(events: pd.DataFrame, window: int = 3600) -> pd.DataFrame:
    """Trả về bảng (user, win, new_ntlm_pairs) cho các cửa sổ có ít nhất một cặp như vậy."""
    e = pd.DataFrame({"user": events["user"].astype(str).to_numpy(), "s": events["src_comp"].astype(str).to_numpy(),
                      "d": events["dst_comp"].astype(str).to_numpy(), "win": (events["time"] // window).to_numpy(),
                      "ntlm_ok": ((events["auth_type"].astype(str) == "NTLM") & events["success"].astype(bool)).to_numpy()})
    e = e[(e.s != e.d) & (e.s != "?") & (e.d != "?")]
    g = e.groupby(["user", "s", "d", "win"], sort=False).ntlm_ok.any().reset_index()
    first = g.groupby(["user", "s", "d"], sort=False).win.transform("min")
    hit = g[(g.win == first) & g.ntlm_ok]
    return hit.groupby(["user", "win"], sort=False).size().rename("new_ntlm_pairs").reset_index()
