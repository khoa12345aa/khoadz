"""Điểm ML theo nhân viên-ngày của CERT r4.2, bằng mô hình đã chọn và đóng băng (V3 AE, ml/reports/cert2.json).

Gọi lại đúng các hàm của ml/src/cert_eval2.py (không sửa file đóng băng), cùng quy trình:
  train + validation: fit trên train (trước 2010-07-01) -> điểm cho validation không thấy dữ liệu validation khi fit;
  test: fit lại trên train + validation (như cert_eval2.py) -> điểm cho test.
Không dùng nhãn khi fit. Kết quả ở ml/data/processed (gitignore, giấy phép CERT).

  python cert_ml_scores.py       -> ml/data/processed/risk_cert_ml.parquet (user, day, score), ~10 phút
"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ml" / "src"))
from cert_eval import self_deviation  # noqa: E402
from cert_eval2 import CAT, HISTORY_DAYS, TRAIN_END, VAL_END, WIN_BASE, score_models, windows  # noqa: E402
from common import PROC  # noqa: E402

EPOCH = pd.Timestamp("2010-01-01")
MODEL = "AE"  # cert2.json: selected = "V3 AE"


def features() -> tuple[pd.DataFrame, list[str]]:
    """Giống phần chuẩn bị của cert_eval2.main() cho tập đặc trưng V3."""
    f = pd.read_parquet(PROC / "cert_user_day.parquet").drop(columns=["scenario", "label", "insider"], errors="ignore")
    counts0 = [c for c in f.columns if c.startswith("n_") or c == "email_bytes"]
    extra = [c for c in f.columns if c.startswith("x_")]
    f["x_email_size_mean"] = np.where(f.n_email > 0, f.email_bytes / f.n_email.clip(lower=1), 0)
    extra.append("x_email_size_mean")
    allc = counts0 + extra + CAT
    f[allc] = np.log1p(f[allc])
    f, wcols = windows(f, WIN_BASE)
    f, _ = windows(f, CAT)
    f = self_deviation(f, counts0 + extra + wcols)
    zc = [c for c in f.columns if c.startswith("z_")]
    f[zc] = f[zc].clip(-10, 10)
    cols = counts0 + extra + ["first_logon_hour", "last_logoff_hour"] + wcols + ["z_" + c for c in counts0 + extra + wcols]
    f = f[f.day >= f.day.min() + pd.Timedelta(days=HISTORY_DAYS)].reset_index(drop=True)
    return f, cols


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    f, cols = features()
    X = f[cols].to_numpy(float)
    train = (f.day < TRAIN_END).to_numpy()
    val = ((f.day >= TRAIN_END) & (f.day < VAL_END)).to_numpy()
    test = (f.day >= VAL_END).to_numpy()
    s1 = score_models(X[train], X, train)[MODEL]
    print("fit on train done", flush=True)
    s2 = score_models(X[train | val], X, train | val)[MODEL]
    print("fit on train+val done", flush=True)
    score = np.where(test, s2, s1)
    out = pd.DataFrame({"user": f.user.astype(str), "day": (f.day - EPOCH).dt.days.astype("int16"), "score": score})
    out.to_parquet(PROC / "risk_cert_ml.parquet", index=False)
    print(f"{len(out):,} user-days -> {PROC / 'risk_cert_ml.parquet'}")


if __name__ == "__main__":
    main()
