"""Test sạch v2 CERT r6.2 (PLAN_v2.md mục 4). Chạy cả v1 (V3 AE đã khoá) và v2 (cấu hình FROZEN_v2), mỗi mô hình MỘT lần.

Phần đọc dữ liệu giống test sạch 1 (cert_clean_test.py: email chỉ Send, đếm tệp đính kèm, file chỉ to_removable_media
cho đặc trưng v1); đặc trưng bổ sung v2 bằng v2_cert.extra. Chỉ sửa phần đọc cho khớp định dạng r6.2 nếu cần (ghi lại ở đây).

  features : đọc r6.2 -> data/processed/cert_user_day_r62_nolabel.parquet (KHÔNG đọc đáp án)
  check    : kiểm tra định dạng (số dòng, cột, khoảng ngày); không chấm, không đọc đáp án
  label    : (chỉ sau FROZEN_v2) gắn nhãn từ answers -> cert_user_day_r62.parquet
  score    : CHẠY MỘT LẦN
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score as ap

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cert_clean_test as ct  # noqa: E402
import cert_load as cl  # noqa: E402
import v2_cert as vc  # noqa: E402
from cert_eval import boot, md  # noqa: E402
from cert_eval2 import score_models  # noqa: E402
from common import PROC, REPORTS  # noqa: E402

R62 = Path(vc.DIRS["r6.2"])
NOLAB = PROC / "cert_user_day_r62_nolabel.parquet"
OUT = PROC / "cert_user_day_r62.parquet"


def features():
    cl.CERT_DIR = R62
    t0 = time.time()
    lg = cl.read("logon.csv", ["date", "user"])
    start, users = lg.day.min(), lg.user.nunique()
    print(f"logon: từ {start.date()} đến {lg.day.max().date()}, {users} user", flush=True)
    parts = [cl.logon_features(start), cl.device_features(), ct.file_features_r52(), ct.email_features_r52()]
    print(f"logon/device/file/email xong, {time.time() - t0:.0f}s", flush=True)
    parts.append(cl.http_features(users))
    f = parts[0]
    for p in parts[1:]:
        f = f.join(p, how="outer")
    f = f.reset_index()
    count_cols = [c for c in f.columns if c.startswith(("n_", "x_", "cat_")) or c == "email_bytes"]
    f[count_cols] = f[count_cols].fillna(0)
    f["first_logon_hour"] = f.first_logon_hour.fillna(-1)
    f["last_logoff_hour"] = f.last_logoff_hour.fillna(-1)
    f["dnum"] = (f.day - start).dt.days
    f.to_parquet(NOLAB, index=False)
    print(f"Xong: {len(f):,} user-ngày, {time.time() - t0:.0f}s -> {NOLAB}", flush=True)


def check():
    f = pd.read_parquet(NOLAB)
    print(f"{len(f):,} user-ngày, {f.user.nunique()} user, từ {f.day.min().date()} đến {f.day.max().date()}")
    print(f"Trước {vc.SPLIT.date()}: {(f.day < vc.SPLIT).sum():,} user-ngày; từ {vc.SPLIT.date()}: {(f.day >= vc.SPLIT).sum():,}")
    print(f[[c for c in f.columns if c.startswith(("n_", "x_")) or c == "email_bytes"]].describe().T[["mean", "max"]].round(2).to_string())


def score(a):
    cfg = {**vc.FINAL, **json.loads(a.cfg)}
    f, v1c, v2c = vc.build("r6.2", cfg)
    fit = (f.day < vc.SPLIT).to_numpy()
    t = ~fit
    rows, sc = [], {}
    for name, cols in (("v1", v1c), ("v2", v2c)):
        X = f[cols].to_numpy(float)
        sc[name] = score_models(X[fit], X, fit)["AE"]
        rows.append(vc.evaluate(f, sc[name], fit, f"{name} [{len(cols)} feature]"))
        print(rows[-1], flush=True)
    d = f[t].assign(_v2=sc["v2"][t], _v1=sc["v1"][t], _b=f.activity[t].to_numpy())
    crit = pd.DataFrame([("v2 − baseline hoạt động", *boot(d, "_v2", "_b")), ("v2 − v1", *boot(d, "_v2", "_v1")),
                         ("v1 − baseline hoạt động (tham khảo)", *boot(d, "_v1", "_b"))], columns=["so sánh", "chênh PR-AUC", "CI 2,5%", "CI 97,5%"])
    passed = bool(crit.iloc[0, 2] > 0 and crit.iloc[1, 2] > 0)
    text = ["# Test sạch v2: CERT r6.2 (tự sinh bởi v2_clean_cert.py)", "", f"Cấu hình v2: {json.dumps(cfg)}. Fit trước {vc.SPLIT.date()}. Chạy một lần.", "",
            md(pd.DataFrame(rows)), "", "## Tiêu chí (PLAN_v2.md mục 4)", md(crit), "", f"Kết luận: **{'ĐẠT' if passed else 'KHÔNG ĐẠT'}**"]
    (REPORTS / "v2_clean_cert.md").write_text("\n".join(text), encoding="utf-8")
    print("\n".join(text))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    import argparse
    ap_ = argparse.ArgumentParser()
    ap_.add_argument("stage", choices=["features", "check", "score"])
    ap_.add_argument("--cfg", default="{}")
    a = ap_.parse_args()
    {"features": lambda: features(), "check": lambda: check(), "score": lambda: score(a)}[a.stage]()
