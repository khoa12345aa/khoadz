"""Bước gắn nhãn test sạch v2 CERT r6.2 (viết SAU FROZEN_v2; tách file riêng để v2_clean_cert.py giữ nguyên mã băm).

Logic giống hệt cert_clean_test.labels_r52 / cert_load.labels; chỉ sửa cho khớp định dạng đáp án r6.2 (không đổi mô hình):
  - insiders.csv: chọn dòng dataset 6.2;
  - chi tiết mỗi kịch bản là MỘT file answers/r6.2-<kb>.csv (cột details), không phải thư mục r5.2-<kb>/<file>;
  - trường ngày trong file chi tiết có thể nằm trong dấu nháy kép -> bỏ dấu nháy trước khi đọc ngày.
Đầu vào: cert_user_day_r62_nolabel.parquet (v2_clean_cert.py features). Đầu ra: cert_user_day_r62.parquet (có label, scenario, insider).
"""
from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cert_load as cl  # noqa: E402
from v2_clean_cert import NOLAB, OUT  # noqa: E402


def labels_r62() -> pd.DataFrame:
    ins = pd.read_csv(cl.ANSWERS / "insiders.csv")
    ins = ins[ins.dataset.astype(str) == "6.2"]
    rows = []
    for r in ins.itertuples(index=False):
        p = cl.ANSWERS / r.details
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(",")
            if len(parts) > 3:
                rows.append((r.user, pd.to_datetime(parts[2].strip().strip('"'), format=cl.FMT).normalize(), int(r.scenario)))
    return pd.DataFrame(rows, columns=["user", "day", "scenario"]).drop_duplicates(["user", "day"])


def main():
    f = pd.read_parquet(NOLAB)
    lab = labels_r62()
    f = f.merge(lab, on=["user", "day"], how="left")
    f["label"] = f.scenario.notna().astype(int)
    f["scenario"] = f.scenario.fillna(0).astype(int)
    f["insider"] = f.user.isin(set(lab.user))
    f.to_parquet(OUT, index=False)
    miss = len(lab) - int(f.label.sum())
    print(f"Nhãn: {len(lab)} user-ngày độc hại của {lab.user.nunique()} insider; khớp {int(f.label.sum())}, không có dòng đặc trưng {miss} -> {OUT}")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
