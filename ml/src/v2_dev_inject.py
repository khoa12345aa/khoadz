"""v2 - dữ liệu PHÁT TRIỂN: chèn lại 7 mẫu OTRF đã dùng ở v1 vào LANL ngày 8-29 (PLAN_v2.md mục 1).

Dùng nguyên logic chen_lanl.py và inject_eval.build (không sửa hai file đã khoá), chỉ đổi:
  ngày 8-29, SEED 2028, thư mục đầu ra riêng.
Chia đôi để tránh khớp quá mức: ngày 8-19 dùng để chỉnh (tune), ngày 20-29 chỉ để kiểm tra lại (check).

  python src/v2_dev_inject.py plan    -> E:/SOC-UEBA/data_attack/inject_dev/
  python src/v2_dev_inject.py build   -> data/processed/lanl_daily_dev_inject/, data/processed/v2_dev/full_user_src_day.parquet
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import PROC, RAW  # noqa: E402

ATTACK = Path("E:/SOC-UEBA/data_attack")
DEV_INJ = ATTACK / "inject_dev"
D_DEV = PROC / "lanl_daily_dev_inject"
WORK_DEV = PROC / "v2_dev"
DAY_MIN, DAY_MAX, SEED = 8, 29, 2028
TUNE, CHECK = (8, 19), (20, 29)


def plan():
    sys.path.insert(0, str(ATTACK))
    import chen_lanl as cl
    cl.SEED, cl.DAY_MIN, cl.DAY_MAX = SEED, DAY_MIN, DAY_MAX
    sys.argv = ["chen_lanl.py", "--daily-dir", str(PROC / "lanl_full_daily_57"), "--mau", str(ATTACK / "mau_tan_cong.csv"), "--out", str(DEV_INJ)]
    cl.main()


def build():
    import argparse
    import inject_eval as ie
    ie.D_INJ, ie.WORK, ie.US_INJ = D_DEV, WORK_DEV, WORK_DEV / "full_user_src_day.parquet"
    ie.build(argparse.Namespace(inject=str(DEV_INJ), auth=str(RAW / "auth.txt.gz")))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    {"plan": plan, "build": build}[sys.argv[1]]()
