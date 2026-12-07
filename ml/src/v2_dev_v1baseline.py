"""v2 - mốc so sánh: mô hình v1 ĐÃ KHOÁ (inject_eval.pipeline) trên bộ chèn PHÁT TRIỂN (ngày 8-29).

  python src/v2_dev_v1baseline.py
"""
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inject_eval as ie  # noqa: E402
import v2_dev_inject as vd  # noqa: E402
import v2_lanl_model as vm  # noqa: E402
from common import REPORTS  # noqa: E402

if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    ie.WORK = vd.WORK_DEV
    params = json.loads((REPORTS / "incidents.json").read_text(encoding="utf-8"))["params"]
    res = {}
    for tag, daily, us in (("goc", ie.D_ORIG, ie.US_ORIG), ("dev", vd.D_DEV, vd.WORK_DEV / "full_user_src_day.parquet")):
        s, rk, top, hq = ie.pipeline(daily, us, f"v1_{tag}", params)
        res[tag] = dict(s=s, rk=rk, top=top, hq=hq)
    plan = pd.read_csv(vd.DEV_INJ / "inject_plan.csv")
    r = vm.eval_inject(res["goc"], res["dev"], plan)
    r.to_csv(vd.WORK_DEV / "inject_v1.csv", index=False)
    line = (f"[v1 đã khoá] red team val {vm.eval_red(res['goc'], 8, 19)}, test đã xem {vm.eval_red(res['goc'], 20, 29)}\n"
            f"  {vm.summary(r, 'chèn')}")
    print(line)
    with open(REPORTS / "v2_dev_log.md", "a", encoding="utf-8") as fh:
        fh.write(line + "\n\n")
