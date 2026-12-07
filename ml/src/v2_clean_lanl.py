"""Test sạch v2 LANL (PLAN_v2.md mục 3). Chỉ chạy các bước convert/plan sau khi FROZEN_v2.md đã đóng dấu thời gian.

  convert : mở dữ liệu niêm phong, áp quy tắc chọn mẫu + bộ chuyển đã khoá (v2_attack_convert) -> mau_test.csv, info_test.csv
  plan    : chen_lanl (logic v1) với SEED 2027, 10 lần/mẫu, ngày 30-57; chia lượt sao cho mỗi lượt <= 5 lần chèn/ngày
  derive  : sinh dữ liệu từng lượt (v2_lanl_data derive)
  score   : chạy v1 (đã khoá, inject_eval.pipeline) và v2 (cấu hình FROZEN_v2) trên gốc + từng lượt; chấm; McNemar
  (bước score cũng dùng được cho bộ PHÁT TRIỂN để chạy thử: --batches <thư mục inject_dev> --last-day 29)
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
import zipfile
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import binomtest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import v2_attack_convert as ac  # noqa: E402
import v2_lanl_model as vm  # noqa: E402
from common import PROC, REPORTS  # noqa: E402

ATTACK = Path("E:/SOC-UEBA/data_attack")
SEALED = ATTACK / "sealed_v2"
TEST_DIR = ATTACK / "v2_test"
TEST_FOLDERS = ("Lateral Movement", "Credential Access")
SEED, REPS, DAY_MIN, DAY_MAX, PER_DAY = 2027, 10, 30, 57, 5


def convert(a):
    TEST_DIR.mkdir(exist_ok=True)
    T, I = [], []
    for z in ("empire_smbexec_dcerpc_smb_svcctl", "empire_psremoting_stager"):
        with zipfile.ZipFile(SEALED / f"{z}.zip") as zf:
            recs = [r for n in zf.namelist() if n.lower().endswith(".json") for r in ac.otrf_records(zf.read(n).decode("utf-8", "replace"))]
        tpl, info = ac.convert_source(f"otrf__{z}", recs, "OTRF")
        I.append({**info, "source": "OTRF"})
        if tpl is not None:
            T.append(tpl)
    with zipfile.ZipFile(SEALED / "EVTX-ATTACK-SAMPLES-4ceed2f.zip") as zf, tempfile.TemporaryDirectory() as td:
        names = sorted(n for n in zf.namelist() if n.lower().endswith(".evtx") and n.split("/")[1] in TEST_FOLDERS)
        for n in names:
            p = Path(td) / "x.evtx"
            p.write_bytes(zf.read(n))
            folder = n.split("/")[1]
            name = f"evtx__{folder.replace(' ', '_')}__{Path(n).stem}"
            try:
                recs = list(ac.evtx_records(p))
            except Exception as ex:
                I.append(dict(sample=name, rows=0, note=f"lỗi đọc: {ex}", source=folder))
                continue
            tpl, info = ac.convert_source(name, recs, folder)
            I.append({**info, "source": folder})
            if tpl is not None:
                T.append(tpl)
    info = pd.DataFrame(I)
    info["kept"] = info.rows.fillna(0) > 0
    info.to_csv(TEST_DIR / "info_test.csv", index=False)
    pd.concat(T).to_csv(TEST_DIR / "mau_test.csv", index=False)
    print(info.groupby("source").agg(files=("sample", "size"), giu=("kept", "sum")).to_string())


def plan(a):
    sys.path.insert(0, str(ATTACK))
    import chen_lanl as cl
    cl.SEED, cl.REPS, cl.DAY_MIN, cl.DAY_MAX = SEED, REPS, DAY_MIN, DAY_MAX
    allp = TEST_DIR / "all"
    sys.argv = ["chen_lanl.py", "--daily-dir", str(PROC / "lanl_full_daily_57"), "--mau", str(TEST_DIR / "mau_test.csv"), "--out", str(allp)]
    cl.main()
    p = pd.read_csv(allp / "inject_plan.csv")
    lab = pd.read_csv(allp / "inject_labels.csv")
    lines = pd.read_csv(allp / "inject_auth.txt", header=None)
    # chia lượt: duyệt theo thứ tự kế hoạch, đặt vào lượt đầu tiên còn chỗ trong ngày đó
    load, batch = {}, []
    for d in p.day:
        b = 0
        while load.get((b, d), 0) >= PER_DAY:
            b += 1
        load[(b, d)] = load.get((b, d), 0) + 1
        batch.append(b)
    p["batch"] = batch
    lab = lab.merge(p[["inject_id", "batch"]], on="inject_id")
    key = lab[["time", "user"]].assign(user=lambda x: x.user.astype(str) + "@DOM1")
    for b, g in p.groupby("batch"):
        out = TEST_DIR / f"batch{b:02d}"
        out.mkdir(exist_ok=True)
        g.drop(columns="batch").to_csv(out / "inject_plan.csv", index=False)
        lb = lab[lab.batch == b].drop(columns="batch")
        lb.to_csv(out / "inject_labels.csv", index=False)
        # dòng log của lượt: khớp theo (time, user, src, dst) với nhãn của lượt
        k = set(zip(lb.time, lb.user.astype(str) + "@DOM1", lb.src_comp.astype(str), lb.dst_comp.astype(str)))
        sel = [(t, u, s, d) in k for t, u, s, d in zip(lines[0], lines[1], lines[3], lines[4])]
        lines[sel].to_csv(out / "inject_auth.txt", header=False, index=False)
    print(p.groupby("batch").size().to_string())


def mcnemar(a_caught: np.ndarray, b_caught: np.ndarray):
    """Kiểm định McNemar chính xác: b (v2) bắt mà a (v1) không, so với ngược lại."""
    n10, n01 = int((b_caught & ~a_caught).sum()), int((a_caught & ~b_caught).sum())
    p = binomtest(n10, n10 + n01, 0.5, alternative="greater").pvalue if n10 + n01 else 1.0
    return n10, n01, p


def score(a):
    import inject_eval as ie
    cfg = {**vm.FINAL, **json.loads(a.cfg)} if a.cfg != "{}" else dict(vm.FINAL)
    params = json.loads((REPORTS / "incidents.json").read_text(encoding="utf-8"))["params"]
    batches = [Path(x) for x in a.batches]
    orig_name = "orig"

    def v1(name):
        d = PROC / f"lanl_v2_{name}"
        s, rk, top, hq = ie.pipeline(d, d / "full_user_src_day.parquet", f"v1_{name}", params)
        return dict(s=s, rk=rk, top=top, hq=hq)

    ro1, ro2 = v1(orig_name), vm.pipeline(orig_name, cfg, a.last_day)
    R = []
    for i, b in enumerate(batches):
        name = a.names[i] if a.names else a.prefix + b.name
        p = pd.read_csv(b / "inject_plan.csv")
        r1 = vm.eval_inject(ro1, v1(name), p).set_index("inject_id")
        r2 = vm.eval_inject(ro2, vm.pipeline(name, cfg, a.last_day), p).set_index("inject_id")
        R.append(r1[["sample", "day", "caught", "already"]].rename(columns={"caught": "v1", "already": "v1_already"})
                 .join(r2[["caught", "already", "by_user", "by_host"]].rename(columns={"caught": "v2", "already": "v2_already"})))
        print(f"lượt {b.name}: v1 {int(R[-1].v1.sum())}, v2 {int(R[-1].v2.sum())} / {len(p)}", flush=True)
    r = pd.concat(R)
    r.to_csv(PROC / f"v2_clean_{a.tag}.csv")
    n10, n01, pv = mcnemar(r.v1.to_numpy(bool), r.v2.to_numpy(bool))
    red = {"v1 val": vm.eval_red(ro1, 8, 19), "v2 val": vm.eval_red(ro2, 8, 19), "v1 test đã xem": vm.eval_red(ro1, 20, 29), "v2 test đã xem": vm.eval_red(ro2, 20, 29)}
    per = r.groupby("sample").agg(n=("v1", "size"), v1=("v1", "sum"), v2=("v2", "sum"))
    print(per.to_string())
    print(f"Tổng v1 {int(r.v1.sum())}/{len(r)}, v2 {int(r.v2.sum())}/{len(r)}; McNemar: v2 hơn {n10}, v1 hơn {n01}, p = {pv:.4g}; red team {red}")
    json.dump({"tag": a.tag, "cfg": cfg, "n": len(r), "v1": int(r.v1.sum()), "v2": int(r.v2.sum()), "n10": n10, "n01": n01, "p": pv, "red": red,
               "per_sample": per.reset_index().to_dict("records")}, open(REPORTS / f"v2_clean_{a.tag}.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["convert", "plan", "score"])
    ap.add_argument("--batches", nargs="*", default=[])
    ap.add_argument("--prefix", default="test_")
    ap.add_argument("--names", nargs="*", default=[])
    ap.add_argument("--last-day", type=int, default=57)
    ap.add_argument("--cfg", default="{}")
    ap.add_argument("--tag", default="test")
    a = ap.parse_args()
    {"convert": convert, "plan": plan, "score": score}[a.stage](a)
