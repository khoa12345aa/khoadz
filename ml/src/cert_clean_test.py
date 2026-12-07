"""Test sạch 1: CERT r5.2 với mô hình CERT đã đóng băng (FROZEN.md mục 1 và 2). Chạy ĐÚNG MỘT LẦN.

Mô hình không đổi: V3 Autoencoder, 3 seed (42, 7, 2024), trung bình sau ECDF; fit trên mọi user-ngày trước 2010-09-01
(sau 30 ngày lịch sử đầu); ngưỡng = phân vị 99,5% điểm trên phần fit; test từ 2010-09-01.
Mọi hàm tính feature và mô hình được import nguyên từ các file đã khoá (cert_load, cert_eval, cert_eval2, models).

Chỗ sửa phần đọc dữ liệu cho khớp r5.2 (FROZEN.md chỉ cho phép sửa phần này, giữ nguyên ý nghĩa feature):
  1. email.csv có thêm cột activity (Send / Receive; r5 thêm sự kiện nhận thư). r4.2 chỉ có thư gửi đi,
     nên chỉ giữ activity == "Send" để feature email vẫn là "thư user gửi".
  2. email.csv: cột attachments đổi từ SỐ tệp đính kèm sang DANH SÁCH "tên(kích thước);...".
     Đổi về số tệp = số phần tử khác rỗng, để n_attach giữ nghĩa "số tệp đính kèm".
  3. file.csv có thêm activity (File Open / File Write) và to_removable_media / from_removable_media.
     Ở r4.2 mỗi dòng là một lần chép file RA thiết bị ngoài, nên chỉ giữ to_removable_media == True.
  4. device.csv có thêm cột file_tree: không dùng (cert_load chỉ đọc date, user, activity).
  5. Nhãn: insiders.csv dòng dataset 5.2, chi tiết trong answers/r5.2-<kịch bản>/; có thêm kịch bản 4.
     Báo cáo theo KB1-KB4 (mở rộng hàm caught cho 4 kịch bản, chỉ phần báo cáo).
  6. Đường dẫn: CERT_DIR = r5.2, file trung gian cert_user_day_r52.parquet (không ghi đè file r4.2).
  Bỏ qua decoy_file.csv và cột mới khác (không có trong r4.2).

  python src/cert_clean_test.py load    # đọc r5.2 -> data/processed/cert_user_day_r52.parquet (không chấm, không xem nhãn theo điểm)
  python src/cert_clean_test.py check   # kiểm tra hình dạng dữ liệu: số dòng, cột, khoảng ngày, số insider (không chấm)
  python src/cert_clean_test.py score   # CHẠY MỘT LẦN: chấm và ghi reports/cert_clean_test.md / .json
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score as ap, roc_auc_score as auc

import cert_load as cl
from cert_eval import boot, md, self_deviation
from cert_eval2 import ALERT_Q, HISTORY_DAYS, WIN_BASE, CAT, score_models, windows
from common import PROC, REPORTS, env

R52 = Path(env("CERT_R52_DIR", "E:/SOC-UEBA/data_cert/r5.2_x/r5.2"))
OUT = PROC / "cert_user_day_r52.parquet"
SPLIT = pd.Timestamp("2010-09-01")  # fit trước mốc này, test từ mốc này (FROZEN.md mục 2)
MODEL = "V3 AE"


# ---------------------------------------------------------------- đọc r5.2 (chỉ phần đã nêu ở docstring)
def email_features_r52() -> pd.DataFrame:
    e = cl.read("email.csv", ["date", "user", "to", "cc", "bcc", "activity", "size", "attachments"])
    e = e[e.activity == "Send"]                                                       # sửa 1
    n_att = e.attachments.fillna("").str.split(";").map(lambda r: sum(1 for x in r if x.strip()))  # sửa 2
    rec = (e["to"].fillna("") + ";" + e.cc.fillna("") + ";" + e.bcc.fillna("")).str.split(";")
    n_rec = rec.map(lambda r: sum(1 for x in r if x))
    n_ext = rec.map(lambda r: sum(1 for x in r if x and not x.lower().endswith("@dtaa.com")))
    e = e.assign(n_rec=n_rec, n_ext=n_ext, size=pd.to_numeric(e["size"], errors="coerce").fillna(0), attachments=n_att)
    # phần dưới giống hệt cert_load.email_features
    return e.groupby(["user", "day"]).agg(n_email=("n_rec", "size"), n_email_off=("off", "sum"), n_email_rec=("n_rec", "sum"),
                                          n_email_ext=("n_ext", "sum"), n_attach=("attachments", "sum"), email_bytes=("size", "sum"))


def file_features_r52() -> pd.DataFrame:
    f = cl.read("file.csv", ["date", "user", "filename", "to_removable_media"])
    f = f[f.to_removable_media.str.strip().str.lower() == "true"].drop(columns="to_removable_media")  # sửa 3
    # phần dưới giống hệt cert_load.file_features
    f["ext"] = f.filename.str.extract(r"\.([A-Za-z0-9]+)$", expand=False).str.lower()
    f["exe"], f["zip"], f["doc"] = f.ext.eq("exe"), f.ext.eq("zip"), f.ext.isin(["doc", "docx"])
    return f.groupby(["user", "day"]).agg(n_file=("ext", "size"), n_file_off=("off", "sum"), n_file_ext=("ext", "nunique"), n_file_exe=("exe", "sum"),
                                          x_file_zip=("zip", "sum"), x_file_doc=("doc", "sum"))


def labels_r52() -> pd.DataFrame:                                                     # sửa 5
    ins = pd.read_csv(cl.ANSWERS / "insiders.csv")
    ins = ins[ins.dataset.astype(str) == "5.2"]
    rows = []
    for r in ins.itertuples(index=False):
        p = cl.ANSWERS / f"r5.2-{r.scenario}" / r.details
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(",")
            if len(parts) > 3:
                rows.append((r.user, pd.to_datetime(parts[2], format=cl.FMT).normalize(), int(r.scenario)))
    return pd.DataFrame(rows, columns=["user", "day", "scenario"]).drop_duplicates(["user", "day"])


def load():
    cl.CERT_DIR = R52                                                                 # sửa 6
    t0 = time.time()
    lg = cl.read("logon.csv", ["date", "user"])
    start, users = lg.day.min(), lg.user.nunique()
    print(f"logon: từ {start.date()} đến {lg.day.max().date()}, {users} user", flush=True)
    parts = [cl.logon_features(start), cl.device_features(), file_features_r52(), email_features_r52()]
    print(f"logon/device/file/email xong, {time.time() - t0:.0f}s", flush=True)
    parts.append(cl.http_features(users))
    # phần dưới giống hệt cert_load.main
    f = parts[0]
    for p in parts[1:]:
        f = f.join(p, how="outer")
    f = f.reset_index()
    count_cols = [c for c in f.columns if c.startswith(("n_", "x_", "cat_")) or c == "email_bytes"]
    f[count_cols] = f[count_cols].fillna(0)
    f["first_logon_hour"] = f.first_logon_hour.fillna(-1)
    f["last_logoff_hour"] = f.last_logoff_hour.fillna(-1)
    lab = labels_r52()
    f = f.merge(lab, on=["user", "day"], how="left")
    f["label"] = f.scenario.notna().astype(int)
    f["scenario"] = f.scenario.fillna(0).astype(int)
    f["insider"] = f.user.isin(set(lab.user))
    f["dnum"] = (f.day - start).dt.days
    f.to_parquet(OUT, index=False)
    print(f"Xong: {len(f):,} user-ngày, {time.time() - t0:.0f}s -> {OUT}", flush=True)


def check():
    """Chỉ kiểm tra dữ liệu đọc đúng định dạng; không chấm điểm."""
    f = pd.read_parquet(OUT)
    print(f"{len(f):,} user-ngày, {f.user.nunique()} user, từ {f.day.min().date()} đến {f.day.max().date()}")
    print(f"Cột ({len(f.columns)}): {', '.join(f.columns)}")
    lab = f[f.label > 0]
    print(f"Insider có user-ngày độc hại: {lab.user.nunique()} (theo KB: {lab.groupby('scenario').user.nunique().to_dict()})")
    print(f"  trước {SPLIT.date()}: {lab[lab.day < SPLIT].user.nunique()}, từ {SPLIT.date()}: {lab[lab.day >= SPLIT].user.nunique()}")
    desc = f[[c for c in f.columns if c.startswith(("n_", "x_")) or c == "email_bytes"]].describe().T[["mean", "max"]]
    print("Trung bình / lớn nhất của feature:")
    print(desc.round(2).to_string())


# ---------------------------------------------------------------- chấm (giống cert_eval2.main cho V3, fit trước 2010-09-01)
def caught4(d, col, k):
    r = d.groupby("day")[col].rank(ascending=False, method="first")
    hit = d[(r <= k) & (d.label > 0)]
    out = {"all": f"{hit.user.nunique()}/{d[d.label > 0].user.nunique()}"}
    for sc in (1, 2, 3, 4):
        tot = d[(d.label > 0) & (d.scenario == sc)].user.nunique()
        out[f"kb{sc}"] = f"{hit[hit.scenario == sc].user.nunique()}/{tot}"
    return out


def score():
    f = pd.read_parquet(OUT)
    counts0 = [c for c in f.columns if c.startswith("n_") or c == "email_bytes"]
    extra = [c for c in f.columns if c.startswith("x_")]
    f["x_email_size_mean"] = np.where(f.n_email > 0, f.email_bytes / f.n_email.clip(lower=1), 0)
    extra.append("x_email_size_mean")
    allc = counts0 + extra + CAT
    f[allc] = np.log1p(f[allc])
    f, wcols = windows(f, WIN_BASE)
    hours = ["first_logon_hour", "last_logoff_hour"]
    f = self_deviation(f, counts0 + extra + wcols)
    zc = [c for c in f.columns if c.startswith("z_")]
    f[zc] = f[zc].clip(-10, 10)
    cols = counts0 + extra + hours + wcols + ["z_" + c for c in counts0 + extra + wcols]   # bộ V3, không có cat_*
    f = f[f.day >= f.day.min() + pd.Timedelta(days=HISTORY_DAYS)].reset_index(drop=True)
    fit = (f.day < SPLIT).to_numpy()
    t = ~fit
    X = f[cols].to_numpy(float)
    print(f"Fit trên {fit.sum():,} user-ngày, chấm {t.sum():,} user-ngày test, {len(cols)} feature", flush=True)
    s = score_models(X[fit], X, fit)["AE"]
    thr = np.quantile(s[fit], ALERT_Q)
    d = f[t].assign(_s=s[t])
    days = d.day.nunique()
    a = d[d._s >= thr]
    pr, base = ap(d.label, d._s), d.label.mean()
    row = {"tập": "test sạch r5.2 (từ 2010-09-01)", "user-ngày (insider)": f"{len(d):,} ({int(d.label.sum())})",
           "PR-AUC": round(pr, 4), "ROC-AUC": round(auc(d.label, d._s), 4), "tỉ lệ cơ sở": f"{base:.3%}", "lift": f"{pr / base:.1f}x",
           "alert/ngày": round(len(a) / days, 1), "insider bắt ở ngưỡng": f"{a[a.label > 0].user.nunique()}/{d[d.label > 0].user.nunique()}"}
    for k in (2, 5):
        c = caught4(d, "_s", k)
        row[f"top {k}/ngày"] = f"{c['all']} (KB1 {c['kb1']}, KB2 {c['kb2']}, KB3 {c['kb3']}, KB4 {c['kb4']})"
    f["activity"] = f[counts0].sum(axis=1)
    d = d.assign(_b=f.activity[t].to_numpy())
    diff, lo, hi = boot(d, "_s", "_b")
    passed = lo > 0
    text = ["# Test sạch 1: CERT r5.2 (tự sinh bởi cert_clean_test.py)", "",
            f"Mô hình đóng băng: {MODEL} (FROZEN.md). Fit trước {SPLIT.date()}, test từ {SPLIT.date()}. Chạy một lần.", "",
            "## Kết quả", md(pd.DataFrame([row])), "",
            "Insider bắt được = có ít nhất một user-ngày insider được đưa ra. Chỉ tính insider có hoạt động độc hại trong tập test.", "",
            "## Tiêu chí đạt (chốt trước)", md(pd.DataFrame([{"so sánh": "Mô hình vs baseline đếm hoạt động", "chênh PR-AUC": diff,
                                                              "CI 2,5%": lo, "CI 97,5%": hi}])), "",
            f"Kết luận: **{'ĐẠT' if passed else 'KHÔNG ĐẠT'}** (CI 95% của chênh lệch {'> 0' if passed else 'không > 0'})."]
    (REPORTS / "cert_clean_test.md").write_text("\n".join(text), encoding="utf-8")
    (REPORTS / "cert_clean_test.json").write_text(json.dumps({"model": MODEL, "result": row, "boot": [diff, lo, hi], "passed": bool(passed)},
                                                             ensure_ascii=False, indent=2), encoding="utf-8")
    print("\n".join(text))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    {"load": load, "check": check, "score": score}[sys.argv[1]]()
