"""Nạp CERT Insider Threat r4.2 thành feature theo user-ngày, kèm nhãn từ answers/.

Bộ thứ hai để kiểm chứng ML không chỉ khớp với LANL: 1.000 nhân viên giả lập, khoảng 17 tháng, 5 nguồn log
(đăng nhập, USB, file, email, web), 70 insider theo 3 kịch bản.

Giấy phép CERT cấm phân phối dữ liệu và dữ liệu dẫn xuất: dữ liệu gốc ở ngoài repo (CERT_DIR), file trung gian
ở data/processed (đã gitignore), chỉ commit chỉ số tổng hợp.

Feature chỉ dùng tín hiệu chung, không chọn theo kịch bản (không có danh sách domain "xấu"):
  logon   số lần đăng nhập, ngoài giờ, số PC, đăng nhập PC không phải PC chính, giờ đăng nhập sớm nhất / muộn nhất
  device  số lần cắm USB, ngoài giờ
  file    số file chép, ngoài giờ, số loại đuôi file, số file .exe
  email   số email, ngoài giờ, số người nhận, người nhận ngoài công ty, số tệp đính kèm, tổng dung lượng
  http    số lượt, ngoài giờ, số domain, số domain hiếm (dưới 1% nhân viên từng vào TRƯỚC ngày đó)
Ngoài giờ = trước 7h, từ 19h, hoặc cuối tuần. PC chính = PC đăng nhập nhiều nhất trong 30 ngày đầu.

  python src/cert_load.py      -> data/processed/cert_user_day.parquet
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.csv as pcsv

from common import PROC, env

CERT_DIR = Path(env("CERT_DIR", "E:/SOC-UEBA/data_cert/r4.2_x/r4.2"))
ANSWERS = Path(env("CERT_ANSWERS", "E:/SOC-UEBA/data_cert/answers_x/answers"))
HISTORY_DAYS = 30
RARE_SHARE = 0.01
FMT = "%m/%d/%Y %H:%M:%S"
URL_JOB = {"monster.com", "simplyhired.com", "job-hunt.org", "jobhuntersbible.com", "careerbuilder.com", "indeed.com", "taleo.net"}
URL_COMPETITOR = {"lockheedmartin.com", "boeing.com", "raytheon.com", "harris.com", "northropgrumman.com"}


def read(name: str, cols: list[str]) -> pd.DataFrame:
    t = pcsv.read_csv(CERT_DIR / name, convert_options=pcsv.ConvertOptions(include_columns=cols, column_types={c: pa.string() for c in cols}))
    df = t.to_pandas()
    df["ts"] = pd.to_datetime(df.date, format=FMT)
    df["day"] = df.ts.dt.normalize()
    df["off"] = (df.ts.dt.hour < 7) | (df.ts.dt.hour >= 19) | (df.ts.dt.day_of_week >= 5)
    return df.drop(columns="date")


def logon_features(start) -> pd.DataFrame:
    lg = read("logon.csv", ["date", "user", "pc", "activity"])
    on = lg[lg.activity == "Logon"]
    hist = on[on.day < start + pd.Timedelta(days=HISTORY_DAYS)]
    main_pc = hist.groupby("user").pc.agg(lambda x: x.value_counts().index[0])
    on = on.assign(other_pc=on.pc.ne(on.user.map(main_pc)) & on.user.isin(main_pc.index), hour=on.ts.dt.hour + on.ts.dt.minute / 60)
    on = on.assign(weekend=on.ts.dt.day_of_week >= 5)
    f = on.groupby(["user", "day"]).agg(n_logon=("pc", "size"), n_logon_off=("off", "sum"), n_pc=("pc", "nunique"),
                                        n_logon_other_pc=("other_pc", "sum"), first_logon_hour=("hour", "min"), x_logon_weekend=("weekend", "sum"))
    off = lg[lg.activity == "Logoff"].assign(hour=lambda x: x.ts.dt.hour + x.ts.dt.minute / 60)
    f = f.join(off.groupby(["user", "day"]).hour.max().rename("last_logoff_hour"), how="outer")
    return f


def device_features() -> pd.DataFrame:
    d = read("device.csv", ["date", "user", "activity"])
    d = d[d.activity == "Connect"]
    return d.groupby(["user", "day"]).agg(n_usb=("activity", "size"), n_usb_off=("off", "sum"))


def file_features() -> pd.DataFrame:
    f = read("file.csv", ["date", "user", "filename"])
    f["ext"] = f.filename.str.extract(r"\.([A-Za-z0-9]+)$", expand=False).str.lower()
    f["exe"], f["zip"], f["doc"] = f.ext.eq("exe"), f.ext.eq("zip"), f.ext.isin(["doc", "docx"])
    return f.groupby(["user", "day"]).agg(n_file=("ext", "size"), n_file_off=("off", "sum"), n_file_ext=("ext", "nunique"), n_file_exe=("exe", "sum"),
                                          x_file_zip=("zip", "sum"), x_file_doc=("doc", "sum"))


def email_features() -> pd.DataFrame:
    e = read("email.csv", ["date", "user", "to", "cc", "bcc", "size", "attachments"])
    rec = (e["to"].fillna("") + ";" + e.cc.fillna("") + ";" + e.bcc.fillna("")).str.split(";")
    n_rec = rec.map(lambda r: sum(1 for x in r if x))
    n_ext = rec.map(lambda r: sum(1 for x in r if x and not x.lower().endswith("@dtaa.com")))
    e = e.assign(n_rec=n_rec, n_ext=n_ext, size=pd.to_numeric(e["size"], errors="coerce").fillna(0),
                 attachments=pd.to_numeric(e.attachments, errors="coerce").fillna(0))
    return e.groupby(["user", "day"]).agg(n_email=("n_rec", "size"), n_email_off=("off", "sum"), n_email_rec=("n_rec", "sum"),
                                          n_email_ext=("n_ext", "sum"), n_attach=("attachments", "sum"), email_bytes=("size", "sum"))


def http_features(n_users: int) -> pd.DataFrame:
    """Đọc http.csv (khoảng 14 GB) theo khối, chỉ giữ ngày, user, domain."""
    reader = pcsv.open_csv(CERT_DIR / "http.csv", read_options=pcsv.ReadOptions(block_size=64 << 20),
                           convert_options=pcsv.ConvertOptions(include_columns=["date", "user", "url"], column_types={c: pa.string() for c in ("date", "user", "url")}))
    parts, n, t0 = [], 0, time.time()
    for b in reader:
        df = b.to_pandas()
        n += len(df)
        ts = pd.to_datetime(df.date, format=FMT)
        df = pd.DataFrame({"user": df.user, "day": ts.dt.normalize(), "dom": df.url.str.extract(r"^https?://([^/]+)", expand=False).str.lower(),
                           "off": (ts.dt.hour < 7) | (ts.dt.hour >= 19) | (ts.dt.day_of_week >= 5)})
        parts.append(df.groupby(["user", "day", "dom"], sort=False).agg(n=("off", "size"), n_off=("off", "sum")).reset_index())
        if len(parts) % 20 == 0:
            print(f"  http: {n:,} dòng, {time.time() - t0:.0f}s", flush=True)
    h = pd.concat(parts).groupby(["user", "day", "dom"], sort=False)[["n", "n_off"]].sum().reset_index()
    # Độ hiếm nhân quả: số nhân viên đã từng vào domain TRƯỚC ngày đang xét
    first = h.groupby(["user", "dom"]).day.min().rename("first").reset_index().sort_values(["dom", "first"])
    starts = {d: g.to_numpy() for d, g in first.groupby("dom", sort=False)["first"]}
    pop = np.zeros(len(h), dtype=np.int64)
    day_arr = h.day.to_numpy()
    for dom, idx in h.groupby("dom", sort=False).indices.items():
        pop[idx] = np.searchsorted(starts[dom], day_arr[idx], "left")  # số user có lần đầu < ngày đang xét
    h["rare"] = pop < RARE_SHARE * n_users
    h = h.merge(first.rename(columns={"first": "ufirst"}), on=["user", "dom"])
    h["new_dom"] = h.day == h.ufirst  # domain lần đầu với chính user
    # Danh mục URL chọn theo tên. Dựa vào hiểu biết về kịch bản (KB2 tìm việc), nên chỉ dùng
    # trong biến thể riêng có ghi chú, không dùng cho mô hình chính.
    h["job"] = h.dom.str.replace(r"^www\.", "", regex=True).isin(URL_JOB) * h.n
    h["comp"] = h.dom.str.replace(r"^www\.", "", regex=True).isin(URL_COMPETITOR) * h.n
    print(f"  http xong: {n:,} dòng, {h.dom.nunique():,} domain, {time.time() - t0:.0f}s", flush=True)
    return h.groupby(["user", "day"]).agg(n_http=("n", "sum"), n_http_off=("n_off", "sum"), n_domain=("dom", "nunique"), n_rare_domain=("rare", "sum"),
                                          x_new_domain=("new_dom", "sum"), cat_job=("job", "sum"), cat_competitor=("comp", "sum"))


def labels() -> pd.DataFrame:
    ins = pd.read_csv(ANSWERS / "insiders.csv")
    ins = ins[ins.dataset.astype(str) == "4.2"]
    rows = []
    for r in ins.itertuples(index=False):
        p = ANSWERS / f"r4.2-{r.scenario}" / r.details
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(",")
            if len(parts) > 3:
                rows.append((r.user, pd.to_datetime(parts[2], format=FMT).normalize(), int(r.scenario)))
    lab = pd.DataFrame(rows, columns=["user", "day", "scenario"]).drop_duplicates(["user", "day"])
    return lab


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    t0 = time.time()
    lg = read("logon.csv", ["date", "user"])
    start, users = lg.day.min(), lg.user.nunique()
    print(f"logon: từ {start.date()} đến {lg.day.max().date()}, {users} user", flush=True)
    parts = [logon_features(start), device_features(), file_features(), email_features()]
    print(f"logon/device/file/email xong, {time.time() - t0:.0f}s", flush=True)
    parts.append(http_features(users))
    f = parts[0]
    for p in parts[1:]:
        f = f.join(p, how="outer")
    f = f.reset_index()
    count_cols = [c for c in f.columns if c.startswith(("n_", "x_", "cat_")) or c == "email_bytes"]
    f[count_cols] = f[count_cols].fillna(0)
    f["first_logon_hour"] = f.first_logon_hour.fillna(-1)
    f["last_logoff_hour"] = f.last_logoff_hour.fillna(-1)
    lab = labels()
    f = f.merge(lab, on=["user", "day"], how="left")
    f["label"] = f.scenario.notna().astype(int)
    f["scenario"] = f.scenario.fillna(0).astype(int)
    f["insider"] = f.user.isin(set(lab.user))
    f["dnum"] = (f.day - start).dt.days
    f.to_parquet(PROC / "cert_user_day.parquet", index=False)
    print(f"Xong: {len(f):,} user-ngày, {int(f.label.sum())} user-ngày insider, {lab.user.nunique()} insider, {time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    main()
