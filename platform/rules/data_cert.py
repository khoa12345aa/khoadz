"""Chuẩn bị log CERT r4.2 cho engine luật: gộp sự kiện giống nhau trong cùng ngày thành một dòng có cột `n`.

Cột theo tên trường ECS (giống platform/siem/ecs.py) để luật viết một lần, chạy được cả trên ES lẫn offline.
Không đọc nhãn. Dữ liệu dẫn xuất nằm ở ml/data/processed (gitignore, giấy phép CERT).

  python data_cert.py            # ~10-15 phút, phần lớn là http.csv 14,5 GB
Ra: ml/data/processed/rules_cert_{logon,device,file,email,http}.parquet
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pandas as pd
import pyarrow as pa
import pyarrow.csv as pcsv

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PROC = ROOT / "ml" / "data" / "processed"
CERT_DIR = Path(os.environ.get("CERT_DIR", "E:/SOC-UEBA/data_cert/r4.2_x/r4.2"))
EPOCH = pd.Timestamp("2010-01-01")
TRAIN_END = pd.Timestamp("2010-07-01")
DOMAIN = "dtaa.com"
FMT = "%m/%d/%Y %H:%M:%S"


def day_index(ts: pd.Series) -> pd.Series:
    return (ts.dt.normalize() - EPOCH).dt.days.astype("int32")


def off_hours(ts: pd.Series) -> pd.Series:
    """Giống ml/src/cert_load.py và platform/siem/ecs.py: trước 7h, từ 19h, hoặc cuối tuần."""
    return (ts.dt.hour < 7) | (ts.dt.hour >= 19) | (ts.dt.day_of_week >= 5)


def read(name: str, cols: list[str]) -> pd.DataFrame:
    t = pcsv.read_csv(CERT_DIR / name, convert_options=pcsv.ConvertOptions(
        include_columns=cols, column_types={c: pa.string() for c in cols}))
    df = t.to_pandas()
    ts = pd.to_datetime(df.pop("date"), format=FMT)
    df["day"], df["soc.off_hours"] = day_index(ts), off_hours(ts)
    return df


def count(df: pd.DataFrame, keys: list[str]) -> pd.DataFrame:
    return df.groupby(keys, observed=True, sort=False).size().rename("n").reset_index()


def logon() -> pd.DataFrame:
    d = read("logon.csv", ["date", "user", "pc", "activity"])
    d = d.rename(columns={"user": "user.name", "pc": "host.name"})
    d["event.action"] = d.pop("activity").str.lower()
    return count(d, ["day", "user.name", "host.name", "event.action", "soc.off_hours"])


def device() -> pd.DataFrame:
    d = read("device.csv", ["date", "user", "pc", "activity"])
    d = d.rename(columns={"user": "user.name", "pc": "host.name"})
    d["event.action"] = d.pop("activity").map({"Connect": "usb-connect", "Disconnect": "usb-disconnect"})
    return count(d, ["day", "user.name", "host.name", "event.action", "soc.off_hours"])


def file() -> pd.DataFrame:
    d = read("file.csv", ["date", "user", "pc", "filename"])
    d = d.rename(columns={"user": "user.name", "pc": "host.name"})
    name = d.pop("filename")
    d["file.extension"] = name.str.extract(r"\.([A-Za-z0-9]+)$", expand=False).str.lower().fillna("")
    d["event.action"] = "file-copy-removable"
    return count(d, ["day", "user.name", "host.name", "event.action", "file.extension", "soc.off_hours"])


def email() -> pd.DataFrame:
    d = read("email.csv", ["date", "user", "pc", "to", "cc", "bcc", "attachments"])
    rcpt = (d.to.fillna("") + ";" + d.cc.fillna("") + ";" + d.bcc.fillna("")).str.lower().str.split(";")
    n_ext = rcpt.map(lambda r: sum(1 for x in r if x.strip() and not x.strip().endswith("@" + DOMAIN)))
    att = pd.to_numeric(d.attachments, errors="coerce").fillna(0).astype(int)
    out = pd.DataFrame({"day": d.day, "user.name": d.user, "host.name": d.pc, "soc.off_hours": d["soc.off_hours"],
                        "event.action": "email-send", "soc.external_recipients": n_ext.clip(upper=10).astype("int8"),
                        "soc.external_with_attachment": (n_ext > 0) & (att > 0), "cert.email.attachment_count": att.clip(upper=10).astype("int8")})
    return count(out, ["day", "user.name", "host.name", "event.action", "soc.off_hours", "soc.external_recipients",
                       "soc.external_with_attachment", "cert.email.attachment_count"])


def http() -> pd.DataFrame:
    """Đọc http.csv theo khối (chỉ ngày, user, url). Độ phổ biến domain đếm trên giai đoạn train."""
    reader = pcsv.open_csv(CERT_DIR / "http.csv", read_options=pcsv.ReadOptions(block_size=64 << 20),
                           convert_options=pcsv.ConvertOptions(include_columns=["date", "user", "pc", "url"],
                                                               column_types={c: pa.string() for c in ["date", "user", "pc", "url"]}))
    parts, n, t0 = [], 0, time.time()
    for batch in reader:
        df = batch.to_pandas()
        ts = pd.to_datetime(df.date, format=FMT)
        g = pd.DataFrame({"day": day_index(ts), "user.name": df.user, "host.name": df.pc, "soc.off_hours": off_hours(ts),
                          "url.domain": df.url.str.extract(r"^https?://([^/:]+)", expand=False).str.lower()})
        parts.append(count(g, ["day", "user.name", "host.name", "url.domain", "soc.off_hours"]))
        n += len(df)
        if len(parts) % 20 == 0:
            print(f"  http: {n:,} rows, {time.time() - t0:.0f}s", flush=True)
    h = pd.concat(parts, ignore_index=True)
    h = h.groupby(["day", "user.name", "host.name", "url.domain", "soc.off_hours"], sort=False)["n"].sum().reset_index()
    train = h[h.day < (TRAIN_END - EPOCH).days]
    pop = train.groupby("url.domain")["user.name"].nunique()
    h["soc.domain_users_train"] = h["url.domain"].map(pop).fillna(0).astype("int32")
    h["event.action"] = "http-request"
    print(f"  http done: {n:,} rows -> {len(h):,} grouped, {h['url.domain'].nunique():,} domains, {time.time() - t0:.0f}s", flush=True)
    return h


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    kinds = sys.argv[1:] or ["logon", "device", "file", "email", "http"]
    for k in kinds:
        t0 = time.time()
        df = globals()[k]()
        for c in ("user.name", "host.name", "event.action", "url.domain", "file.extension"):
            if c in df:
                df[c] = df[c].astype("category")
        df["event.dataset"] = f"cert.{k}"
        df.to_parquet(PROC / f"rules_cert_{k}.parquet", index=False)
        print(f"{k}: {len(df):,} rows ({df.n.sum():,} events), {time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    main()
