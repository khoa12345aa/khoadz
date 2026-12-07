"""v2 - chuyển log tấn công (EVTX hoặc JSON OTRF) thành "mẫu tấn công" theo vai trò, bằng QUY TẮC TỰ ĐỘNG chung
cho mọi lab (v1 ánh xạ tay theo lab OTRF). Viết và thử trên dữ liệu phát triển; khoá trước khi mở dữ liệu test.

Quy tắc (áp dụng cho từng file = một mẫu):
 1. Chỉ lấy event 4624, 4625, 4768, 4769, 4771, 4776 (bỏ 4648 như v1). Bỏ tài khoản nền như v1: tên kết thúc '$',
    SYSTEM, ANONYMOUS LOGON, LOCAL SERVICE, NETWORK SERVICE, DWM-*, UMFD-*, rỗng, '-'.
 2. Máy:
    - đích: 4624/4625 là máy ghi log (Computer); 4768/4769/4771/4776 là máy ghi log (DC).
    - nguồn: 4624/4625/4768/4769/4771 lấy IpAddress; IP cục bộ (::1, 127.0.0.1) = chính máy đích;
      IP được đổi sang tên máy nếu trong cùng file có 4624/4625 mang cả IP đó và WorkstationName; còn lại giữ "IP:<ip>".
      IP trống/'-': dùng WorkstationName nếu có, không thì là máy kẻ tấn công (như v1).
      4776: Workstation, trống thì là máy kẻ tấn công.
    - tên máy rút gọn: phần trước dấu chấm đầu tiên, viết hoa.
 3. Trường LANL: 4624/4625 -> orientation LogOn, auth = AuthenticationPackageName, logon_type theo bảng;
    4768/4771 -> TGT, 4769 -> TGS (Kerberos, Network), thành công khi Status 0x0 (4771 luôn thất bại);
    4776 -> NTLM, Network, LogOn, thành công khi Status 0x0.
 4. Vai trò:
    - H_DC: máy ghi log của các event 4768/4769/4771/4776 (nhiều nhất).
    - H_FOOTHOLD: máy nguồn xuất hiện nhiều nhất trong các event có nguồn khác đích; nếu không có thì máy ghi log
      nhiều nhất (đăng nhập tại chỗ). Nguồn "kẻ tấn công" ở quy tắc 2 cũng là H_FOOTHOLD.
    - U_VICTIM: tài khoản có nhiều event THÀNH CÔNG nhất; nếu không có thành công thì tài khoản nhiều event nhất.
      Tài khoản khác: U_S1, U_S2... theo thứ tự xuất hiện. Máy khác: H_T1, H_T2... theo thứ tự xuất hiện.
 5. Thời gian: giây lệch so với event đầu; chỉ giữ event trong 12 giờ đầu (ghi số event bị bỏ).

  python src/v2_attack_convert.py dev     -> E:/SOC-UEBA/data_attack/v2_convert_dev/
"""
from __future__ import annotations

import json
import sys
import tempfile
import zipfile
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

import pandas as pd

IDS = {4624, 4625, 4768, 4769, 4771, 4776}
NOISE = {"SYSTEM", "ANONYMOUS LOGON", "LOCAL SERVICE", "NETWORK SERVICE", "-", ""}
LOCAL_IPS = {"::1", "127.0.0.1"}
LOGON_TYPE = {"2": "Interactive", "3": "Network", "4": "Batch", "5": "Service", "7": "Unlock", "8": "NetworkCleartext",
              "9": "NewCredentials", "10": "RemoteInteractive", "11": "CachedInteractive"}
FIELDS = ["TargetUserName", "WorkstationName", "Workstation", "IpAddress", "LogonType", "AuthenticationPackageName", "Status", "ServiceName"]
MAX_SPAN_S = 12 * 3600
ATTACK = Path("E:/SOC-UEBA/data_attack")
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


# ---------------------------------------------------------------- đọc bản ghi
def evtx_records(path: Path):
    import Evtx.Evtx as evtx
    with evtx.Evtx(str(path)) as log:
        for rec in log.records():
            try:
                x = ET.fromstring(rec.xml())
            except Exception:  # bản ghi hỏng
                continue
            sysn = x.find(f"{NS}System")
            try:
                eid = int(sysn.find(f"{NS}EventID").text)
            except (AttributeError, TypeError, ValueError):
                continue
            if eid not in IDS:
                continue
            d = {"EventID": eid, "time": sysn.find(f"{NS}TimeCreated").get("SystemTime"), "Computer": sysn.find(f"{NS}Computer").text or ""}
            ed = x.find(f"{NS}EventData")
            if ed is not None:
                for dt in ed.findall(f"{NS}Data"):
                    if dt.get("Name") in FIELDS:
                        d[dt.get("Name")] = (dt.text or "").strip()
            yield d


def otrf_records(text: str):
    s = text.lstrip()
    it = json.loads(s) if s.startswith("[") else (json.loads(l) for l in text.splitlines() if l.strip().startswith("{"))
    for r in it:
        try:
            eid = int(r.get("EventID") or r.get("event_id") or 0)
        except (TypeError, ValueError):
            continue
        if eid not in IDS:
            continue
        d = {"EventID": eid, "time": r.get("@timestamp") or r.get("EventTime") or r.get("TimeCreated") or "",
             "Computer": r.get("Hostname") or r.get("Computer") or r.get("host") or ""}
        d.update({k: str(r.get(k) or "").strip() for k in FIELDS})
        yield d


# ---------------------------------------------------------------- quy tắc
def short(h: str) -> str:
    h = (h or "").strip()
    return "" if h in ("", "-") else h.split(".")[0].upper()


def norm_ip(ip: str) -> str:
    ip = (ip or "").strip()
    return ip[7:] if ip.startswith("::ffff:") else ip


def is_noise(u: str) -> bool:
    return u.upper() in NOISE or u.endswith("$") or u.upper().startswith(("DWM-", "UMFD-"))


def lab_rows(recs: list[dict]) -> pd.DataFrame:
    ip2ws = {}
    for r in recs:  # IP -> tên máy, từ 4624/4625 có cả hai
        ip, ws = norm_ip(r.get("IpAddress", "")), short(r.get("WorkstationName", ""))
        if r["EventID"] in (4624, 4625) and ip and ip not in ("-",) and ip not in LOCAL_IPS and ws:
            ip2ws.setdefault(ip, ws)
    rows = []
    for r in recs:
        eid, user = r["EventID"], (r.get("TargetUserName") or "").split("@")[0].split("\\")[-1].strip()
        if is_noise(user):
            continue
        logger = short(r["Computer"])
        ip = norm_ip(r.get("IpAddress", ""))
        if eid == 4776:
            src = short(r.get("Workstation", "")) or "<ATTACKER>"
        elif ip in LOCAL_IPS:
            src = logger
        elif ip and ip != "-":
            src = ip2ws.get(ip, f"IP:{ip}")
        else:
            src = short(r.get("WorkstationName", "")) or "<ATTACKER>"
        status = (r.get("Status") or "0x0").lower()
        if eid in (4624, 4625):
            auth, ltype, orient, ok = r.get("AuthenticationPackageName") or "?", LOGON_TYPE.get(str(r.get("LogonType", "")).split(".")[0], "?"), "LogOn", eid == 4624
        elif eid in (4768, 4769, 4771):
            auth, ltype, orient = "Kerberos", "Network", "TGS" if eid == 4769 else "TGT"
            ok = eid != 4771 and status in ("0x0", "0", "")
        else:
            auth, ltype, orient, ok = "NTLM", "Network", "LogOn", status in ("0x0", "0", "")
        rows.append(dict(time=pd.Timestamp(r["time"]), event_id=eid, lab_user=user, lab_src=src, lab_dst=logger,
                         auth_type=auth, logon_type=ltype, orientation=orient, success="Success" if ok else "Fail"))
    return pd.DataFrame(rows)


def to_template(t: pd.DataFrame, sample: str, technique: str) -> tuple[pd.DataFrame, dict]:
    t = t.sort_values("time", kind="stable").reset_index(drop=True)
    t["offset_s"] = (t.time - t.time.iloc[0]).dt.total_seconds().round().astype(int)
    dropped = int((t.offset_s > MAX_SPAN_S).sum())
    t = t[t.offset_s <= MAX_SPAN_S].copy()
    kdc = t[t.event_id.isin([4768, 4769, 4771, 4776])].lab_dst
    dc = kdc.mode().iloc[0] if len(kdc) else None
    rem = t[(t.lab_src != t.lab_dst) & (t.lab_src != "<ATTACKER>")].lab_src
    fh = Counter(rem).most_common(1)[0][0] if len(rem) else Counter(t.lab_dst).most_common(1)[0][0]
    succ = t[t.success == "Success"].lab_user
    victim = Counter(succ).most_common(1)[0][0] if len(succ) else Counter(t.lab_user).most_common(1)[0][0]
    hosts = {"<ATTACKER>": "H_FOOTHOLD", fh: "H_FOOTHOLD"}
    if dc and dc != fh:
        hosts[dc] = "H_DC"
    users = {victim: "U_VICTIM"}
    for h in pd.concat([t.lab_src, t.lab_dst]):
        if h not in hosts:
            hosts[h] = f"H_T{sum(v.startswith('H_T') for v in set(hosts.values())) + 1}"
    for u in t.lab_user:
        if u not in users:
            users[u] = f"U_S{len(users)}"
    t["src_comp"], t["dst_comp"], t["user"] = t.lab_src.map(hosts), t.lab_dst.map(hosts), t.lab_user.map(users)
    t["sample"], t["technique"] = sample, technique
    cols = ["sample", "technique", "offset_s", "event_id", "user", "src_comp", "dst_comp", "auth_type", "logon_type", "orientation",
            "success", "lab_user", "lab_src", "lab_dst"]
    info = dict(sample=sample, rows=len(t), dropped_after_12h=dropped, victim=victim, foothold=fh, dc=dc,
                n_users=len(users), n_targets=sum(v.startswith("H_T") for v in set(hosts.values())),
                remote_ok=int(((t.src_comp != t.dst_comp) & (t.success == "Success")).sum()), fails=int((t.success == "Fail").sum()))
    return t[cols], info


def convert_source(name: str, recs: list[dict], technique: str = ""):
    t = lab_rows(recs)
    if t.empty:
        return None, dict(sample=name, rows=0, note="không còn event xác thực của tài khoản người")
    return to_template(t, name, technique)


# ---------------------------------------------------------------- dev
def dev():
    """Thử trên dữ liệu PHÁT TRIỂN: 7 mẫu OTRF v1 (so với ánh xạ tay) và EVTX ngoài hai thư mục test."""
    out = ATTACK / "v2_convert_dev"
    out.mkdir(exist_ok=True)
    T, I = [], []
    for z in sorted(Path("E:/data").glob("*.zip")):
        if z.stem in ("empire_smbexec_dcerpc_smb_svcctl", "empire_psremoting_stager"):
            continue  # niêm phong
        with zipfile.ZipFile(z) as zf:
            recs = [r for n in zf.namelist() if n.lower().endswith(".json") for r in otrf_records(zf.read(n).decode("utf-8", "replace"))]
        tpl, info = convert_source(z.stem, recs)
        I.append({**info, "source": "OTRF dev"})
        if tpl is not None:
            T.append(tpl)
    TEST = ("Lateral Movement/", "Credential Access/")
    zp = ATTACK / "sealed_v2" / "EVTX-ATTACK-SAMPLES-4ceed2f.zip"
    with zipfile.ZipFile(zp) as zf, tempfile.TemporaryDirectory() as td:
        names = [n for n in zf.namelist() if n.lower().endswith(".evtx") and not any(f"/{x}" in n for x in TEST)]
        for n in names:
            p = Path(td) / "x.evtx"
            p.write_bytes(zf.read(n))
            try:
                recs = list(evtx_records(p))
            except Exception as ex:  # file hỏng
                I.append(dict(sample=n, rows=0, note=f"lỗi đọc: {ex}", source="EVTX dev"))
                continue
            tpl, info = convert_source(Path(n).stem, recs, n.split("/")[1])
            I.append({**info, "source": "EVTX dev (" + n.split("/")[1] + ")"})
            if tpl is not None:
                T.append(tpl)
    pd.concat(T).to_csv(out / "mau_dev.csv", index=False)
    info = pd.DataFrame(I)
    info.to_csv(out / "info_dev.csv", index=False)
    print(info.groupby("source").agg(files=("sample", "size"), co_mau=("rows", lambda x: int((x > 0).sum())), rows=("rows", "sum")).to_string())
    print(info[info.source == "OTRF dev"].to_string())


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    {"dev": dev}[sys.argv[1]]()
