# Playbook điều tra và D3FEND

Mỗi incident của giai đoạn 3 (`soc-incidents`) được gắn một playbook điều tra và danh sách hành động đề xuất.
Playbook chỉ dùng log tới hết ngày của incident và không đọc nhãn. **Không hành động nào tự thực thi**: mọi hành động ở
trạng thái `proposed`; hành động có tác động cần lead duyệt (giai đoạn 5).

| Bộ dữ liệu | Playbook | Độ tin cậy |
|---|---|---|
| LANL | Chuỗi di chuyển ngang trên đồ thị đăng nhập (`lanl_chain.py`): máy nguồn đáng ngờ → tài khoản đăng nhập lần đầu từ máy đó → máy đích mới (bước 1, bước 2) | phân vị của kích thước chuỗi so với mọi máy-ngày của train |
| CERT | Dòng thời gian 7 ngày theo pha (`cert_timeline.py`): Truy cập → Chuẩn bị → Cài đặt → Đưa dữ liệu ra; đánh dấu bước mới so với 30 ngày trước của chính nhân viên | số pha có bước mới |

Hành động có tác động (chặn máy, thu hồi thông tin xác thực, khoá tài khoản, chặn USB, lọc lưu lượng ra, lọc email) chỉ được
đề xuất khi độ tin cậy ≥ ngưỡng. Ngưỡng chọn trên validation: nhỏ nhất để ≤ 10% incident lành tính bị đề xuất hành động có tác động.
Dưới ngưỡng chỉ đề xuất theo dõi.

## MITRE D3FEND

`d3fend_fetch.py` tải một lần ánh xạ ATT&CK → D3FEND chính thức (`d3fend.mitre.org/api/offensive-technique/attack/<ID>.json`)
cho mọi kỹ thuật ATT&CK của 24 luật, lưu rút gọn ở `d3fend_map.json`. Mỗi hành động gắn một kỹ thuật ATT&CK và một kỹ thuật D3FEND;
`check_actions()` từ chối hành động có mã D3FEND không nằm trong ánh xạ của kỹ thuật ATT&CK đó.

| Hành động | ATT&CK | D3FEND |
|---|---|---|
| block_host | T1021 Remote Services | D3-NTF Network Traffic Filtering |
| revoke_credentials | T1550 Use Alternate Authentication Material | D3-CR Credential Revocation |
| lock_account | T1078 Valid Accounts | D3-AL Account Locking |
| restrict_usb | T1052.001 Exfiltration over USB | D3-IOPR IO Port Restriction |
| block_outbound | T1567 Exfiltration Over Web Service | D3-OTF Outbound Traffic Filtering |
| filter_email | T1114 Email Collection | D3-EF Email Filtering |
| monitor_account | T1078 Valid Accounts | D3-DAM Domain Account Monitoring |
| monitor_host | T1021 Remote Services | D3-CAA Connection Attempt Analysis |

## Chạy

```powershell
$py = "..\..\ml\.venv\Scripts\python.exe"
& $py -m unittest test_playbook
& $py d3fend_fetch.py          # chỉ khi thêm kỹ thuật ATT&CK mới (cần mạng)
& $py playbook.py [--push]     # cần ml/data/processed/risk_incidents_v3.jsonl (platform/risk/risk.py), khoảng 8 phút
                               # -> ml/reports/playbook_eval.md; --push ghi playbook + actions vào soc-incidents
```
