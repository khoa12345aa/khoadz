# Luật phát hiện

Có hai bộ luật:

| Bộ | File | Chạy trên | Dùng ở |
|---|---|---|---|
| Luật theo cửa sổ user-giờ (6 luật) | `sigma_*.yml`, `sigma_eval.py` | đặc trưng của ML (`ml/src/features.py`) | mô hình đã đóng băng, web (cột Rule của alert) |
| Luật phát hiện SOC (24 luật) | `detections/*.yml`, `engine.py` | log chuẩn ECS (giai đoạn 2) | `soc-alerts`, điểm rủi ro (giai đoạn 3) |

## Luật phát hiện SOC

Mỗi file theo định dạng **Sigma v2**: một luật cơ sở (`detection`, `logsource`, `tags` MITRE ATT&CK) và một luật tương quan
(`correlation`) gồm loại, `group-by`, cửa sổ thời gian và ngưỡng. Loại tương quan:

- `event_count`: tổng số sự kiện của nhóm trong cửa sổ;
- `value_count`: số giá trị khác nhau của một trường (ví dụ số tài khoản đăng nhập sai từ một máy);
- `new_terms`: số tổ hợp xuất hiện lần đầu (kiểu luật "new terms" của Elastic, Sigma v2 chưa có).

| Nhóm | Luật |
|---|---|
| LANL, luật nền | đăng nhập sai nhiều lần; thành công sau nhiều lần sai; RDP, NewCredentials (runas), Service/Batch tới máy mới; đóng vai tài khoản khác |
| LANL, mới so với lịch sử | NTLM trên cặp máy mới; NTLM trên cặp máy cũ chưa từng dùng NTLM; nhiều máy đích mới; máy nguồn mới |
| LANL, tương quan | một tài khoản tới nhiều máy; một tài khoản từ nhiều máy; một máy nguồn nhiều tài khoản; rải mật khẩu theo ngày và theo giờ |
| LANL, IOC | mọi hoạt động từ máy đã được lead duyệt là IOC (giai đoạn 5) |
| CERT | USB ngoài giờ; lần đầu dùng USB; chép nhiều file ra USB; chép file thực thi ra USB; email kèm tệp ra ngoài; domain hiếm; đăng nhập máy lạ; lần đầu đăng nhập ngoài giờ |

## Chọn ngưỡng không dùng nhãn

`tune.py` chọn ngưỡng chỉ trên giai đoạn train, theo lưu lượng: ngưỡng nhỏ nhất để mỗi luật có trung bình
≤ 3 cảnh báo/ngày. Thực thể kích hoạt luật trong ≥ 50% số ngày train được đưa vào allowlist (hành vi lặp lại hằng ngày,
ví dụ tài khoản cấu hình sai đăng nhập sai hàng nghìn lần mỗi ngày). Allowlist lưu mã băm; allowlist của CERT nằm ngoài repo.
`labels.py` chỉ được `evaluate.py` dùng.

## Chạy

```powershell
$py = "..\..\ml\.venv\Scripts\python.exe"
& $py data_cert.py              # một lần: gộp log CERT theo ngày (http.csv 14,5 GB, khoảng 2 phút)
& $py -m unittest test_detections
& $py tune.py                   # -> thresholds.json
& $py evaluate.py [--push]      # -> ml/reports/rules_eval.md; --push ghi cảnh báo vào soc-alerts
& $py ioc.py [--push]           # luật IOC trên các máy lead đã duyệt (soc-ioc); --push ghi cảnh báo vào soc-alerts
& $py ioc_replay.py             # MÔ PHỎNG vòng IOC bằng phát lại -> ml/reports/ioc_replay.md
```

## Vòng phản hồi IOC (giai đoạn 5)

Lead duyệt hành động "chặn máy nguồn" trên web → máy được ghi vào `soc-ioc` (có người đề xuất, người duyệt, thời điểm hiệu lực)
→ `ioc.py` chạy luật `lanl_ioc_source_activity` (ngưỡng cố định 1) trên mọi hoạt động từ máy đó, kể từ ngày đầy đủ đầu tiên
sau lúc duyệt. Lead thu hồi IOC thì máy không còn bị xét ở lần quét sau.

LANL chạy trên toàn bộ 1,05 tỷ sự kiện (bản gộp theo ngày ở `ml/data/processed/lanl_v2_raw`), không phải mẫu.
