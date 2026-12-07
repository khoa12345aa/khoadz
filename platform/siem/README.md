# Nền SIEM trên Elasticsearch

Bổ sung lên ELK đang chạy trên máy Ubuntu (không cài thêm ELK): index chuẩn hoá ECS, tài khoản quyền tối thiểu,
nhật ký kiểm toán chỉ ghi thêm.

| File | Nội dung |
|---|---|
| `ecs.py` | chuẩn hoá log LANL và CERT về ECS, làm giàu (loại tài khoản, đăng nhập từ xa, đổi danh tính, ngoài giờ, người nhận ngoài công ty, độ phổ biến domain) |
| `templates/` | mapping của 6 index: `soc-events-lanl`, `soc-events-cert`, `soc-alerts`, `soc-incidents`, `soc-ioc`, `soc-audit` |
| `roles.py` | vai trò `soc_pipeline`, `soc_app` và kiểm tra tĩnh nguyên tắc quyền tối thiểu |
| `audit.py` | nhật ký kiểm toán nối chuỗi băm SHA-256, phát hiện sửa/xoá |
| `setup_siem.py` | tạo template, index, vai trò, tài khoản (chạy lại được) |
| `load_events.py` | nạp log ECS bằng `soc_pipeline` (chỉ tạo mới, không ghi đè) |
| `verify_siem.py` | kiểm tra trên ES thật, ghi `ml/reports/siem_verify.md` |
| `test_siem.py` | test offline |

## Phân quyền

| | soc-events-* | soc-alerts | alerts-ueba, soc-incidents | soc-ioc | soc-audit | lanl-auth (có nhãn) |
|---|---|---|---|---|---|---|
| `soc_pipeline` (nạp log, phát hiện) | đọc, tạo mới | đọc, ghi | đọc, ghi | đọc | — | đọc, tạo mới |
| `soc_app` (web, AI Agent) | đọc | đọc | đọc, ghi | đọc, ghi | đọc, **chỉ tạo mới** | — |

Không vai trò nào có quyền xoá document, xoá index hay quản trị. Tài khoản `elastic` chỉ dùng ở bước cài đặt.
Log không chứa nhãn red team hay insider; nhãn chỉ dùng để đánh giá offline trong `ml/`.

## Chạy (một lần, khi máy Ubuntu đang bật)

Trong PowerShell, đặt mật khẩu bằng biến môi trường của phiên (không ghi ra file):

```powershell
$env:ELASTIC_PASSWORD = "..."          # tài khoản elastic, chỉ cho bước 2
$env:SOC_PIPELINE_PASSWORD = "..."     # tự đặt, >= 12 ký tự
$env:SOC_APP_PASSWORD = "..."          # tự đặt, >= 12 ký tự
$env:ES_CA_CERT = "E:\SOC-UEBA\soc-ueba\platform\siem\certs\http_ca.crt"
$py = "..\..\ml\.venv\Scripts\python.exe"; cd platform\siem
```

1. Lấy chứng chỉ CA của Elasticsearch từ máy Ubuntu (để kiểm tra TLS thay vì bỏ qua):
   ```powershell
   mkdir certs; ssh <user>@192.168.157.134 "sudo cat /etc/elasticsearch/certs/http_ca.crt" > certs\http_ca.crt
   ```
   Hoặc chép tay nội dung file đó. So dấu vân tay với lệnh `openssl x509 -fingerprint -sha256 -noout -in /etc/elasticsearch/certs/http_ca.crt` chạy trên Ubuntu.
2. `& $py setup_siem.py` (xem trước bằng `--dry-run`).
3. `& $py load_events.py lanl` (17 triệu sự kiện). Thử trước với `--limit 100000`.
4. `& $py load_events.py cert --cert-dir E:\SOC-UEBA\data_cert\r4.2_x\r4.2` (chỉ trên máy local). Thêm `--http` để nạp cả 14,5 GB log web.
5. `& $py verify_siem.py` kiểm tra tất cả, ghi kết quả vào `ml/reports/siem_verify.md`.
6. Chạy web bằng `soc_app`: `.\platform\demo.ps1 -Siem`.
