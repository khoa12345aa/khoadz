# MTTD theo incident, MTTA/MTTR (tự sinh bởi platform/risk/soc_times_v3.py)

MTTD: từ sự kiện độc hại đầu tiên tới lúc incident chứa thực thể hiện ra. Điểm rủi ro tính theo ngày nên incident chỉ hiện ra ở cuối ngày: MTTD theo incident vì vậy dài hơn MTTD của cảnh báo theo giờ (ml/reports/soc_times.md, mô hình v1). LANL: tài khoản của hàng đợi 25 tài khoản/ngày hoặc trong chuỗi của 5 máy nguồn/ngày. Test đã xem.

Số phát hiện có thể lệch nhẹ so với ml/reports/risk_v3.md: ở đây tài khoản của máy nguồn lấy từ chuỗi playbook (risk_v3 dùng danh sách của lanl_pivot.py), và mức tài khoản/insider tính incident ở bất kỳ ngày nào từ sự kiện đầu tiên (risk_v3 chỉ tính incident đúng ngày độc hại).

| tập | mức | phát hiện | MTTD trung vị (giờ) | MTTD p90 (giờ) |
|---|---|---|---|---|
| validation | LANL, tài khoản-ngày | 111/134 | 10,75 | 14,48 |
| validation | LANL, tài khoản | 95/97 | 10,14 | 14,32 |
| validation | CERT r4.2, insider | 13/25 | 14,28 | 688,14 |
| test (đã xem) | LANL, tài khoản-ngày | 11/34 | 9,78 | 15,53 |
| test (đã xem) | LANL, tài khoản | 7/26 | 10,13 | 56,68 |
| test (đã xem) | CERT r4.2, insider | 28/54 | 15,50 | 22,52 |

## MTTA, MTTR, thời gian chờ lead

Theo giờ phát lại, mốc là lúc incident hiện ra. Chỉ tính các bước làm trên web ở chế độ phát lại.

| chỉ số | số incident/hành động | trung vị (giờ) |
|---|---|---|
| MTTA (tới bước đầu tiên của người) | 0 | — |
| MTTR (tới kết luận, incident đã đóng) | 0 | — |
| Chờ lead duyệt | 0 | — |

Chưa có incident nào được xử lý trên web nên chưa có số đo. Số sẽ có sau khi analyst và lead xử lý incident ở chế độ phát lại (ví dụ trong buổi demo); không tự tạo số liệu giả.
