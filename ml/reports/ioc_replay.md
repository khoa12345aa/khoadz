# Mô phỏng vòng phản hồi IOC bằng phát lại (tự sinh bởi platform/rules/ioc_replay.py)

**Đây là mô phỏng**, không phải vận hành thật: giả định cách lead duyệt rồi phát lại log LANL tới ngày 29 (không dùng ngày 30–57 của test sạch). IOC lấy từ đề xuất block_host của playbook (giai đoạn 4) cho incident trong tập, có hiệu lực từ ngày sau ngày incident; luật IOC là luật thật trong `detections/`.

- **duyệt tất cả**: lead duyệt mọi đề xuất chặn máy;
- **duyệt đúng**: lead chỉ duyệt khi máy đúng là máy nguồn red team trong ngày incident (cận trên).

Lần quay lại = sự kiện red team từ máy đã thành IOC, vào ngày IOC có hiệu lực hoặc sau đó.

| tập | cách duyệt | đề xuất chặn | máy IOC | máy IOC là máy red team | lần quay lại (sự kiện) | tài khoản-ngày quay lại | tài khoản-ngày bị IOC bắt | trong đó không có trong hàng đợi tài khoản | cảnh báo IOC lành tính | lành tính/ngày |
|---|---|---|---|---|---|---|---|---|---|---|
| validation | duyệt tất cả | 44 | 19 | 1 | 386 | 113 | 113 | 87 | 43083 | 2051.6 |
| validation | duyệt đúng | 44 | 1 | 1 | 386 | 113 | 113 | 87 | 88 | 4.2 |
| test (đã xem) | duyệt tất cả | 23 | 8 | 0 | 0 | 0 | 0 | 0 | 14316 | 1590.7 |
| test (đã xem) | duyệt đúng | 23 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.0 |

## Nhận xét

- Validation, duyệt đúng: 1 máy IOC bắt 113/113 tài khoản-ngày red team quay lại, 87 trong số đó không nằm trong hàng đợi 25 tài khoản/ngày; giá 4.2 cảnh báo lành tính/ngày.
- Validation, duyệt tất cả: 18/19 máy IOC là máy lành tính, sinh 2051.6 cảnh báo lành tính/ngày. Đề xuất chặn của playbook không đủ chính xác để biến thẳng thành IOC: bước lead duyệt là cần thiết, không phải hình thức.
- Test (đã xem): 8 máy IOC, không máy nào là máy red team, không có lần quay lại để bắt; kết quả vòng IOC dựa trên một máy duy nhất ở validation, chưa đủ để khái quát.
