# Playbook điều tra và D3FEND (tự sinh bởi platform/playbook/playbook.py)

Playbook dựng cho mọi incident của giai đoạn 3 (cách luật + ML), chỉ với log tới hết ngày của incident, không đọc nhãn. Hành động có tác động chỉ được đề xuất khi độ tin cậy >= ngưỡng; ngưỡng chọn trên validation: nhỏ nhất để tỉ lệ incident lành tính bị đề xuất hành động có tác động <= 10%. Không hành động nào tự thực thi. Test đã xem. CERT chỉ ghi số tổng hợp.

| bộ dữ liệu | ngưỡng | tập | incident | incident độc hại | độc hại được đề xuất chặn | lành tính bị đề xuất chặn | tỉ lệ lành tính bị đề xuất chặn |
|---|---|---|---|---|---|---|---|
| LANL (độ tin cậy: phân vị chuỗi so với train) | 0.98 | validation | 360 | 37 | 20 | 24 | 7.4% |
| LANL (độ tin cậy: phân vị chuỗi so với train) | 0.98 | test (đã xem) | 300 | 13 | 0 | 23 | 8.0% |
| CERT r4.2 (số pha có bước mới) | 4 | validation | 310 | 33 | 10 | 19 | 6.9% |
| CERT r4.2 (số pha có bước mới) | 4 | test (đã xem) | 1365 | 59 | 27 | 42 | 3.2% |

## Chuỗi LANL trên incident độc hại

| tập | incident độc hại có pivot | pivot là máy nguồn red team | tài khoản liên quan đúng (precision) | tài khoản red team tìm được (recall) | máy bước 1 tìm được (recall) |
|---|---|---|---|---|---|
| validation | 33 | 19 | 0.752 | 0.773 | 0.328 |
| test (đã xem) | 8 | 4 | 0.55 | 0.026 | 0.021 |

Precision: tỉ lệ tài khoản trong chuỗi là tài khoản red team trong ngày. Recall: trên các incident có pivot đúng, tỉ lệ tài khoản (máy đích) red team đi từ pivot trong ngày có trong chuỗi.

## Hành động đề xuất

Tổng 5889 hành động, mọi mã D3FEND đã được kiểm tra với ánh xạ chính thức (`platform/playbook/d3fend_map.json`).

| loại | ATT&CK | D3FEND | có tác động | số lượng |
|---|---|---|---|---|
| monitor_account | T1078 | D3-DAM | không | 3904 |
| revoke_credentials | T1550 | D3-CR | có | 1110 |
| monitor_host | T1021 | D3-CAA | không | 469 |
| block_host | T1021 | D3-NTF | có | 112 |
| restrict_usb | T1052.001 | D3-IOPR | có | 98 |
| block_outbound | T1567 | D3-OTF | có | 98 |
| lock_account | T1078 | D3-AL | có | 98 |

## Nhận xét

- LANL, validation: đề xuất chặn 20/37 incident độc hại, 7.4% incident lành tính bị đề xuất chặn; chuỗi tìm đúng phần lớn tài khoản red team (precision 0.752, recall 0.773).
- LANL, test (đã xem): 0/13 incident độc hại được đề xuất chặn và recall tài khoản 0.026 (chỉ 4/8 incident có pivot là máy nguồn red team): ngưỡng và cách dựng chuỗi chọn trên validation không tổng quát sang test. Các incident này vẫn có playbook theo dõi.
- CERT: đề xuất chặn khi cả 4 pha đều có bước mới; validation 10/33, test (đã xem) 27/59 incident độc hại.
- Máy bước 1 có recall thấp: chuỗi chỉ tính máy đích mới của tài khoản, còn red team cũng dùng các cặp đã có.
