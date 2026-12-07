# Test sạch: chèn log công cụ tấn công thật (OTRF) vào LANL ngày 30–57 (tự sinh bởi inject_eval.py)

Giao thức, mã băm dữ liệu chèn và dấu thời gian: ml/FROZEN.md mục 4, ml/FROZEN_inject.sha256. Chạy đúng một lần.
Pipeline đã khoá chạy hai lần: trên dữ liệu gốc và dữ liệu có chèn. Chỉ tính bắt được khi nạn nhân (hoặc máy kẻ tấn công đứng)
có trong incident của bản chèn mà không có trong bản gốc.

Tham số incident: {'decay': 0.5, 'ml_weight': 20.0, 'ml_floor': 0.99, 'rule': False}. Hàng đợi: 25 user + 5 máy mỗi ngày.
Kiểm tra tái lập: điểm user-ngày ngày 0–29 lệch tối đa 0.00e+00 so với file đã lưu.

## Kết quả theo mẫu
| mẫu | bắt được | Wilson 95% | đã có sẵn trong incident | hạng trung vị (gốc → chèn) | dự đoán ghi trước |
|---|---|---|---|---|---|
| psremoting_covenant | 0/20 | -0%–16% | 0 | 1606 → 1610 | Bắt được một phần |
| wmi_covenant | 0/20 | -0%–16% | 1 | 1309 → 1310 | Bắt được một phần |
| overpass_the_hash | 0/20 | -0%–16% | 0 | 1420 → 1422 | Bỏ sót |
| psexec | 0/20 | -0%–16% | 0 | 1584 → 1586 | Phần lớn bỏ sót |
| pass_the_ticket | 0/20 | -0%–16% | 0 | 1208 → 1211 | Bỏ sót |
| wmi_empire | 0/20 | -0%–16% | 1 | 1402 → 1590 | Bắt được một phần |
| purplesharp_ad | 0/20 | -0%–16% | 0 | 1859 → 1861 | Bắt được phần lớn |

**Tổng: 0/140 lần chèn bị bắt (Wilson 95%: 0%–3%).**

Purplesharp: tài khoản bị thử mật khẩu xuất hiện trong incident 1/120.

Incident thật bị đẩy ra khỏi danh sách 25 user do chèn: trung bình 0.0/ngày.

Chi tiết từng lần chèn: data/processed/inject_eval/inject_result.csv