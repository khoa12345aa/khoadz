# Bảng kết quả cuối

Tổng hợp từ các báo cáo tự sinh trong `ml/reports/`. Mỗi số ghi rõ thuộc tập nào:

- **validation**: dùng để chọn ngưỡng và tham số;
- **test đã xem**: đã in ra trong quá trình phát triển, nên coi là lạc quan;
- **test sạch**: mô hình và tiêu chí đạt khoá trước (SHA-256 + dấu thời gian RFC 3161), mỗi test chạy đúng một lần.
  Các kết quả này được giữ nguyên, không chạy lại.

Chia dữ liệu: LANL train ngày 2–7, validation 8–19, test 20–29. CERT r4.2 train 01–06/2010, validation 07–08/2010,
test từ 09/2010. LANL ngày 30–57 dành riêng cho test sạch v2, không dùng trong các giai đoạn mở rộng.
CERT chỉ ghi số tổng hợp.

## 1. Test sạch (giữ nguyên)

| Đánh giá | Kết quả | Kết luận | Nguồn |
|---|---|---|---|
| Test sạch 1: CERT r5.2 (nội gián, chưa từng xem) | PR-AUC 0,0275 (lift 10,4×); top 5/ngày bắt 29/83 insider; CI 95% chênh lệch so với baseline [0,0113; 0,0462] | **ĐẠT** | `cert_clean_test.md` |
| Test sạch 2: chèn log công cụ tấn công thật (OTRF) vào LANL, v1 | 0/140 lần chèn | không bắt được | `inject_eval.md` |
| Test sạch v2: LANL có chèn mẫu tấn công (ngày 30–57) | v2 bắt 10/120, v1 bắt 1/120; McNemar p = 0,002 | **ĐẠT** | `v2_clean_lanl.md` |
| Test sạch v2: CERT r6.2 | v2 bắt 1/3 insider; CI của chênh lệch chứa 0 | **KHÔNG ĐẠT** (n = 3) | `v2_clean_cert.md` |

Các thành phần thêm ở giai đoạn 2–6 (luật, điểm rủi ro, playbook, IOC, duyệt hai người) **chưa có test sạch**:
mọi số ở các mục dưới chỉ là validation hoặc test đã xem.

## 2. Phát hiện: hàng đợi incident (luật + ML)

| Hàng đợi | validation | test đã xem | Nguồn |
|---|---|---|---|
| LANL, mô hình v1, cửa sổ user-giờ | — | PR-AUC 0,0117 (lift 33×), ROC-AUC 0,976 | README |
| LANL, chỉ luật (24 luật, ngưỡng chọn trên train) | 11/97 tài khoản, 19,75 cảnh báo/ngày | 2/26 tài khoản, 25,2 cảnh báo/ngày | `rules_eval.md` |
| LANL gộp (25 tài khoản + tài khoản liên quan của 5 máy nguồn/ngày), mốc cũ chỉ ML | 94/97 tài khoản, 47 tài khoản/ngày | 12/26 tài khoản, 40,8/ngày | `risk_incidents.md` |
| LANL gộp, luật + ML | 94/97 tài khoản, 114/134 tài khoản-ngày, 44,8 tài khoản/ngày | 16/26 tài khoản, 21/34 tài khoản-ngày, 38,3/ngày | `risk_v3.md` |
| CERT r4.2, chỉ luật | 7/25 insider, 4,85 cảnh báo/ngày | 14/54 insider | `rules_eval.md` |
| CERT r4.2, 5 nhân viên/ngày, luật + ML | 12/25 insider | 27/54 insider | `risk_v3.md` |

## 3. Playbook và vòng IOC

| Chỉ số | validation | test đã xem | Nguồn |
|---|---|---|---|
| LANL: incident độc hại được đề xuất chặn / tỉ lệ lành tính bị đề xuất chặn | 20/37, 7,4% | 0/13, 8,0% | `playbook_eval.md` |
| LANL: chuỗi lan truyền, precision / recall tài khoản red team | 0,752 / 0,773 | 0,55 / 0,026 | `playbook_eval.md` |
| CERT: incident độc hại được đề xuất chặn / tỉ lệ lành tính | 10/33, 6,9% | 27/59, 3,2% | `playbook_eval.md` |
| IOC (mô phỏng), lead duyệt đúng: tài khoản-ngày quay lại bị bắt / lành tính mỗi ngày | 113/113 (87 ngoài hàng đợi), 4,2/ngày | không có máy red team để bắt | `ioc_replay.md` |
| IOC (mô phỏng), duyệt tất cả: lành tính mỗi ngày | 2051,6/ngày | 1590,7/ngày | `ioc_replay.md` |

Vòng IOC ở validation dựa trên một máy duy nhất, chưa đủ để khái quát.

## 4. Thời gian (MTTD, MTTA, MTTR)

| Chỉ số | validation | test đã xem | Nguồn |
|---|---|---|---|
| MTTD theo cảnh báo giờ, mô hình v1, mức tài khoản (trung vị) | 0,54 giờ (61/97) | 1,6 giờ (9/26) | `soc_times.md` |
| MTTD theo incident, LANL, mức tài khoản (trung vị) | 10,14 giờ (95/97) | 10,13 giờ (7/26) | `soc_times_v3.md` |
| MTTD theo incident, CERT r4.2, mức insider (trung vị) | 14,28 giờ (13/25) | 15,50 giờ (28/54) | `soc_times_v3.md` |
| MTTA / MTTR / thời gian chờ lead theo incident | chưa có số đo | chưa có số đo | `soc_times_v3.md` |

MTTD theo incident dài hơn MTTD theo cảnh báo vì điểm rủi ro tính theo ngày: incident chỉ hiện ra ở cuối ngày.
MTTA/MTTR chỉ có số khi analyst và lead đã xử lý incident trên web ở chế độ phát lại; báo cáo không tự tạo số liệu.

## 5. Kiểm thử hệ thống

| Kiểm thử | Kết quả |
|---|---|
| Unit test (9 bộ: logic, security, approval, agent, siem, detections, ioc, risk, playbook) | đạt hết |
| End-to-end trình duyệt trên server cách ly (duyệt hai người, IOC, phân quyền, CSP) | 23/23 |
| End-to-end chỉ đọc trên Elasticsearch thật | 16/16, không có vi phạm CSP |
