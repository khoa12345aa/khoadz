# Điểm rủi ro luật + ML (tự sinh bởi platform/risk/risk.py)

Tham số chọn trên validation, riêng cho từng cách, theo số thực thể độc hại bắt được trong hàng đợi (hoà thì xét thực thể-ngày). Test đã xem. Luật: 24 luật của platform/rules (ngưỡng chọn trên train, không dùng nhãn). ML: các mô hình đã đóng băng. LANL chạy trên toàn bộ dữ liệu; CERT chỉ ghi chỉ số tổng hợp.

## LANL, 25 tài khoản/ngày

| cách | tài khoản bắt (val) | tài khoản-ngày bắt (val) | tài khoản bắt (test, đã xem) | tài khoản-ngày bắt (test) | mục/ngày (val) | tham số |
|---|---|---|---|---|---|---|
| chỉ luật | 9/97 | 15/134 | 3/26 | 7/34 | 25.0 | decay 0.85, luật ×1.0 |
| chỉ ML | 24/97 | 32/134 | 4/26 | 9/34 | 25.0 | decay 0.5, ML 20 từ 0.99 |
| luật + ML | 24/97 | 32/134 | 4/26 | 9/34 | 25.0 | decay 0.5, ML 160 từ 0.99, luật ×0.1 |
| luật + ML, bỏ hệ số độ ồn | 24/97 | 32/134 | 4/26 | 9/34 | 25.0 | decay 0.5, ML 160 từ 0.99, luật ×0.1 |

## LANL, 5 máy nguồn/ngày

| cách | máy nguồn bắt (val) | máy nguồn-ngày bắt (val) | máy nguồn bắt (test, đã xem) | máy nguồn-ngày bắt (test) | mục/ngày (val) | tham số |
|---|---|---|---|---|---|---|
| chỉ luật | 1/3 | 5/11 | 1/2 | 2/10 | 5.0 | decay 0.5, luật ×1.0 |
| chỉ ML | 1/3 | 3/11 | 0/2 | 0/10 | 5.0 | decay 0.5, ML 20 từ 0.99 |
| luật + ML | 1/3 | 5/11 | 1/2 | 4/10 | 5.0 | decay 0.5, ML 20 từ 0.95, luật ×0.25 |
| luật + ML, bỏ hệ số độ ồn | 1/3 | 5/11 | 1/2 | 4/10 | 5.0 | decay 0.5, ML 20 từ 0.95, luật ×0.25 |

## CERT r4.2, 5 nhân viên/ngày

| cách | insider bắt (val) | insider-ngày bắt (val) | insider bắt (test, đã xem) | insider-ngày bắt (test) | mục/ngày (val) | tham số |
|---|---|---|---|---|---|---|
| chỉ luật | 10/25 | 21/309 | 24/54 | 47/634 | 5.0 | decay 0.85, luật ×1.0 |
| chỉ ML | 12/25 | 33/309 | 27/54 | 59/634 | 5.0 | decay 0.5, ML 20 từ 0.99 |
| luật + ML | 12/25 | 33/309 | 27/54 | 59/634 | 5.0 | decay 0.5, ML 20 từ 0.99, luật ×0.1 |
| luật + ML, bỏ hệ số độ ồn | 12/25 | 33/309 | 27/54 | 59/634 | 5.0 | decay 0.5, ML 20 từ 0.99, luật ×0.1 |

## LANL gộp: 25 tài khoản + tài khoản liên quan của 5 máy nguồn

Mốc cũ (ml/reports/risk_incidents.md, chỉ ML + máy bàn đạp): validation 94/97 tài khoản, 114/134 tài khoản-ngày, 47 tài khoản/ngày; test 12/26, 17/34, 40,8/ngày.

| cách | tài khoản bắt (val) | tài khoản-ngày (val) | tài khoản phải xem/ngày (val) | tài khoản bắt (test, đã xem) | tài khoản-ngày (test) | tài khoản/ngày (test) |
|---|---|---|---|---|---|---|
| chỉ luật | 94/97 | 106/134 | 33.4 | 13/26 | 17/34 | 26.4 |
| chỉ ML | 48/97 | 58/134 | 41.2 | 4/26 | 9/34 | 38.9 |
| luật + ML | 94/97 | 114/134 | 44.8 | 16/26 | 21/34 | 38.3 |
| luật + ML, bỏ hệ số độ ồn | 94/97 | 114/134 | 44.7 | 16/26 | 21/34 | 38.3 |

## Nhận xét

- LANL gộp, luật + ML: validation 94/97 tài khoản với 44.8 tài khoản/ngày (mốc cũ 94/97 với 47/ngày); test (đã xem) 16/26 (mốc cũ 12/26). Phần tăng đến từ hàng đợi máy nguồn: luật đưa máy độc hại vào hàng đợi nhiều ngày hơn (máy nguồn-ngày test 4/10, chỉ ML 0/10).
- Hàng đợi 25 tài khoản riêng: luật không thêm được tài khoản nào so với chỉ ML (validation 24 và 24); hệ số luật được chọn nhỏ nhất. Các luật LANL kêu chủ yếu vào tài khoản không thuộc red team.
- CERT: chỉ luật 10/25 insider trên validation (luật riêng lẻ ở giai đoạn 2: 7/25), chỉ ML và luật + ML đều 12/25. Luật không làm tăng thêm ở hàng đợi 5 người/ngày.
- Dòng "chỉ ML" của bảng gộp thấp hơn mốc cũ vì tham số hàng đợi máy được chọn theo số máy độc hại bắt được (nhiều cấu hình hoà 1/3, cấu hình được chọn có ngưỡng 0,99 và cộng dồn), không phải xếp thẳng theo host_score như risk_incidents.py; mốc cũ mới là con số so sánh đúng cho chỉ ML.
- Hệ số độ ồn: không đổi kết quả đo được trên validation ở cả ba hàng đợi.
- Lưới hệ số luật ban đầu là 0,5/1/2; sau lần chạy đầu (luật + ML thua chỉ ML ở hàng đợi tài khoản LANL) mở rộng thêm 0,1 và 0,25. Lựa chọn vẫn chỉ dựa trên validation; test của lần chạy đầu đã được in ra nên ghi là đã xem.
