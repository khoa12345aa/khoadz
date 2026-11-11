# Điểm rủi ro theo thực thể -> incident (tự sinh bởi risk_incidents.py)

Học từ bản trên GitHub, code viết lại. Tham số chọn trên validation (25 user/ngày). Test đã xem nhiều lần.

Chọn: decay 0.5, ml_weight 20, ml_floor 0.99, rule không.

## Kết quả
| cách | tập | tài khoản bắt | user-ngày bắt | incident/ngày | tài khoản phải xem/ngày |
|---|---|---|---|---|---|
| chỉ rule | validation | 0/97 | 0/134 | 25.0 | 25.0 |
| chỉ rule | test (đã xem) | 0/26 | 0/34 | 25.0 | 25.0 |
| chỉ ML | validation | 24/97 | 32/134 | 25.0 | 25.0 |
| chỉ ML | test (đã xem) | 4/26 | 9/34 | 25.0 | 25.0 |
| rủi ro đã chọn | validation | 24/97 | 32/134 | 25.0 | 25.0 |
| rủi ro đã chọn | test (đã xem) | 4/26 | 9/34 | 25.0 | 25.0 |
| rủi ro + 5 máy bàn đạp | validation | 94/97 | 114/134 | 30.0 | 47.0 |
| rủi ro + 5 máy bàn đạp | test (đã xem) | 12/26 | 17/34 | 30.0 | 40.8 |
| rủi ro + 5 máy + theo dõi 7 ngày (thiết kế sau test, bản GitHub) | validation | 94/97 | 116/134 | 42.8 | 98.5 |
| rủi ro + 5 máy + theo dõi 7 ngày (thiết kế sau test, bản GitHub) | test (đã xem) | 19/26 | 26/34 | 45.7 | 101.7 |

Tham chiếu bản trên GitHub (test): 25 incident/ngày bắt 13/26 tài khoản; thêm theo dõi máy 7 ngày: 26/26 với khoảng 39 incident/ngày.

## 10 cấu hình tốt nhất trên validation
| decay | ml_weight | ml_floor | rule | val tài khoản | val user-ngày |
|---|---|---|---|---|---|
| 0.5 | 20 | 0.99 | False | 24 | 32 |
| 0.5 | 40 | 0.99 | False | 24 | 32 |
| 0.5 | 80 | 0.99 | False | 24 | 32 |
| 0.5 | 160 | 0.99 | False | 24 | 32 |
| 0.5 | 160 | 0.99 | True | 23 | 30 |
| 0.5 | 40 | 0.99 | True | 23 | 29 |
| 0.5 | 80 | 0.99 | True | 22 | 29 |
| 0.7 | 20 | 0.99 | False | 21 | 27 |
| 0.7 | 40 | 0.99 | False | 21 | 27 |
| 0.7 | 80 | 0.99 | False | 21 | 27 |