# LANL theo user-ngày, bản 2: độ hiếm kiểu GitHub + cách ly theo ngày (tự sinh bởi lanl_userday_v2.py)

Sửa sau khi chẩn đoán test (lanl_rarity_diag.py). Chọn trên validation. Test đã xem nhiều lần.

## Chọn trên validation
| biến thể | PR-AUC validation | ROC-AUC validation |
|---|---|---|
| A (không cách ly) | 0.2209 | 0.983 |
| B (cách ly theo ngày) | 0.2308 | 0.9907 |

Chọn: **B (cách ly theo ngày)**

## Kết quả
| tập | PR-AUC | lift | ROC-AUC | alert/ngày | tài khoản bắt ở ngưỡng | top 10/ngày | top 25/ngày |
|---|---|---|---|---|---|---|---|
| validation | 0.2308 | 191x | 0.9907 | 86.0 | 77/97 | 14/97 | 31/97 |
| test (đã xem) | 0.043 | 140x | 0.9851 | 108.4 | 14/26 | 2/26 | 3/26 |

Tham chiếu bản trên GitHub: validation PR-AUC 0,170, test 0,087; 4/26 tài khoản ở 25 cảnh báo/ngày.

## So với bản 1 trên cùng user-ngày
| tập | PR-AUC bản 2 | PR-AUC bản 1 | chênh | CI 2,5% | CI 97,5% |
|---|---|---|---|---|---|
| validation | 0.2308 | 0.1776 | 0.0532 | 0.0089 | 0.1015 |
| test (đã xem) | 0.043 | 0.0055 | 0.0376 | 0.0062 | 0.1437 |

## Ghép với hàng đợi máy bàn đạp
| tập | 20 user-ngày + 5 máy: tài khoản | user-ngày | mục/ngày |
|---|---|---|---|
| validation | 95/97 | 109/134 | 41.1 |
| test (đã xem) | 10/26 | 16/34 | 35.3 |

Tham chiếu bản trên GitHub: 13/26 tài khoản ở test.

## Hai biến thể trên test (tham khảo)
| biến thể | PR-AUC test | top 25/ngày |
|---|---|---|
| A (không cách ly) | 0.0141 | 2/26 |
| B (cách ly theo ngày) | 0.043 | 3/26 |