# LANL theo user-ngày trên toàn bộ dữ liệu (tự sinh bởi lanl_userday_model.py)

Học từ bản trên GitHub, code viết lại. Tiêu chí chốt trước: xem docstring. Test (ngày 20-29) đã từng xem nhiều lần.

## Chọn trên validation (lượt 2 cách ly 1,765 user-ngày)
| ứng viên | PR-AUC validation | ROC-AUC validation |
|---|---|---|
| ECOD (không cách ly) | 0.1763 | 0.9488 |
| IF (không cách ly) | 0.1133 | 0.9469 |
| IF di chuyển ngang (không cách ly) | 0.1435 | 0.9712 |
| ECOD + IF di chuyển ngang (không cách ly) | 0.1776 | 0.9728 |
| ECOD (cách ly) | 0.1631 | 0.9626 |
| IF (cách ly) | 0.1107 | 0.9571 |
| IF di chuyển ngang (cách ly) | 0.138 | 0.9765 |
| ECOD + IF di chuyển ngang (cách ly) | 0.1712 | 0.9805 |
| n_events thô | 0.0083 | 0.7306 |

Chọn: **ECOD + IF di chuyển ngang (không cách ly)**

## Kết quả trên toàn bộ dữ liệu
| tập | user-ngày (red) | PR-AUC | lift | ROC-AUC | PR-AUC n_events | alert/ngày | tài khoản bắt ở ngưỡng | top 10/ngày: tài khoản | top 25/ngày: tài khoản |
|---|---|---|---|---|---|---|---|---|---|
| validation | 110,807 (134) | 0.1776 | 147x | 0.9728 | 0.0083 | 57.0 | 50/97 | 17/97 | 29/97 |
| test (đã xem) | 110,381 (34) | 0.0055 | 18x | 0.9253 | 0.0122 | 79.0 | 3/26 | 1/26 | 2/26 |

Tham chiếu bản trên GitHub (cùng đơn vị user-ngày, toàn bộ dữ liệu): validation PR-AUC 0,170, test 0,087; 4/26 tài khoản ở 25 cảnh báo/ngày.

## So với mô hình hiện tại trên cùng user của mẫu
| tập | user-ngày chung (red) | PR-AUC mới | PR-AUC hiện tại | chênh | CI 2,5% | CI 97,5% |
|---|---|---|---|---|---|---|
| validation | 6,300 (134) | 0.501 | 0.3054 | 0.1956 | 0.1295 | 0.2542 |
| test (đã xem) | 6,215 (34) | 0.0501 | 0.0348 | 0.0153 | -0.0049 | 0.0616 |

Theo tiêu chí: tốt hơn mô hình hiện tại (CI trên validation).

## Ghép với hàng đợi máy bàn đạp
| tập | 20 user-ngày + 5 máy mỗi ngày: tài khoản | user-ngày | mục/ngày |
|---|---|---|---|
| validation | 95/97 | 105/134 | 40.1 |
| test (đã xem) | 9/26 | 10/34 | 35.0 |

Tham chiếu bản trên GitHub: 20 tài khoản + 5 máy mỗi ngày bắt 13/26 tài khoản ở test.

## Mọi ứng viên trên test (chỉ tham khảo, không dùng để chọn)
| ứng viên | PR-AUC test | top 25/ngày: tài khoản |
|---|---|---|
| ECOD (không cách ly) | 0.0081 | 1/26 |
| IF (không cách ly) | 0.0035 | 1/26 |
| IF di chuyển ngang (không cách ly) | 0.0031 | 0/26 |
| ECOD + IF di chuyển ngang (không cách ly) | 0.0055 | 2/26 |
| ECOD (cách ly) | 0.0193 | 2/26 |
| IF (cách ly) | 0.008 | 1/26 |
| IF di chuyển ngang (cách ly) | 0.0078 | 1/26 |
| ECOD + IF di chuyển ngang (cách ly) | 0.013 | 2/26 |
| n_events thô | 0.0122 | 1/26 |