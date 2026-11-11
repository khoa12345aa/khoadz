# CERT r4.2, lần 2: học từ bản trên GitHub (tự sinh bởi cert_eval2.py)

Tiêu chí chốt trước: xem docstring. Test (từ 2010-09) đã được xem ở lần 1.

## Chọn trên validation (fit trên train)
| ứng viên | PR-AUC validation | ROC-AUC validation | ghi chú |
|---|---|---|---|
| V0 ECOD | 0.0435 | 0.8661 |  |
| V0 IF | 0.0351 | 0.8618 |  |
| V0 AE | 0.0911 | 0.8932 |  |
| V0 IF + AE | 0.0534 | 0.8875 |  |
| V3 ECOD | 0.0518 | 0.8785 |  |
| V3 IF | 0.0367 | 0.8788 |  |
| V3 AE | 0.1127 | 0.883 |  |
| V3 IF + AE | 0.0529 | 0.8847 |  |
| V3 + danh mục URL ECOD | 0.0752 | 0.9288 | dùng hiểu biết về kịch bản |
| V3 + danh mục URL IF | 0.0604 | 0.9336 | dùng hiểu biết về kịch bản |
| V3 + danh mục URL AE | 0.1168 | 0.9208 | dùng hiểu biết về kịch bản |
| V3 + danh mục URL IF + AE | 0.0799 | 0.9325 | dùng hiểu biết về kịch bản |

Tốt nhất trong ứng viên chính: V3 AE. So với V0 ECOD: chênh 0.0692, CI 95% [0.0191, 0.1442].

Chọn: **V3 AE**

## Test (train lại trên train + validation)
| mô hình | tập | PR-AUC | ROC-AUC | lift | alert/ngày | insider bắt ở ngưỡng | top 2/ngày | top 5/ngày |
|---|---|---|---|---|---|---|---|---|
| V3 AE (chọn) | test (đã xem) | 0.046 | 0.8615 | 11.9x | 2.1 | 27/52 | 27/52 (KB1 21/22, KB2 1/25, KB3 5/5) | 29/52 (KB1 21/22, KB2 3/25, KB3 5/5) |
| V0 ECOD | test (đã xem) | 0.0164 | 0.8431 | 4.2x | 3.0 | 18/52 | 14/52 (KB1 7/22, KB2 2/25, KB3 5/5) | 20/52 (KB1 12/22, KB2 3/25, KB3 5/5) |
| V3 + danh mục URL AE — dùng hiểu biết về kịch bản | test (đã xem) | 0.0485 | 0.8872 | 12.5x | 2.2 | 26/52 | 26/52 (KB1 21/22, KB2 0/25, KB3 5/5) | 27/52 (KB1 21/22, KB2 1/25, KB3 5/5) |

Insider bắt được = có ít nhất một user-ngày insider được đưa ra.

## Bootstrap theo user trên test
| so sánh (test) | chênh PR-AUC | CI 2,5% | CI 97,5% |
|---|---|---|---|
| Mô hình chọn vs baseline hoạt động | 0.0391 | 0.0211 | 0.0687 |
| Mô hình chọn vs V0 ECOD | 0.0296 | 0.0145 | 0.0557 |