# Test sạch 1: CERT r5.2 (tự sinh bởi cert_clean_test.py)

Mô hình đóng băng: V3 AE (FROZEN.md). Fit trước 2010-09-01, test từ 2010-09-01. Chạy một lần.

## Kết quả
| tập | user-ngày (insider) | PR-AUC | ROC-AUC | tỉ lệ cơ sở | lift | alert/ngày | insider bắt ở ngưỡng | top 2/ngày | top 5/ngày |
|---|---|---|---|---|---|---|---|---|---|
| test sạch r5.2 (từ 2010-09-01) | 353,009 (933) | 0.0275 | 0.825 | 0.264% | 10.4x | 6.0 | 32/83 | 24/83 (KB1 15/21, KB2 2/26, KB3 7/7, KB4 0/29) | 29/83 (KB1 19/21, KB2 3/26, KB3 7/7, KB4 0/29) |

Insider bắt được = có ít nhất một user-ngày insider được đưa ra. Chỉ tính insider có hoạt động độc hại trong tập test.

## Tiêu chí đạt (chốt trước)
| so sánh | chênh PR-AUC | CI 2,5% | CI 97,5% |
|---|---|---|---|
| Mô hình vs baseline đếm hoạt động | 0.0226 | 0.0113 | 0.0462 |

Kết luận: **ĐẠT** (CI 95% của chênh lệch > 0).