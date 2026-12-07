# Test sạch v2: CERT r6.2 (tự sinh bởi v2_clean_cert.py)

Cấu hình v2: {"extra": true, "cusum": true, "zlong": true, "extra_cols": null}. Fit trước 2010-09-01. Chạy một lần.

| mô hình | PR-AUC | ROC-AUC | alert/ngày | bắt ở ngưỡng | top 2/ngày | top 5/ngày |
|---|---|---|---|---|---|---|
| v1 [106 feature] | 0.0002 | 0.8508 | 9.3 | 0/3 | 0/3 (KB2 0/1, KB4 0/1, KB5 0/1) | 0/3 (KB2 0/1, KB4 0/1, KB5 0/1) |
| v2 [174 feature] | 0.1197 | 0.9229 | 9.0 | 1/3 | 1/3 (KB2 0/1, KB4 1/1, KB5 0/1) | 1/3 (KB2 0/1, KB4 1/1, KB5 0/1) |

## Tiêu chí (PLAN_v2.md mục 4)
| so sánh | chênh PR-AUC | CI 2,5% | CI 97,5% |
|---|---|---|---|
| v2 − baseline hoạt động | 0.1192 | -0.0003 | 0.5964 |
| v2 − v1 | 0.1195 | 0.0 | 0.5968 |
| v1 − baseline hoạt động (tham khảo) | -0.0003 | -0.0007 | 0.0001 |

Kết luận: **KHÔNG ĐẠT**