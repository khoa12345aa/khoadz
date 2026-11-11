# CERT r4.2 (tự sinh bởi cert_eval.py)

Bộ thứ hai, khác hẳn LANL: 1.000 nhân viên giả lập, 5 nguồn log, 70 insider theo 3 kịch bản (KB1 lấy dữ liệu qua USB ngoài giờ và tải lên web,
KB2 tìm việc rồi lấy dữ liệu trước khi nghỉ, KB3 quản trị viên bất mãn cài keylogger). Không học từ nhãn, không dùng danh sách domain.

Train đến 2010-07-01, validation đến 2010-09-01, test sau đó. Tiêu chí chốt trước: xem docstring.

## Chọn mô hình trên validation
| mô hình | PR-AUC validation | ROC-AUC validation |
|---|---|---|
| V0 ECOD | 0.0419 | 0.8617 |
| V0 Isolation Forest | 0.0312 | 0.8424 |
| V0 ECOD + IF | 0.0355 | 0.8565 |
| V1 ECOD | 0.0194 | 0.7644 |
| V1 Isolation Forest | 0.0237 | 0.8324 |
| V1 ECOD + IF | 0.0216 | 0.8062 |
| V2 ECOD | 0.0196 | 0.768 |
| V2 Isolation Forest | 0.028 | 0.8522 |
| V2 ECOD + IF | 0.0236 | 0.821 |
| Thống kê (độ lệch lớn nhất) | 0.0248 | 0.7485 |
| activity | 0.0145 | 0.5554 |

Tốt nhất V0: V0 ECOD. Tốt nhất mọi bộ: V0 ECOD. Chênh PR-AUC validation 0.0, CI 95% [0.0, 0.0].

Chọn: **V0 ECOD**

Test (từ 2010-09) đã được xem một lần ở bản V0.

## Kết quả
| tập | user-ngày (insider) | insider | PR-AUC | ROC-AUC | PR-AUC baseline hoạt động | tỉ lệ cơ sở | alert/ngày | insider bắt ở ngưỡng | top 2/ngày | top 5/ngày |
|---|---|---|---|---|---|---|---|---|---|---|
| validation | 42,193 (303) | 24 | 0.0419 | 0.8617 | 0.0145 | 0.718% | 3.4 | 8/24 | 7/24 (KB1 3/8, KB2 1/13, KB3 3/3) | 13/24 (KB1 7/8, KB2 3/13, KB3 3/3) |
| test | 161,367 (624) | 52 | 0.0163 | 0.8414 | 0.0069 | 0.387% | 3.1 | 20/52 | 15/52 (KB1 8/22, KB2 2/25, KB3 5/5) | 20/52 (KB1 12/22, KB2 3/25, KB3 5/5) |

Insider bắt được = có ít nhất một user-ngày insider được đưa ra. Mỗi tập chỉ tính insider có hoạt động độc hại trong tập đó.

## Bootstrap theo user trên test
| so sánh (test) | chênh PR-AUC | CI 2,5% | CI 97,5% |
|---|---|---|---|
| Mô hình chọn vs baseline hoạt động | 0.0094 | 0.0055 | 0.0157 |
| Mô hình chọn vs thống kê | 0.0044 | 0.001 | 0.0088 |

## Mọi ứng viên trên test (chỉ tham khảo, không dùng để chọn)
| mô hình | PR-AUC test |
|---|---|
| V0 ECOD | 0.0163 |
| V0 Isolation Forest | 0.0132 |
| V0 ECOD + IF | 0.0171 |
| V1 ECOD | 0.0083 |
| V1 Isolation Forest | 0.0097 |
| V1 ECOD + IF | 0.0094 |
| V2 ECOD | 0.0092 |
| V2 Isolation Forest | 0.0121 |
| V2 ECOD + IF | 0.0111 |
| Thống kê (độ lệch lớn nhất) | 0.012 |
| activity | 0.0069 |