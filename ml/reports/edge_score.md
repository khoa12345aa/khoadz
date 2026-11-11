# Điểm theo cặp máy (tự sinh bởi edge_score.py)

Tiêu chí chốt trước khi chạy: xem docstring của edge_score.py.

## Chọn biến thể trên validation
| cách | PR-AUC validation |
|---|---|
| anomaly_score | 0.2145 |
| new A (có src_new24) | 0.3457 |
| new B (không src_new24) | 0.3002 |

Chọn: **new A (có src_new24)**

## Kiểm tra trên validation
(1) Bootstrap theo user: chênh PR-AUC 0.1311, CI 95% [0.0596, 0.1873] -> đạt

| alert hiện tại (đúng) | alert mới (đúng) | Priority hiện tại: mục/ngày, user-ngày red | Priority mới: mục/ngày, user-ngày red | cùng 172 mục, xếp theo điểm hiện tại | cùng 172 mục, xếp theo điểm mới |
|---|---|---|---|---|---|
| 471 (109) | 488 (125) | 14.3, 69/134 | 14.3, 79/134 | 40 | 45 |

(2) Cùng lượng việc bắt nhiều user-ngày red hơn -> đạt

## Lượng việc ngày 30-44
| ngày 30-44 | alert/ngày | mục Priority/ngày |
|---|---|---|
| hiện tại | 32.8 | 8.5 |
| new A (có src_new24) | 25.3 | 7.3 |

(3) Không vượt 120% hiện tại -> đạt

**Theo tiêu chí validation: thay mô hình hiện tại.**

## Test (ngày 20-29, đã từng xem, đo một lần sau khi chọn)
| cách | PR-AUC test |
|---|---|
| anomaly_score | 0.0117 |
| new A (có src_new24) | 0.0095 |
| new B (không src_new24) | 0.0187 |
| n_events | 0.0132 |

| alert hiện tại (đúng) | alert mới (đúng) | Priority hiện tại: mục/ngày, user-ngày red | Priority mới: mục/ngày, user-ngày red | cùng 99 mục, xếp theo điểm hiện tại | cùng 99 mục, xếp theo điểm mới |
|---|---|---|---|---|---|
| 325 (7) | 275 (6) | 9.9, 7/34 | 8.5, 6/34 | 2 | 0 |

Bootstrap theo user trên test:
| so sánh | chênh | CI 2,5% | CI 97,5% |
|---|---|---|---|
| Điểm mới vs hiện tại | -0.0022 | -0.0067 | 0.0004 |
| Điểm mới vs n_events | -0.0037 | -0.0241 | 0.0109 |
| Hiện tại vs n_events | -0.0015 | -0.0197 | 0.014 |

Test không xác nhận cải thiện của biến thể đã chọn.

## Ngày 45-57 (khoá)
| alert/ngày | mục Priority/ngày |
|---|---|
| 23.2 | 7.2 |

## Chẩn đoán cạnh red theo tập (chỉ để giải thích)
| tập | cạnh_red | máy_nguồn | tỉ_lệ_cặp_mới | trung_vị_dst_pop | trung_vị_src_new24 | tỉ_lệ_src_new24_dương |
|---|---|---|---|---|---|---|
| test | 46 | 2 | 0.13 | 0.0 | 0.0 | 0.0 |
| validation | 483 | 3 | 0.805 | 0.0 | 1.0 | 0.71 |