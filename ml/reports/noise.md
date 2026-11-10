# Giảm noise trên ngày 30-57 (tự sinh bởi noise_eval.py)

Không có nhãn red team ở ngày 30-57. Mẫu gồm user đã có và 5% user mới. Validation dùng 55 user-ngày có red team.

## Chọn trên ngày 30-44
| cách | mục/ngày (30-44) | user (30-44) | mục trên validation | giữ user-ngày red (validation) |
|---|---|---|---|---|
| Hiện tại (không đổi) | 28.6 | 214 | 368 | 1.0 |
| Gộp theo user-ngày | 23.6 | 214 | 257 | 1.0 |
| Chỉ 'Cần xem ngay' | 5.6 | 48 | 174 | 0.964 |
| 'Cần xem ngay' + gộp user-ngày | 5.0 | 48 | 110 | 0.964 |

Cách được chọn: **'Cần xem ngay' + gộp user-ngày**

## Đo một lần trên ngày 45-57
| cách | mục/ngày (45-57) |
|---|---|
| Hiện tại (không đổi) | 23.1 |
| 'Cần xem ngay' + gộp user-ngày | 4.8 |

Theo ngày: {46: 1, 47: 1, 48: 7, 49: 8, 50: 9, 51: 2, 54: 11, 55: 9, 56: 9, 57: 6}