# Hàng đợi theo cặp máy mới dùng NTLM (tự sinh bởi pair_eval.py)

Mục = nhóm user-ngày có cửa sổ điểm ML >= t và có cặp máy mới dùng NTLM thành công. t = 0 là luật chạy độc lập với ML. Hiện tại t = 0.995. Tỉ lệ cửa sổ validation có tín hiệu: 0.46%.

## Chọn trên validation và ngày 30-44 (giới hạn 10 mục/ngày)
| t | user-ngày red bắt được (val) | recall | mục/ngày (val) | mục/ngày (30-44) |
|---|---|---|---|---|
| 0.0 | 123/134 | 0.918 | 26.2 | 24.7 |
| 0.5 | 123/134 | 0.918 | 26.2 | 24.7 |
| 0.8 | 123/134 | 0.918 | 26.2 | 24.6 |
| 0.9 | 122/134 | 0.91 | 25.9 | 24.1 |
| 0.95 | 113/134 | 0.843 | 24.2 | 21.2 |
| 0.98 | 93/134 | 0.694 | 19.5 | 14.0 |
| 0.99 | 74/134 | 0.552 | 14.3 | 8.5 |
| 0.995 | 56/134 | 0.418 | 9.2 | 5.0 |

t được chọn: **0.99**

## Báo cáo sau khi chọn
| tập | t | mục/ngày | user-ngày red bắt được |
|---|---|---|---|
| 45-57 (lần dùng thứ hai) | 0.995 | 4.8 |  |
| 45-57 (lần dùng thứ hai) | 0.99 | 8.6 |  |
| test 20-29 (đã từng xem) | 0.995 | 4.4 | 5/34 |
| test 20-29 (đã từng xem) | 0.99 | 9.9 | 9/34 |