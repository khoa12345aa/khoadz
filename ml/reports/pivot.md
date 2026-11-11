# Phát hiện máy bàn đạp trên toàn bộ LANL (tự sinh bởi lanl_pivot.py)

Đếm trên mọi tài khoản người, không lấy mẫu. Cấu hình chốt trước: K = 5 máy/ngày, danh sách = tài khoản thấy máy lạ và có NTLM thành công.
Ý tưởng lấy từ bản trên GitHub và có sau khi chẩn đoán test, nên số test kém khách quan hơn số validation.
Red team của LANL chỉ đi ra từ 4 máy nguồn (C17693 chiếm 94%), nên kết quả này gần như đo một kẻ tấn công.

## Cấu hình chính (K = 5)
| tập | K máy/ngày | tài khoản phải xem/ngày | máy red team trong top | user-ngày red bắt | tài khoản bắt | ghép với Priority: user-ngày | ghép: tài khoản | ghép: mục/ngày |
|---|---|---|---|---|---|---|---|---|
| val | 5 | 24.5 | 5 | 97/134 | 93/97 | 117/134 | 95/97 | 32.8 |
| test | 5 | 16.4 | 1 | 8/34 | 8/26 | 16/34 | 12/26 | 25.6 |
| 30-44 | 5 | 12.9 | 0 | nan | nan | nan | nan | nan |
| 45-57 | 5 | 12.2 | 0 | nan | nan | nan | nan | nan |

## Độ nhạy theo K
| tập | K máy/ngày | tài khoản phải xem/ngày | máy red team trong top | user-ngày red bắt | tài khoản bắt | ghép với Priority: user-ngày | ghép: tài khoản | ghép: mục/ngày |
|---|---|---|---|---|---|---|---|---|
| val | 3 | 19.0 | 5 | 97/134 | 93/97 | 117/134 | 95/97 | 28.0 |
| val | 5 | 24.5 | 5 | 97/134 | 93/97 | 117/134 | 95/97 | 32.8 |
| val | 10 | 33.5 | 5 | 100/134 | 94/97 | 117/134 | 95/97 | 41.4 |
| test | 3 | 11.5 | 1 | 8/34 | 8/26 | 16/34 | 12/26 | 21.1 |
| test | 5 | 16.4 | 1 | 8/34 | 8/26 | 16/34 | 12/26 | 25.6 |
| test | 10 | 25.3 | 1 | 8/34 | 8/26 | 16/34 | 12/26 | 33.9 |
| 30-44 | 3 | 9.2 | 0 | nan | nan | nan | nan | nan |
| 30-44 | 5 | 12.9 | 0 | nan | nan | nan | nan | nan |
| 30-44 | 10 | 20.6 | 0 | nan | nan | nan | nan | nan |
| 45-57 | 3 | 8.2 | 0 | nan | nan | nan | nan | nan |
| 45-57 | 5 | 12.2 | 0 | nan | nan | nan | nan | nan |
| 45-57 | 10 | 19.8 | 0 | nan | nan | nan | nan | nan |

## 10 máy-ngày điểm cao nhất trên test
| day | src | n_users | k | host_score | red_team_host |
|---|---|---|---|---|---|
| 22 | C41 | 6 | 5 | 1.0 | False |
| 26 | C17693 | 32 | 11 | 1.0 | True |
| 28 | C307 | 20 | 8 | 1.0 | False |
| 29 | C307 | 15 | 8 | 1.0 | False |
| 22 | C5828 | 6 | 5 | 1.0 | False |
| 23 | C1424 | 5 | 4 | 0.999865927779764 | False |
| 27 | C24800 | 4 | 4 | 0.999865927779764 | False |
| 23 | C1385 | 7 | 4 | 0.9998435824097247 | False |
| 22 | C1480 | 6 | 4 | 0.9998435824097247 | False |
| 22 | C1385 | 6 | 4 | 0.9998435824097247 | False |