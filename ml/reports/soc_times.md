# MTTD (tự sinh bởi soc_times.py)

Phát hiện = cuối giờ của cửa sổ bị cảnh báo đầu tiên sau sự kiện red team đầu tiên.
Test (ngày 20-29) đã từng xem.

| tập | nguồn | mức | phát hiện | MTTD trung vị (giờ) | MTTD p90 (giờ) |
|---|---|---|---|---|---|
| val | alert | user_day | 72/134 | 0.53 | 0.97 |
| val | alert | account | 61/97 | 0.54 | 17.23 |
| val | priority | user_day | 70/134 | 0.53 | 0.97 |
| val | priority | account | 55/97 | 0.5 | 0.96 |
| test | alert | user_day | 10/34 | 0.85 | 3.83 |
| test | alert | account | 9/26 | 1.6 | 24.61 |
| test | priority | user_day | 9/34 | 0.78 | 5.15 |
| test | priority | account | 7/26 | 0.92 | 19.3 |