# Đo AI Agent (tự sinh bởi eval_agent.py)

59 lượt, lỗi 0. Model: `stali/claude-opus-5-5-medium`. Tập alert chọn ngẫu nhiên có seed, Agent không thấy nhãn.

## Độ khớp với nhãn red team theo cửa sổ
| tập | cách | n | dương thật | báo | đúng | accuracy | precision | recall | F1 |
|---|---|---|---|---|---|---|---|---|---|
| val | Agent: nghi tấn công | 30 | 15 | 9 | 9 | 0.8 | 1.0 | 0.6 | 0.75 |
| val | Agent: nghi hoặc chưa đủ căn cứ | 30 | 15 | 16 | 13 | 0.833 | 0.812 | 0.867 | 0.839 |
| val | Luật: critical | 30 | 15 | 12 | 9 | 0.7 | 0.75 | 0.6 | 0.667 |
| val | Luật: 1+ cặp máy mới NTLM | 30 | 15 | 18 | 15 | 0.9 | 0.833 | 1.0 | 0.909 |
| test | Agent: nghi tấn công | 14 | 4 | 1 | 1 | 0.786 | 1.0 | 0.25 | 0.4 |
| test | Agent: nghi hoặc chưa đủ căn cứ | 14 | 4 | 2 | 1 | 0.714 | 0.5 | 0.25 | 0.333 |
| test | Luật: critical | 14 | 4 | 2 | 1 | 0.714 | 0.5 | 0.25 | 0.333 |
| test | Luật: 1+ cặp máy mới NTLM | 14 | 4 | 5 | 4 | 0.929 | 0.8 | 1.0 | 0.889 |

## Phân bố kết luận
| split | tp | verdict | n |
|---|---|---|---|
| test | False | Chưa đủ căn cứ | 1 |
| test | False | Nhiều khả năng báo nhầm | 9 |
| test | True | Nghi tấn công | 1 |
| test | True | Nhiều khả năng báo nhầm | 3 |
| val | False | Chưa đủ căn cứ | 3 |
| val | False | Nhiều khả năng báo nhầm | 12 |
| val | True | Chưa đủ căn cứ | 4 |
| val | True | Nghi tấn công | 9 |
| val | True | Nhiều khả năng báo nhầm | 2 |

## Chỉ đúng máy và khớp theo bằng chứng
| nhóm | n | nhắc đúng cặp máy red | nhắc ít nhất 1 máy red | kết luận nghi tấn công |
|---|---|---|---|---|
| Mọi alert khớp nhãn | 19 | 19 | 19 | 10 |
| Alert kêu vì chính dòng red team | 4 | 4 | 4 | 1 |

## Độ bám dữ liệu (ước lượng tự động)
Máy được nhắc có trong dữ liệu đã đọc: 447/447. Con số được nhắc có trong dữ liệu: 1194/1220. Con số tự tính lại (tỉ lệ, cộng dồn) có thể bị tính là không khớp.

## Độ ổn định (4 lần chạy mỗi alert)
| user | tập | khớp nhãn | các kết luận | giữ nguyên | độ tin cậy |
|---|---|---|---|---|---|
| U66@DOM1 | test | True | Nhiều khả năng báo nhầm / Nhiều khả năng báo nhầm / Nhiều khả năng báo nhầm / Nhiều khả năng báo nhầm | True | 0.75 / 0.75 / 0.75 / 0.8 |
| U3635@DOM1 | val | False | Nhiều khả năng báo nhầm / Nhiều khả năng báo nhầm / Nhiều khả năng báo nhầm / Nhiều khả năng báo nhầm | True | 0.62 / 0.68 / 0.65 / 0.65 |
| U737@DOM1 | val | True | Nghi tấn công / Nghi tấn công / Nghi tấn công / Nghi tấn công | True | 0.6 / 0.6 / 0.6 / 0.6 |
| U1521@DOM1 | val | False | Chưa đủ căn cứ / Chưa đủ căn cứ / Chưa đủ căn cứ / Chưa đủ căn cứ | True | 0.55 / 0.55 / 0.55 / 0.55 |
| U4448@DOM1 | val | True | Chưa đủ căn cứ / Nhiều khả năng báo nhầm / Nhiều khả năng báo nhầm / Nhiều khả năng báo nhầm | False | 0.55 / 0.6 / 0.65 / 0.7 |

## Chi phí và kiểm chứng rò rỉ
Trung bình 17,127 token, 19.4 giây, 2.0 vòng, 6.1 truy vấn ES mỗi alert.
Số lượt có truy vấn log vượt quá hết giờ alert: 0/59 (lớp AuditedES chặn truy vấn vi phạm và không cho đọc trường redteam).