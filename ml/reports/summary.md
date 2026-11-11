# Tổng hợp chỉ số (tự sinh bởi summary.py)

Alert = điểm ML >= 0.995, hoặc >= 0.99 kèm cặp máy mới dùng NTLM thành công. Hàng đợi Priority = điểm >= 0.99 kèm cặp máy đó, gộp theo user-ngày.
Mẫu chỉ gồm toàn bộ user red team và 5% user thường, nên precision lạc quan hơn thực tế.

## Mẫu số cố định
| tập | cửa sổ | cửa sổ red | tỉ lệ cơ sở | user-ngày red | user red |
|---|---|---|---|---|---|
| Validation (ngày 8-19) | 121,526 | 219 | 0.180% | 134 | 97 |
| Test (ngày 20-29, đã từng xem) | 110,581 | 39 | 0.035% | 34 | 26 |

## Model (điểm bất thường, trước ngưỡng)
| tập | PR-AUC | lift | ROC-AUC (tham khảo) | PR-AUC mức user | PR-AUC chỉ n_events |
|---|---|---|---|---|---|
| Validation (ngày 8-19) | 0.2106 | 117x | 0.9862 | 0.5303 | 0.0117 |
| Test (ngày 20-29, đã từng xem) | 0.0117 | 33x | 0.9763 | 0.1879 | 0.0132 |

Bootstrap theo user: trên test, chênh lệch với n_events không phân biệt được (xem bootstrap.md).

## Alert
| tập | alert | đúng | precision | recall cửa sổ | F1 | FPR |
|---|---|---|---|---|---|---|
| Validation (ngày 8-19) | 471 | 109 | 23.1% | 109/219 (49.8%) | 0.316 | 0.298% |
| Test (ngày 20-29, đã từng xem) | 325 | 7 | 2.2% | 7/39 (17.9%) | 0.038 | 0.288% |

## Hàng đợi Priority
| tập | mục/ngày | mục | mục có red | precision | recall user-ngày |
|---|---|---|---|---|---|
| Validation (ngày 8-19) | 14.3 | 172 | 69 | 40.1% | 69/134 (51.5%) |
| Test (ngày 20-29, đã từng xem) | 9.9 | 99 | 7 | 7.1% | 7/34 (20.6%) |

### Cùng lượng việc với ngưỡng cũ
| tập | số mục | ngưỡng cũ 0.995: mục có red | ngưỡng 0.99, cắt cùng số mục: mục có red |
|---|---|---|---|
| Validation (ngày 8-19) | 110 | 53 | 54 |
| Test (ngày 20-29, đã từng xem) | 44 | 4 | 4 |

Ngưỡng 0.99 tăng recall bằng cách tăng lượng việc; ở cùng lượng việc thì không bắt thêm được.

## Mức user-ngày và tài khoản
| tập | user-ngày (red) | PR-AUC user-ngày | ROC-AUC user-ngày | alert: user-ngày/ngày | alert: tài khoản bắt | Priority: mục/ngày | Priority: tài khoản bắt | top 10/ngày: tài khoản bắt | top 25/ngày: tài khoản bắt |
|---|---|---|---|---|---|---|---|---|---|
| Validation (ngày 8-19) | 9,724 (134) | 0.3054 | 0.9449 | 25.9 | 58/97 | 14.3 | 56/97 | 21/97 | 40/97 |
| Test (ngày 20-29, đã từng xem) | 9,135 (34) | 0.0348 | 0.9186 | 25.5 | 8/26 | 9.9 | 5/26 | 2/26 | 6/26 |

Điểm user-ngày = điểm cao nhất trong ngày. Tài khoản bắt được = có ít nhất một user-ngày red team được đưa ra.

## Lượng việc khi vận hành (không có nhãn red team)
| giai đoạn | alert/ngày | mục Priority/ngày |
|---|---|---|
| Ngày 30-44 | 32.8 | 8.5 |
| Ngày 45-57 | 28.2 | 8.6 |

## Nguồn chi tiết
- metrics.md: so sánh các phương pháp, ablation
- robustness.md: top-K, baseline, hồ sơ cửa sổ red team, phép thử bỏ dòng red team
- bootstrap.md: khoảng tin cậy 95%
- pair_signal.md: chọn ngưỡng 0.99
- noise.md: giảm noise ngày 30-57
- agent_eval.md, evidence_eval.json: đo Agent và bước Bằng chứng (trên bộ 256 alert trước khi thêm ngưỡng 0.99)