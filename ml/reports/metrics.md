# Kết quả đánh giá (tự sinh bởi evaluate.py)

Train < ngày 8, val < ngày 12, test còn lại. Ngưỡng = percentile 0.995 điểm train.

## Mức cửa sổ user × giờ
| method | roc_auc | pr_auc | precision | recall | f1 | n_alerts | best_f1 |
|---|---|---|---|---|---|---|---|
| Z-score (user) | 0.879 | 0.0177 | 0.0253 | 0.2057 | 0.045 | 1424 | 0.0757 |
| IQR (user) | 0.9137 | 0.0155 | 0.0273 | 0.1486 | 0.0461 | 954 | 0.0636 |
| Peer group z | 0.8919 | 0.0178 | 0.0319 | 0.1257 | 0.0509 | 689 | 0.0662 |
| Thống kê tổng hợp | 0.8968 | 0.0215 | 0.0365 | 0.16 | 0.0594 | 767 | 0.0861 |
| Rule-only | 0.5797 | 0.0059 | 0.0224 | 0.1657 | 0.0394 | 1297 | 0.0563 |
| Isolation Forest | 0.8935 | 0.0389 | 0.0433 | 0.16 | 0.0681 | 647 | 0.1083 |
| Autoencoder | 0.8664 | 0.0114 | 0.0157 | 0.0971 | 0.0271 | 1081 | 0.0464 |
| LOF | 0.6774 | 0.0017 | 0.0013 | 0.0286 | 0.0025 | 3883 | 0.0047 |
| Kết hợp (rule+thống kê+ML) | 0.9157 | 0.0271 | 0.0377 | 0.1429 | 0.0597 | 663 | 0.1096 |
| Random Forest (có giám sát) | 0.7682 | 0.0192 | 0.0 | 0.0 | 0.0 | 0 | 0.0866 |

## Mức user
| method | roc_auc | pr_auc |
|---|---|---|
| Z-score (user) | 0.8138 | 0.2548 |
| IQR (user) | 0.821 | 0.2446 |
| Peer group z | 0.8285 | 0.2779 |
| Thống kê tổng hợp | 0.8192 | 0.2815 |
| Rule-only | 0.7304 | 0.1251 |
| Isolation Forest | 0.8014 | 0.2369 |
| Autoencoder | 0.8655 | 0.2149 |
| LOF | 0.6623 | 0.0538 |
| Kết hợp (rule+thống kê+ML) | 0.8195 | 0.209 |

## Ablation
| bỏ nhóm | roc_auc | pr_auc | delta_pr_auc |
|---|---|---|---|
| (đầy đủ) | 0.8935 | 0.0389 | 0.0 |
| volume | 0.8981 | 0.0407 | 0.0018 |
| hosts | 0.8676 | 0.0111 | -0.0278 |
| auth_type | 0.8932 | 0.0445 | 0.0056 |
| logon_type | 0.8947 | 0.0315 | -0.0074 |
| orientation | 0.901 | 0.0402 | 0.0013 |
| time | 0.8925 | 0.039 | 0.0001 |
| bot_like | 0.9053 | 0.0387 | -0.0002 |
| deviation | 0.8516 | 0.0355 | -0.0034 |