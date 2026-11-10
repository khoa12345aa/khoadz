# Kết quả đánh giá (tự sinh bởi evaluate.py)

Train < ngày 8, val < ngày 12, test còn lại. Ngưỡng = percentile 0.995 điểm train.

## Mức cửa sổ user × giờ
| method | roc_auc | pr_auc | precision | recall | f1 | n_alerts | best_f1 |
|---|---|---|---|---|---|---|---|
| Z-score (user) | 0.879 | 0.0177 | 0.0253 | 0.2057 | 0.045 | 1424 | 0.0757 |
| IQR (user) | 0.9137 | 0.0155 | 0.0273 | 0.1486 | 0.0461 | 954 | 0.0636 |
| Peer group z | 0.8919 | 0.0178 | 0.0319 | 0.1257 | 0.0509 | 689 | 0.0662 |
| Thống kê tổng hợp | 0.8968 | 0.0215 | 0.0365 | 0.16 | 0.0594 | 767 | 0.0861 |
| Rule-only | 0.762 | 0.0045 | 0.0063 | 0.6114 | 0.0126 | 16872 | 0.0206 |
| Isolation Forest | 0.8549 | 0.0292 | 0.0281 | 0.0914 | 0.043 | 569 | 0.0865 |
| Autoencoder | 0.8163 | 0.0078 | 0.0115 | 0.0686 | 0.0197 | 1046 | 0.0301 |
| LOF | 0.7468 | 0.0024 | 0.0 | 0.0 | 0.0 | 1093 | 0.0069 |
| Kết hợp (rule+thống kê+ML) | 0.9043 | 0.0377 | 0.0556 | 0.2114 | 0.088 | 666 | 0.1136 |
| Random Forest (có giám sát) | 0.7182 | 0.016 | 0.0 | 0.0 | 0.0 | 0 | 0.0606 |

## Mức user
| method | roc_auc | pr_auc |
|---|---|---|
| Z-score (user) | 0.8138 | 0.2548 |
| IQR (user) | 0.821 | 0.2446 |
| Peer group z | 0.8285 | 0.2779 |
| Thống kê tổng hợp | 0.8192 | 0.2815 |
| Rule-only | 0.801 | 0.1617 |
| Isolation Forest | 0.6735 | 0.1054 |
| Autoencoder | 0.8506 | 0.1587 |
| LOF | 0.6391 | 0.0525 |
| Kết hợp (rule+thống kê+ML) | 0.8443 | 0.3058 |

## Ablation
| bỏ nhóm | roc_auc | pr_auc | delta_pr_auc |
|---|---|---|---|
| (đầy đủ) | 0.8549 | 0.0292 | 0.0 |
| volume | 0.8451 | 0.0215 | -0.0077 |
| hosts | 0.7522 | 0.0034 | -0.0258 |
| auth_type | 0.8372 | 0.0365 | 0.0073 |
| logon_type | 0.8641 | 0.0238 | -0.0054 |
| orientation | 0.8531 | 0.0371 | 0.0079 |
| time | 0.854 | 0.0333 | 0.0041 |
| bot_like | 0.8477 | 0.0169 | -0.0123 |