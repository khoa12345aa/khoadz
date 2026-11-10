# Kết quả đánh giá (tự sinh bởi evaluate.py)

Train < ngày 8, val < ngày 20, test còn lại. Ngưỡng = percentile 0.995 điểm train.

## Mức cửa sổ user × giờ
| method | roc_auc | pr_auc | precision | recall | f1 | n_alerts | best_f1 |
|---|---|---|---|---|---|---|---|
| Z-score (user) | 0.7865 | 0.0031 | 0.0034 | 0.0769 | 0.0064 | 893 | 0.0339 |
| IQR (user) | 0.8599 | 0.0031 | 0.0049 | 0.0769 | 0.0092 | 614 | 0.0323 |
| Peer group z | 0.8195 | 0.0036 | 0.0042 | 0.0513 | 0.0078 | 473 | 0.0328 |
| Thống kê tổng hợp | 0.8223 | 0.0037 | 0.0059 | 0.0769 | 0.0109 | 511 | 0.0339 |
| Rule-only | 0.5224 | 0.0006 | 0.0028 | 0.0513 | 0.0053 | 720 | 0.0097 |
| Isolation Forest | 0.9818 | 0.0112 | 0.0079 | 0.0513 | 0.0137 | 252 | 0.0269 |
| Autoencoder | 0.9269 | 0.0038 | 0.0028 | 0.0769 | 0.0054 | 1066 | 0.012 |
| ECOD | 0.96 | 0.0133 | 0.0156 | 0.1282 | 0.0278 | 321 | 0.0635 |
| Kết hợp (ECOD + IF) | 0.9763 | 0.0117 | 0.0156 | 0.1026 | 0.0271 | 256 | 0.0353 |
| Random Forest (có giám sát) | 0.8674 | 0.0556 | 0.0 | 0.0 | 0.0 | 0 | 0.1356 |

## Mức user
| method | roc_auc | pr_auc |
|---|---|---|
| Z-score (user) | 0.8112 | 0.0959 |
| IQR (user) | 0.8163 | 0.0879 |
| Peer group z | 0.8219 | 0.0977 |
| Thống kê tổng hợp | 0.8173 | 0.1032 |
| Rule-only | 0.6894 | 0.0336 |
| Isolation Forest | 0.8983 | 0.1373 |
| Autoencoder | 0.8915 | 0.0697 |
| ECOD | 0.9024 | 0.1842 |
| Kết hợp (ECOD + IF) | 0.9114 | 0.1879 |

## Ablation
| bỏ nhóm | roc_auc | pr_auc | delta_pr_auc |
|---|---|---|---|
| (đầy đủ) | 0.9818 | 0.0112 | 0.0 |
| hosts | 0.9791 | 0.0107 | -0.0005 |
| auth_type | 0.981 | 0.0103 | -0.0009 |
| logon_type | 0.9815 | 0.0107 | -0.0005 |
| deviation | 0.9824 | 0.0118 | 0.0006 |
| rarity | 0.9132 | 0.0065 | -0.0047 |