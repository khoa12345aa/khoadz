# Chẩn đoán theo cặp máy (tự sinh bởi edge_diag.py)

Chỉ validation (ngày 8-19). Không train, không nhìn test.

Cạnh: 421,311, cạnh red: 483, cửa sổ: 121,526, cửa sổ red: 219.

## 1. Từng feature theo cạnh
| feature | trung vị cạnh red | trung vị cạnh thường | ROC-AUC theo cạnh | PR-AUC theo cạnh |
|---|---|---|---|---|
| new_pair | 1.0 | 0.0 | 0.89 | 0.0282 |
| new_dst_user | 1.0 | 0.0 | 0.779 | 0.0637 |
| ntlm_ok | 1.0 | 0.0 | 0.981 | 0.0286 |
| dst_pop (thấp = lạ) | 0.0 | -472.0 | 0.945 | 0.0173 |
| src_pop (thấp = lạ) | -2.0 | -1.0 | 0.275 | 0.0008 |
| src_new24 (cao = lạ) | 1.0 | 0.0 | 0.83 | 0.0122 |
| dst_pop toàn bộ LANL (thấp = lạ) | -5.0 | -9539.0 | 0.947 | 0.0363 |

## 2. Điểm của giờ = cạnh lạ nhất
| cách | PR-AUC cửa sổ | ROC-AUC |
|---|---|---|
| Mô hình hiện tại | 0.2106 | 0.9862 |
| Chỉ n_events | 0.0117 | 0.7815 |
| Điểm cạnh | 0.3298 | 0.9894 |
| Điểm cạnh, không src_new24 | 0.2602 | 0.9913 |
| Mô hình + điểm cạnh | 0.3402 | 0.9922 |
| Mô hình + điểm cạnh, không src_new24 | 0.2966 | 0.9924 |

## 3. Máy nguồn của cạnh red
| máy nguồn | cạnh red |
|---|---|
| C17693 | 476 |
| C22409 | 4 |
| C19932 | 3 |