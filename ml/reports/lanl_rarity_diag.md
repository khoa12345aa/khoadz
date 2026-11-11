# Chẩn đoán độ hiếm LANL (tự sinh bởi lanl_rarity_diag.py)

Chỉ đọc, không dùng để chọn. Test đã xem nhiều lần.

## Từng feature một mình (user-ngày, toàn bộ dữ liệu, không cách ly)
| tập | feature | cách đo | PR-AUC | ROC-AUC |
|---|---|---|---|---|
| validation | rare_src_max | tuyệt đối | 0.0078 | 0.8996 |
| validation | n_rare_src | tuyệt đối | 0.0416 | 0.8625 |
| validation | rare_src_rel | tương đối | 0.0283 | 0.919 |
| validation | rare_edge | tương đối | 0.0077 | 0.8937 |
| validation | combo | tương đối | 0.0545 | 0.9458 |
| test | rare_src_max | tuyệt đối | 0.0012 | 0.8361 |
| test | n_rare_src | tuyệt đối | 0.0014 | 0.7269 |
| test | rare_src_rel | tương đối | 0.0038 | 0.9128 |
| test | rare_edge | tương đối | 0.0022 | 0.9078 |
| test | combo | tương đối | 0.0062 | 0.9519 |

## Số đếm trước ngày của cặp (tài khoản red team, máy tấn công)
| tập | cặp | trung_vị_số_đếm | tỉ_lệ_hiếm_tuyệt_đối |
|---|---|---|---|
| test | 34 | 2.1731686388748157 | 0.382 |
| validation | 135 | 0.0 | 0.726 |