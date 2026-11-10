# Bootstrap chênh lệch PR-AUC (tự sinh bởi bootstrap_compare.py)

| tập | so sánh | PR-AUC A | PR-AUC B | chênh | CI 2,5% | CI 97,5% | phân biệt được |
|---|---|---|---|---|---|---|---|
| val | Bản mới vs Bản trước | 0.2106 | 0.1064 | 0.1042 | 0.0656 | 0.156 | True |
| val | Bản mới vs n_events | 0.2106 | 0.0117 | 0.1989 | 0.127 | 0.2905 | True |
| val | IF vs ECOD | 0.2604 | 0.1636 | 0.0968 | 0.0527 | 0.134 | True |
| val | Bản mới vs Thống kê | 0.2106 | 0.1047 | 0.1059 | 0.0638 | 0.1573 | True |
| test | Bản mới vs Bản trước | 0.0117 | 0.0039 | 0.0078 | 0.0034 | 0.0143 | True |
| test | Bản mới vs n_events | 0.0117 | 0.0132 | -0.0015 | -0.0197 | 0.014 | False |
| test | IF vs ECOD | 0.0112 | 0.0133 | -0.0021 | -0.0204 | 0.0055 | False |
| test | Bản mới vs Thống kê | 0.0117 | 0.0037 | 0.008 | -0.016 | 0.0163 | False |