# Điểm rủi ro luật + ML

Cộng cảnh báo của 24 luật phát hiện (`platform/rules`) và điểm của các mô hình ML đã đóng băng thành một điểm rủi ro
theo thực thể, rồi lập hàng đợi incident mỗi ngày.

```
R(thực thể, ngày) = R(ngày trước) × decay + Σ điểm luật + điểm ML
điểm luật = trọng số mức (low 10, medium 20, high 40, critical 80) × hệ số độ ồn × hệ số luật
hệ số độ ồn = clip(sqrt(1 / max(cảnh báo/ngày ở train, 1/16)), 0.2, 4)
điểm ML   = trọng số ML × (score − ngưỡng) / (1 − ngưỡng), khi score ≥ ngưỡng
```

- Gộp cảnh báo lặp: cùng luật, cùng thực thể, cùng ngày chỉ tính điểm một lần; số lần ghi ở `rule_alerts`.
- Điểm ML: LANL tài khoản từ `lanl_userday_v2.py`, LANL máy nguồn từ `lanl_pivot.py`, CERT từ V3 AE (`cert_ml_scores.py`
  gọi lại đúng các hàm của `cert_eval2.py`, không sửa file đóng băng).
- Hàng đợi: LANL 25 tài khoản + 5 máy nguồn/ngày; CERT 5 nhân viên/ngày.
- decay, trọng số ML, ngưỡng ML và hệ số luật chọn trên validation, riêng cho từng cách so sánh
  (chỉ luật / chỉ ML / luật + ML / luật + ML bỏ hệ số độ ồn). Nhãn chỉ dùng để đo.

Mỗi incident trong `soc-incidents` có thực thể, ngày, điểm và thứ hạng, danh sách luật đóng góp, điểm ML và `alert_ids`
trỏ tới các cảnh báo tương ứng trong `soc-alerts`.

## Chạy

```powershell
$py = "..\..\ml\.venv\Scripts\python.exe"
& $py cert_ml_scores.py     # một lần, khoảng 10 phút -> ml/data/processed/risk_cert_ml.parquet
& $py -m unittest test_risk
& $py risk.py [--push]      # -> ml/reports/risk_v3.md; --push ghi incident vào soc-incidents (tài khoản soc_pipeline)
```
