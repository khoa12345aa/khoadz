# Đóng băng mô hình trước test sạch

Ngày đóng băng: 11/11/2026. File này được commit trước khi tải hay nhìn bất kỳ dữ liệu test sạch nào.
Sau commit này, mô hình, tham số, ngưỡng và tiêu chí dưới đây không được đổi theo kết quả test sạch.
Nếu có sửa, đó là phiên bản mới và cần một test sạch khác.

## 1. Mô hình đã khoá

### CERT (insider)
- Feature: `cert_load.py` (không dùng cột `cat_*`, tức danh mục URL chọn theo tên), cửa sổ 7/30 ngày và xu hướng cho `WIN_BASE`, độ lệch so với chính user (30 ngày trước, cắt ±10), như `cert_eval2.py` bộ V3.
- Mô hình: Autoencoder, 3 seed (42, 7, 2024), lấy trung bình sau ECDF.
- Fit (chuẩn hoá, mô hình, ECDF) trên mọi user-ngày trước 2010-09-01, sau 30 ngày lịch sử đầu tiên.
- Ngưỡng alert: phân vị 99,5% của điểm trên phần fit.

### LANL (di chuyển ngang)
- User-ngày: `lanl_userday_v2.py` biến thể B (độ hiếm tương đối, độ hiếm đường đi, fan-in, cách ly theo ngày ở ngưỡng 0,99).
  Train ngày 2–7, ngày 0–1 làm lịch sử. Mô hình fit một lần ở cuối ngày 7, không fit lại.
- Máy bàn đạp: `lanl_pivot.py`, 5 máy/ngày, danh sách = tài khoản thấy máy lạ và có NTLM thành công.
- Rủi ro → incident: `risk_incidents.py`, decay 0,5, ml_weight 20, ml_floor 0,99, không dùng rule; 25 user + 5 máy mỗi ngày.
  Biến thể theo dõi máy 7 ngày chỉ báo cáo phụ (thiết kế sau test).

## 2. Test sạch 1: CERT r5.2 (dữ liệu chưa từng dùng)

- Chạy đúng một lần với mô hình ở mục 1, cùng mốc thời gian: fit trước 2010-09-01, test từ 2010-09-01.
- Chỉ được sửa phần đọc dữ liệu cho khớp định dạng của r5.2 (tên cột, cột bổ sung), giữ nguyên ý nghĩa feature.
  Mọi chỗ sửa được ghi lại trong `cert_clean_test.py`.
- Chỉ số báo cáo: PR-AUC và ROC-AUC user-ngày, lift, alert/ngày và insider bắt ở ngưỡng, insider bắt khi xem 2 và 5
  user-ngày/ngày, theo từng kịch bản (kể cả kịch bản mới), bootstrap theo user so với baseline đếm hoạt động.
- Tiêu chí đạt: bootstrap CI 95% của chênh lệch PR-AUC (mô hình − baseline hoạt động) > 0.
  Báo cáo đủ mọi kịch bản, kể cả kịch bản bắt kém.

## 3. Test sạch 2: dấu vết công cụ tấn công công khai chèn vào LANL ngày 30–57

- Nguồn: bộ log Windows công khai ghi lại các bài giả lập tấn công (OTRF Security-Datasets, EVTX-ATTACK-SAMPLES).
  Chỉ dùng sự kiện xác thực (4624, 4625, 4648, 4768, 4769, 4776), chuyển sang dạng LANL bằng cùng logic với `ecs_to_auth.py`.
- Chọn mẫu theo kỹ thuật trước khi chạy; danh sách mẫu ghi vào `ml/reports/injection_manifest.json` trước khi chấm.
- Ánh xạ: giữ trình tự, khoảng cách thời gian, kiểu xác thực, kiểu logon, thành công/thất bại. Thay tài khoản và máy
  bằng tài khoản và máy LANL có hoạt động trong ngày đó, chọn ngẫu nhiên với seed 2026. Máy của kẻ tấn công được
  ánh xạ nhất quán trong cùng một mẫu. Mỗi mẫu chèn vào nhiều ngày khác nhau, mỗi lần một tài khoản khác.
- Chấm bằng mô hình đã khoá (không fit lại). Lịch sử và cách ly chạy tuần tự như vận hành thật.
- Chỉ số báo cáo: tỉ lệ lần chèn được đưa vào hàng đợi trong cùng ngày (user trong 25 user rủi ro cao nhất, hoặc trong
  danh sách của 5 máy bàn đạp), theo từng kỹ thuật; lượng việc mỗi ngày trước và sau khi chèn.
- Không có tiêu chí "đạt" chung, vì mục đích là đo mô hình bắt được kỹ thuật nào. Báo cáo đủ mọi kỹ thuật.
- Hạn chế ghi rõ: hành vi lấy từ công cụ thật, nhưng danh tính đã ánh xạ sang LANL.
