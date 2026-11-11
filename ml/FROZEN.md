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


## 4. Bổ sung: giao thức test sạch 2 (thêm lúc 2026-11-11 23:12 +0700, trước khi chạy mô hình trên dữ liệu đã chèn)

Mục này thay cho mục 3 ở trên. Nội dung dưới đây chép nguyên văn từ `E:\SOC-UEBA\data_attack\giao_thuc_chen.md` (do người làm đồ án tự soạn và tự tạo dữ liệu).

**Thay đổi cấu hình, không đổi logic:** chạy trên ngày 30–57 cần trỏ đường dẫn dữ liệu sang thư mục mới (`lanl_full_daily_57` cho bản gốc, `lanl_full_daily_57_inject` cho bản đã chèn; `full_user_src_day` tương ứng). Mô hình, tham số, ngưỡng, ngân sách giữ nguyên như mục 1.

Mã băm SHA-256 của các file đầu vào:

```
eb0777b5a2e3bd95b8e8ad63980f32cc43276252b83aecebe3f58226834b7821  giao_thuc_chen.md
f55d0375154cb2d06c48ee0001abe851ae708a66648540654d5e7356a53ca6f3  mau_tan_cong.csv
33ba3df963ff58770d341f8dbf5127289d417a58e7a1a17dac9720db2f2aa86d  chen_lanl.py
766b768af5ecae26fe02292addef0680915908599043142dd4089b5c66a8bfea  inject/inject_auth.txt
08eec05d64bb3fff6a8c2d93e5940494e09ac49285b21ec44c7de0e9d75d381a  inject/inject_plan.csv
ea1ec8368e7bbdaa3dd702b7142f9615a4f6d6c91657d8f098c21b6c1fd45de9  inject/inject_labels.csv
```

---

### Giao thức test sạch: chèn log công cụ tấn công thật (OTRF) vào LANL

Phần này được ghi vào `ml/FROZEN.md` và đóng dấu thời gian **trước khi** chạy mô hình trên dữ liệu đã chèn.

#### 1. Dữ liệu tấn công

- Nguồn: OTRF Security-Datasets, 9 mẫu tải về. 2 mẫu (`empire_psremoting_stager`, `empire_smbexec_dcerpc_smb_svcctl`) bị phần mềm diệt virus xoá nên không dùng. Còn 7 mẫu.
- Chỉ lấy event đăng nhập: 4624, 4625, 4768, 4769, 4771, 4776 (`loc_otrf.py`). Bỏ 4648 vì LANL không có loại bản ghi tương ứng.
- Bỏ đăng nhập nền của lab: tài khoản máy (`$`), SYSTEM, ANONYMOUS LOGON, LOCAL/NETWORK SERVICE, DWM-*, UMFD-*.
- Đổi sang trường LANL và thay tên lab bằng vai trò (`otrf_mau.py` → `mau_tan_cong.csv`, 69 dòng):

| Mẫu | Kỹ thuật | Dòng | Nội dung trong log xác thực |
|---|---|---|---|
| psremoting_covenant | T1021.006 PowerShell Remoting | 7 | 1 TGT, 1 TGS, 5 đăng nhập Network Kerberos vào 1 máy |
| wmi_covenant | T1047 WMI | 5 | 5 đăng nhập Network Kerberos vào 1 máy |
| wmi_empire | T1047 WMI | 6 | 2 TGS, 4 đăng nhập Network Kerberos vào 1 máy |
| psexec | T1021.002 PsExec | 2 | 1 TGS, 1 đăng nhập Network Kerberos vào 1 máy |
| overpass_the_hash | T1550.002 | 1 | 1 đăng nhập NewCredentials tại chỗ |
| pass_the_ticket | T1550.003 | 1 | 1 yêu cầu TGT |
| purplesharp_ad | Spray + Kerberoast + lateral | 47 | 7 tài khoản thử mật khẩu thất bại (NTLM), 14 TGS, đăng nhập vào DC và 2 máy |

Giả định khi chuyển đổi (ghi rõ trong báo cáo):
- Đăng nhập Network có IP trống trong lab được coi là từ máy kẻ tấn công đứng (WORKSTATION5; với overpass-the-hash và pass-the-ticket là WORKSTATION6).
- TGT/TGS và xác thực NTLM (4776) có máy đích là DC.

#### 2. Cách chèn (`chen_lanl.py`, SEED = 2026)

- Mỗi mẫu chèn **20 lần**, mỗi lần một nạn nhân khác nhau: tổng 140 lần chèn, 1.380 dòng.
- Ngày: chọn ngẫu nhiên đều trong ngày 30–57. Giờ bắt đầu: ngẫu nhiên trong 8–17 giờ của ngày đó. Giữ nguyên khoảng thời gian giữa các dòng như trong mẫu.
- Nạn nhân: tài khoản người (U…) có hoạt động trong ngày chèn và có đăng nhập từ xa trong 7 ngày trước. Mỗi tài khoản chỉ làm nạn nhân một lần.
- Máy kẻ tấn công đứng: máy nguồn dùng nhiều nhất của nạn nhân trong 7 ngày trước.
- Máy đích: chọn ngẫu nhiên đều trong các máy từng là đích đăng nhập từ xa của bất kỳ ai trong 7 ngày trước (trừ DC và máy của nạn nhân). Không cố ý chọn máy lạ hay máy quen.
- DC: máy đích phổ biến nhất của TGT/TGS.
- Tài khoản bị thử mật khẩu (purplesharp): chọn ngẫu nhiên trong các tài khoản người hoạt động cùng ngày.
- Đầu ra: `inject_auth.txt` (định dạng auth.txt của LANL), `inject_labels.csv`, `inject_plan.csv`. Dữ liệu gốc không bị ghi đè.

#### 3. Chạy mô hình

- Dùng đúng mô hình, ngưỡng, ngân sách đã đóng băng; không train lại, không chỉnh tham số.
- Trộn `inject_auth.txt` vào log ngày 30–57 (sắp theo thời gian), chạy lại toàn bộ pipeline đã khoá: feature user-ngày, độ hiếm, cách ly, máy bàn đạp, điểm rủi ro, incident; và mô hình theo giờ.
- Chạy **đúng một lần**.

#### 4. Chỉ số và cách tính "bắt được"

- **Chính:** một lần chèn được tính là bắt được khi nạn nhân nằm trong 25 user incident của ngày chèn, **hoặc** máy kẻ tấn công đứng nằm trong 5 máy bàn đạp của ngày đó, **và** điều này không xảy ra khi chạy trên dữ liệu chưa chèn (để không tính nhầm user vốn đã bị cảnh báo).
- **Phụ:** nạn nhân có alert theo giờ (ngưỡng đã khoá) trong giờ chèn; với purplesharp, thêm số tài khoản bị thử mật khẩu xuất hiện trong incident.
- Báo cáo cho **từng mẫu**: số bắt được / 20, kèm khoảng tin cậy Wilson 95%. Báo cáo đủ 7 mẫu, kể cả mẫu bắt kém.
- Lượng việc: incident vẫn cố định 25 user + 5 máy mỗi ngày; báo thêm số incident thật bị đẩy ra khỏi danh sách do chèn.

#### 5. Dự đoán ghi trước khi chạy

| Mẫu | Dự đoán | Lý do |
|---|---|---|
| purplesharp_ad | Bắt được phần lớn | Nhiều thất bại NTLM trên nhiều tài khoản, nhiều TGS, đăng nhập nhiều máy |
| psremoting_covenant, wmi_covenant, wmi_empire | Bắt được một phần | Vài đăng nhập Kerberos vào một máy; phụ thuộc máy đích có lạ với nạn nhân không |
| psexec | Phần lớn bỏ sót | Chỉ 1 đăng nhập và 1 TGS |
| overpass_the_hash | Bỏ sót | Chỉ có 1 đăng nhập tại chỗ, không có dấu vết từ xa |
| pass_the_ticket | Bỏ sót | Chỉ có 1 yêu cầu TGT |

Ghi chú: mọi đăng nhập thành công trong các mẫu đều là Kerberos, nên tín hiệu "cặp máy mới đăng nhập NTLM thành công" sẽ không kích hoạt. Đây là một phần của kết quả cần báo cáo.

#### 6. Hạn chế

- Dấu vết lấy từ một lab nhỏ (vài máy); chỉ giữ phần đăng nhập.
- Ánh xạ máy và user là do người làm đồ án tự thiết kế, dù chốt trước và ngẫu nhiên.
- Mỗi mẫu chỉ là một lần chạy công cụ; kẻ tấn công thật thường có nhiều bước hơn.
