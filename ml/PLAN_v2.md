# Giao thức phiên bản 2 (v2): ghi trước khi phát triển

Ngày lập: 15/11/2026. File này được viết **trước khi** phát triển mô hình v2 và trước khi mở bất kỳ dữ liệu test sạch v2 nào.
Mô hình v1 (FROZEN.md) và kết quả hai test sạch v1 giữ nguyên, không sửa, không chạy lại.

## 0. Lý do

Test sạch v1 cho thấy: mô hình insider đạt trên CERT r5.2 nhưng bỏ sót KB4 (0/29) và yếu ở KB2 (3/26); mô hình di chuyển
ngang bắt 0/140 lần chèn OTRF. Phân tích sau test (báo cáo mục 3.3.4.c) chỉ ra: điểm có tăng nhưng dưới ngưỡng sàn 0,99;
mô hình chỉ so với cả mạng, không so với chính người dùng; thiếu đặc trưng Kerberos; thất bại tính theo tài khoản nên
password spraying bị rải mỏng. v2 nhắm vào các nguyên nhân này.

## 1. Phân chia dữ liệu

| Vai trò | LANL (di chuyển ngang) | CERT (insider) |
|---|---|---|
| Phát triển (được xem, được chỉnh) | LANL ngày 0–29 kèm red team; 7 mẫu OTRF đã dùng ở v1, chèn lại vào **ngày 8–29** với nạn nhân mới | r4.2, r5.2 (kể cả đáp án) |
| Test sạch v2 (niêm phong) | EVTX-ATTACK-SAMPLES (commit 4ceed2f) và 2 mẫu OTRF chưa mở, chèn vào ngày 30–57 | r6.2 |

Mã băm dữ liệu niêm phong (`E:\SOC-UEBA\data_attack\sealed_v2\SEALED.sha256`):

```
ea8bf4cd30f673907f2ad0ca2ccff501bac55fd28573ee77c0940d9b85396da5  EVTX-ATTACK-SAMPLES-4ceed2f.zip
214355730c8cf903f4423c96aa7459fed7b74258e2a6766b794ba316e9d3a46e  empire_psremoting_stager.zip
c0fc435c9ce0ecdc7cd57b4055977b949ac6b1cae9d7f4ce7aa0f0e5eae7d7f1  empire_smbexec_dcerpc_smb_svcctl.zip
```
r6.2.tar.bz2: đối chiếu với `CHECKSUMS-sha256.txt` chính thức của CMU/KiltHub sau khi tải xong, ghi bổ sung vào đây.

**Quy tắc trong lúc phát triển:**
- Không giải nén, không mở nội dung các file niêm phong. Đã xem: chỉ tên thư mục cấp 1 và số file `.evtx` mỗi thư mục.
- Không mở `answers/r6.2-*`. Với dữ liệu r6.2 chỉ được kiểm tra định dạng (tên cột, khoảng ngày) để viết phần đọc dữ liệu.
- Bộ chuyển EVTX → định dạng LANL được viết và thử trên các file EVTX **ngoài** hai thư mục test
  (ví dụ Execution, Persistence, Privilege Escalation), rồi khoá cùng mô hình.

## 2. Hướng cải tiến dự kiến (chi tiết chốt ở FROZEN_v2.md)

LANL:
1. Đặc trưng lệch so với chính người dùng (so với trung vị 30 ngày trước của chính user).
2. Cộng điểm rủi ro liên tục thay cho ngưỡng sàn cứng 0,99.
3. Thất bại xác thực gom theo máy nguồn (số tài khoản khác nhau thất bại từ một máy).
4. Kênh luật (spraying, đăng nhập tới nhiều máy mới trong 1 giờ), **nằm trong** ngân sách 25 user + 5 máy, không cộng thêm.
5. Đặc trưng Kerberos: cặp máy mới đăng nhập Network thành công với mọi kiểu xác thực, TGS tới máy chưa từng truy cập.

CERT:
6. KB4: truy cập file và đăng nhập trên máy không phải máy của mình, kết hợp email ra ngoài.
7. KB2: xu hướng dài hạn (30–60 ngày), cộng dồn độ lệch (CUSUM) theo user.

Ngân sách hàng đợi giữ nguyên như v1: 25 user + 5 máy mỗi ngày (LANL), xem 2 và 5 user-ngày mỗi ngày (CERT).

## 3. Test sạch v2 LANL

**Chọn mẫu (quy tắc cố định, áp dụng tự động):** mọi file `.evtx` trong thư mục `Lateral Movement/` và `Credential Access/`
của EVTX-ATTACK-SAMPLES, cộng 2 mẫu OTRF niêm phong. Một file là một mẫu. Mẫu được giữ nếu sau bộ lọc của v1
(event 4624, 4625, 4768, 4769, 4771, 4776; bỏ tài khoản máy `$`, SYSTEM, ANONYMOUS LOGON, LOCAL/NETWORK SERVICE, DWM-*,
UMFD-*) còn ít nhất 1 sự kiện của tài khoản người. Mẫu bị loại vẫn được liệt kê kèm lý do.

**Cách chèn:** như giao thức chèn v1 (`giao_thuc_chen.md` mục 2: nạn nhân có đăng nhập từ xa 7 ngày trước, máy kẻ tấn công
là máy quen nhất của nạn nhân, máy đích ngẫu nhiên trong các đích từ xa 7 ngày trước), với các khác biệt:
- Mỗi mẫu chèn **10 lần**, ngày 30–57, SEED = 2027.
- Chia thành nhiều lượt chạy sao cho mỗi lượt có tối đa 5 lần chèn mỗi ngày (như mật độ v1); mỗi lượt là một lần chạy pipeline riêng.

**Chạy:** cả mô hình v1 (đã khoá, không đổi) và v2 trên cùng dữ liệu chèn, mỗi mô hình đúng một lần.

**Chỉ số chính:** lần chèn bắt được = nạn nhân vào 25 user incident của ngày chèn, hoặc máy kẻ tấn công vào 5 máy của ngày đó,
và điều này không xảy ra trên dữ liệu chưa chèn. Báo cáo theo từng mẫu và tổng, Wilson 95%.

**Chỉ số phụ (bắt buộc tính):** alert theo giờ của tầng 2 trong giờ chèn; số tài khoản bị thử mật khẩu vào incident;
số incident thật bị đẩy ra.

**Tiêu chí đạt v2 LANL (cả hai):**
- (a) v2 bắt nhiều hơn v1 trên cùng các lần chèn, kiểm định McNemar chính xác (cặp bất đồng) p < 0,05.
- (b) Không đánh đổi red team LANL: v2 bắt ≥ 90/97 tài khoản red team ở validation (v1: 94/97). Báo cáo thêm tập test đã xem (v1: 12/26).

## 4. Test sạch v2 CERT r6.2

- Mốc thời gian như v1: fit trước 2010-09-01, test từ 2010-09-01 (nếu khoảng ngày r6.2 khác, ghi bổ sung trước khi chấm).
- Chỉ được sửa phần đọc dữ liệu cho khớp định dạng r6.2, giữ ý nghĩa đặc trưng; ghi lại trong script test.
- Chạy cả v1 và v2, mỗi mô hình đúng một lần.
- Chỉ số: như test sạch 1 v1 (PR-AUC, ROC-AUC, lift, alert/ngày, bắt ở ngưỡng, xem 2 và 5 user-ngày/ngày, theo từng kịch bản kể cả KB5).
- **Tiêu chí đạt v2 CERT (cả hai):**
  - (a) Bootstrap CI 95% (theo user) của chênh PR-AUC (v2 − baseline đếm hoạt động) > 0.
  - (b) Bootstrap CI 95% (theo user) của chênh PR-AUC (v2 − v1) > 0.

## 5. Trình tự

1. Phát triển v2 trên dữ liệu phát triển (mục 1).
2. Viết `FROZEN_v2.md`: mô hình, tham số, bộ chuyển EVTX, mã băm code; đóng dấu thời gian FreeTSA.
3. Mở dữ liệu niêm phong: chuyển EVTX, áp quy tắc chọn mẫu, sinh kế hoạch chèn; ghi danh sách mẫu, dự đoán cho từng mẫu
   và mã băm dữ liệu chèn vào FROZEN_v2.md; đóng dấu thời gian lần hai.
4. Chạy mỗi test sạch đúng một lần. Báo cáo đủ, kể cả kết quả âm.
