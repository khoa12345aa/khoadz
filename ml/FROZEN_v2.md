# Đóng băng mô hình v2 trước test sạch v2

Ngày đóng băng: 16/11/2026. Giao thức: `PLAN_v2.md` (đóng dấu FreeTSA 15/11/2026 15:11 GMT).
File này được đóng dấu thời gian **trước khi** mở dữ liệu niêm phong (EVTX-ATTACK-SAMPLES, 2 mẫu OTRF) và trước khi đọc đáp án r6.2.
Sau thời điểm này, mô hình, tham số, ngưỡng, bộ chuyển dữ liệu và tiêu chí dưới đây không được đổi theo kết quả test sạch v2.

## 1. Mô hình v2 đã khoá

### LANL (di chuyển ngang)
- Tầng user-ngày, điểm rủi ro, hàng đợi 25 user: **giữ nguyên v1** (FROZEN.md mục 1).
- Thêm **kênh spray** vào hàng đợi máy (`v2_lanl_model.py`, cấu hình `{"spray": true, "spray_k": "hour", "hq": "rr"}`):
  - Theo (máy nguồn, ngày): k = số tài khoản người khác nhau thất bại xác thực từ máy đó trong **một giờ** (giờ nhiều nhất trong ngày).
  - Điểm bất ngờ = −log P(X ≥ k), X ~ Poisson(λ), λ = trung bình suy giảm (nửa đời 7 ngày) của k ở các ngày trước của chính máy
    + tỉ lệ toàn mạng trong ngày × số tài khoản dùng máy; chỉ xét k ≥ 2. Đổi ra phân vị so với máy-ngày của train (ngày 2–7).
  - Phạm vi điều tra của máy spray = các tài khoản thất bại từ máy đó trong ngày.
  - Hàng đợi máy vẫn **5 máy/ngày**, chia xen kẽ: bàn đạp hạng 1, spray hạng 1, bàn đạp hạng 2, spray hạng 2, bàn đạp hạng 3.
- Không dùng các cải tiến tầng user đã thử (kerb, selfdev, jump, điểm mềm): không bắt thêm lần chèn phát triển nào.
- Tầng 2 (mô hình theo giờ, `models/ueba_models.joblib`, ngưỡng alert 0,995): giữ nguyên, dùng chung cho v1 và v2.

### CERT (insider)
- `v2_cert.py`, cấu hình `{"extra": true, "cusum": true, "zlong": true, "extra_cols": null}`:
  bộ V3 của v1 + 5 đặc trưng bổ sung (n_logon_owned_other, n_file_all, n_file_other_pc, n_file_owned_other, n_email_ext_attach)
  + cửa sổ 7/30 ngày và xu hướng cho chúng + CUSUM (k = 0,5) và độ lệch so với toàn bộ lịch sử cho WIN_BASE + bổ sung.
- Mô hình, seed, mốc fit (trước 2010-09-01), ngưỡng (phân vị 99,5%) như v1.
- Quy tắc chọn trên dữ liệu phát triển (r4.2 + r5.2): tổng insider bắt khi xem 5 user-ngày/ngày, hoà thì chênh PR-AUC trung bình so với v1.
  Bốn cấu hình hoà ở 83 insider; cấu hình này có chênh PR-AUC trung bình cao nhất (+0,071).
- **Ghi chú minh bạch:** các đặc trưng KB4 được thiết kế sau khi thấy KB4 bị bỏ sót ở test sạch 1 (r5.2). r6.2 có cùng loại kịch bản
  KB4 với người dùng và dữ liệu mới, nên kết quả KB4 trên r6.2 đo khả năng tổng quát của ý tưởng, không phải một kịch bản chưa biết.
  KB5 của r6.2 chưa từng xuất hiện trong quá trình phát triển.

## 2. Kết quả trên dữ liệu phát triển (đã xem, chỉ để tham khảo)

LANL, 140 lần chèn 7 mẫu OTRF cũ vào ngày 8–29 (SEED 2028):

| Mô hình | Bắt được | Red team val | Test đã xem |
|---|---|---|---|
| v1 | 0/140 | 94/97 | 12/26 |
| v2 | 15/140 (purplesharp 15/20) | 95/97 | 12/26 |

Tầng 2 trên bộ phát triển: 0/140 ở ngưỡng 0,995 (điểm giờ cao nhất trung vị của nạn nhân 0,92–0,99 với 5 mẫu từ xa).

Giới hạn dữ liệu đo được: mỗi ngày LANL có trung bình 567 user đăng nhập Network thành công vào máy chưa từng tới
(404 user tới đúng 1 máy mới), nên một bước di chuyển ngang Kerberos đơn lẻ không tách được ở tầng user-ngày.

CERT (xem 5 user-ngày/ngày): r5.2 v1 29/83 → v2 54/83 (KB4 0/29 → 29/29); r4.2 v1 29/52 → v2 29/52 (PR-AUC −0,009).

## 3. Dữ liệu test sạch v2 và quy tắc

- Như PLAN_v2.md mục 1, 3, 4. Mã băm dữ liệu niêm phong: `data_attack/sealed_v2/SEALED.sha256`, r6.2: `freeze_proof/SEALED_r62.sha256`.
- Bộ chuyển log tấn công: `v2_attack_convert.py` (quy tắc tự động, docstring). Hạn chế đã biết: khi một máy xuất hiện lúc bằng IP,
  lúc bằng tên mà không có event nào nối hai dạng, máy đó bị tách thành hai.
- Bước sau khi đóng băng: `v2_clean_lanl.py convert` → `plan` → derive từng lượt → ghi danh sách mẫu, dự đoán theo mẫu và mã băm dữ liệu
  chèn vào mục 5 của file này → đóng dấu thời gian lần hai → `score` một lần; tầng 2: `v2_hourly_secondary.py`.
  CERT: `v2_clean_cert.py` (đọc đáp án r6.2 chỉ ở bước gắn nhãn) → `score` một lần.

## 4. Dự đoán chung (ghi trước khi mở dữ liệu)

- LANL v2 chỉ bắt thêm được các mẫu có **nhiều tài khoản thất bại từ một máy trong một giờ** (password spraying). Mẫu thử mật khẩu
  một tài khoản, di chuyển ngang một bước (PsExec, WMI, WinRM, RDP...), pass-the-hash/ticket, Kerberoasting, DCSync: dự đoán bỏ sót.
- v1 dự đoán bắt rất ít (gần 0), như hai lần đo trước.
- CERT v2: đạt cả hai tiêu chí; KB4 phần lớn bắt được; KB2 vẫn yếu; KB5 không dự đoán được.

## 5. Bổ sung sau khi chuyển dữ liệu test (trước khi chấm)

Ghi ngày 16/11/2026, sau khi mở dữ liệu niêm phong và chạy `v2_clean_lanl.py convert` (bộ chuyển đã khoá), trước khi lập kế hoạch chèn và chấm.

Quy tắc chọn mẫu giữ 12/88 file (76 file không còn event xác thực của tài khoản người: phần lớn là log Sysmon/tiến trình).
Danh sách và lý do: `data_attack/v2_test/info_test.csv`; nội dung: `data_attack/v2_test/mau_test.csv` (43 dòng).

| Mẫu | Nội dung (log xác thực) | Dự đoán v1 | Dự đoán v2 |
|---|---|---|---|
| kerberos_pwd_spray_4771 | 10 tài khoản thất bại TGT từ một máy trong cùng giây | bỏ sót phần lớn | **bắt phần lớn** (kênh spray) |
| LM_ScheduledTask_ATSVC_target_host | 3 thất bại NTLM của tài khoản khác + 3 đăng nhập NTLM vào DC | bỏ sót | bỏ sót (chỉ 1 tài khoản thất bại từ máy kẻ tấn công) |
| LM_WMI_4624_4688_TargetHost | 2 tài khoản đăng nhập Kerberos + NTLM vào 1 máy | bỏ sót phần lớn | bỏ sót phần lớn |
| remote task update 4624 4702 | Kerberos + NTLM vào 1 máy | bỏ sót phần lớn | bỏ sót phần lớn |
| otrf smbexec | NTLM vào DC và 1 máy | bỏ sót phần lớn | bỏ sót phần lớn |
| otrf psremoting_stager | 1 TGS + 3 đăng nhập Kerberos vào 1 máy | bỏ sót | bỏ sót |
| remote_sam_registry_access (backup operator) | 2 thất bại + 2 thành công NTLM vào DC | bỏ sót | bỏ sót |
| remote_pwd_reset_rpc (zerologon) | 1 thất bại + 1 thành công NTLM vào DC | bỏ sót | bỏ sót |
| CA_4624_4625_LogonType2 (chrome) | đăng nhập tại chỗ, 1 thất bại | bỏ sót | bỏ sót |
| tutto_malseclogon, local PtH (ImpersonateUser), mimikatz pth source | 1 đăng nhập tại chỗ | bỏ sót | bỏ sót |

Dự đoán tổng: v2 bắt khoảng 7–12/120 (gần như chỉ từ mẫu spray), v1 0–5/120; tiêu chí (a) McNemar dự đoán **đạt** nếu kênh spray
bắt ≥ 5 lần mà v1 không bắt. Tầng 2: dự đoán gần 0 ở ngưỡng 0,995.

## 6. Mã băm code

(sinh bằng `sha256sum` khi đóng băng, file `FROZEN_v2.sha256`)

Mã băm dữ liệu chèn test: `FROZEN_v2_inject.sha256` (120 lần chèn, 430 dòng, 2 lượt: 103 + 17; SEED 2027).
