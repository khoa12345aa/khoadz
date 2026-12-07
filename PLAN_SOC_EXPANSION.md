# Kế hoạch mở rộng: từ UEBA thành SOC hoàn chỉnh (luật + ML + điểm rủi ro + playbook + duyệt + IOC)

Lập ngày 07/12/2026. Làm trên nhánh local `feat/soc-expansion`, mỗi giai đoạn commit riêng. Không đụng GitHub.

## Nguyên tắc chung

- Mô hình ML đã đóng băng (v1, v2) **giữ nguyên**, không train lại. Kết quả test sạch đã có **không chạy lại**.
- Thành phần mới (luật, ngưỡng, trọng số rủi ro, ngưỡng playbook) chỉ được **chọn trên validation** (LANL ngày 8–19, CERT r4.2 tháng 7–8/2010), không dùng nhãn khi đặt ngưỡng luật.
- Số liệu trên test (LANL ngày 20–29, CERT r4.2 từ 9/2010) ghi rõ là **"đã xem"**. Không chép số liệu từ tài liệu khác.
- Mỗi giai đoạn: viết code → test tự động → đo trên validation → commit → cập nhật báo cáo.

## Giai đoạn 0. Dọn repo (0,5 giờ)

- [x] Commit các thay đổi đang dở (trang CERT trên web, bản Word tiến độ, PLAN_v2, FROZEN_v2*), sau khi xem nội dung từng file.
- [x] Gắn tag: `v1-frozen` (bed7bf5), `v1-clean-tests`, `v2-frozen`.
- [x] Tạo nhánh `feat/soc-expansion`.
- [x] `SIEM LANL.html` (bản phác giao diện 1,1 MB): giữ trên máy, không đưa vào repo (.gitignore).

## Giai đoạn 1. Nền SIEM (1 ngày)

Làm trên ELK có sẵn (máy Ubuntu), chỉ thêm index và tài khoản, không sửa index cũ. Code: `platform/siem/` (xem README ở đó).

- [x] Vai trò và tài khoản quyền tối thiểu (`platform/siem/roles.py`), giấy phép basic nên không dùng field-level security:
  - `soc_pipeline`: log chỉ tạo mới (không ghi đè, không xoá); ghi alert/incident; không chạm `soc-audit`;
  - `soc_app`: đọc index SOC, ghi trạng thái alert/incident và IOC, chỉ **tạo mới** trong `soc-audit`, không đọc `lanl-auth` (có nhãn);
  - `elastic` chỉ dùng khi cài đặt.
- [x] Kiểm tra chứng chỉ TLS bằng CA của Elasticsearch (`ES_CA_CERT`); CA lạ bị từ chối.
- [x] Index mới và mapping (`platform/siem/templates/`): `soc-events-lanl`, `soc-events-cert` (strict), `soc-alerts`, `soc-incidents`, `soc-ioc`, `soc-audit` (strict).
- [x] Chuẩn hoá ECS (`ecs.py`): `user.name`, `user.target.name`, `source.address`, `destination.address`, `event.dataset/action/outcome`…; làm giàu: loại tài khoản, đăng nhập từ xa, đổi danh tính, ngoài giờ (cùng định nghĩa với phần ML), người nhận ngoài công ty, độ phổ biến domain (CERT, đếm trên train). Không có nhãn trong log.
- [x] Nạp LANL: 27.948.565 sự kiện, khớp `lanl-auth`.
- [x] Nạp CERT r4.2 (logon, USB, file, email; không gồm nội dung) vào `soc-events-cert` **chỉ trên máy local**. Log web (14,5 GB) chưa nạp.
- [x] Nhật ký kiểm toán (`audit.py`): đăng nhập, từ chối quyền, đổi trạng thái alert, chạy Agent ghi vào `soc-audit`, nối chuỗi băm SHA-256.
- [x] Web/Agent đọc log qua bảng ánh xạ trường; trang Log search không còn lọc được theo nhãn red team.
- **Xong khi:** web chạy bằng `soc_app`; thử ghi đè hoặc xoá trong `soc-audit` bị từ chối; test tự động đạt.
  Kết quả: `ml/reports/siem_verify.md` (kiểm tra quyền trên ES thật), `ml/reports/siem_compare.md` (80/80 alert cho kết quả giống hệt giữa index cũ và index ECS).

## Giai đoạn 2. Luật Sigma và luật tương quan (1–1,5 ngày)

- [ ] Mở rộng từ 6 lên khoảng 20 luật YAML, mỗi luật gắn mã MITRE ATT&CK:
  - LANL, luật nền: đăng nhập sai nhiều lần, thành công sau nhiều lần sai, NTLM qua mạng, máy đích mới, ngoài giờ từ máy nguồn mới;
  - LANL, luật tương quan theo cửa sổ thời gian: một tài khoản tới nhiều máy, một máy nguồn có nhiều tài khoản thất bại (rải mật khẩu), một máy nguồn có nhiều tài khoản lạ;
  - CERT: USB ngoài giờ, chép nhiều file ra USB, truy cập domain hiếm, email kèm tệp ra ngoài công ty, tải file thực thi;
  - IOC: hoạt động từ máy đã xác nhận là của kẻ tấn công (dùng ở giai đoạn 5).
- [ ] Engine Python đánh giá luật offline (hỗ trợ đếm theo cửa sổ, nhóm theo trường).
- [ ] Ngưỡng chọn **chỉ theo lưu lượng cảnh báo ở giai đoạn train** (ví dụ ≤ 3 cảnh báo/ngày/luật), không dùng nhãn.
- [ ] Test case cho từng luật (dương và âm).
- [ ] Tuỳ chọn: chuyển luật sang ES|QL bằng pySigma để chạy trong Kibana Detection Engine.
- **Đo trên validation:** số cảnh báo/ngày, precision và recall của từng luật, số tài khoản/insider bắt được khi chỉ dùng luật.

## Giai đoạn 3. Điểm rủi ro luật + ML và gộp cảnh báo (0,5–1 ngày)

- [ ] Điểm luật = trọng số theo mức độ × hệ số độ ồn (luật bắn nhiều ở train bị giảm, luật hiếm được tăng).
- [ ] R(ngày) = R(hôm trước) × decay + Σ điểm luật + điểm ML; tham số chọn trên validation.
- [ ] Hàng đợi: LANL 25 tài khoản + 5 máy/ngày; CERT 5 nhân viên/ngày.
- [ ] Gộp cảnh báo lặp (cùng luật, cùng thực thể, cùng máy, cùng ngày → một dòng ×N).
- **Đo:** chỉ luật / chỉ ML / luật + ML / bỏ hệ số độ ồn, trên validation; test ghi là đã xem.

## Giai đoạn 4. Playbook điều tra và D3FEND (1,5–2 ngày)

- [ ] LANL: dựng chuỗi trên đồ thị đăng nhập từ một incident — máy nguồn đáng ngờ, các tài khoản liên quan, các máy bị chạm tới, bán kính ảnh hưởng. Độ tin cậy so với các chuỗi gặp ở train; chỉ đề xuất chặn khi vượt ngưỡng (chọn trên validation).
- [ ] CERT: dòng thời gian nội gián theo pha (Truy cập → Chuẩn bị → Cài đặt → Đưa dữ liệu ra ngoài), đánh dấu bước mới so với 30 ngày trước của chính nhân viên.
- [ ] Chỉ dùng dữ liệu tới ngày của incident; không đọc nhãn.
- [ ] MITRE D3FEND: tải bảng ánh xạ ATT&CK → D3FEND chính thức một lần, lưu trong repo; mỗi hành động đề xuất gắn mã D3FEND; kiểm tra tự động mã có nằm trong ánh xạ.
- [ ] Playbook **không tự thực thi**; chỉ đề xuất.
- **Đo:** tỉ lệ tài khoản liên quan tìm đúng, tỉ lệ incident lành tính bị đề xuất chặn (validation).

## Giai đoạn 5. Duyệt hai người và vòng phản hồi IOC (1 ngày)

- [ ] Vai trò: viewer, analyst (điều tra, kết luận, đề xuất hành động), lead (duyệt/từ chối hành động, quản lý IOC, xem kiểm toán), admin (quản trị).
- [ ] Hành động có tác động (chặn máy, khoá tài khoản) cần lead duyệt; người đề xuất không tự duyệt được.
- [ ] Lead duyệt "chặn máy nguồn" → máy vào `soc-ioc` → luật IOC bắt mọi hoạt động sau đó từ máy này.
- [ ] Mọi bước ghi vào `soc-audit`.
- **Đo (mô phỏng theo phát lại):** sau khi duyệt IOC, bao nhiêu lần quay lại của kẻ tấn công bị bắt; ghi rõ đây là mô phỏng.

## Giai đoạn 6. Bảo mật và giao diện (1–1,5 ngày)

- [ ] Đổi mã phiên khi đăng nhập (chống session fixation); khoá 15 phút sau 5 lần sai.
- [ ] CSP nghiêm ngặt: bỏ `'unsafe-inline'` cho style (chuyển style inline của giao diện sang lớp CSS).
- [ ] Trang mới: danh sách incident (LANL và CERT), chi tiết incident (luật + ML + playbook + D3FEND), hàng đợi duyệt của lead, danh sách IOC, nhật ký kiểm toán.
- [ ] Mở rộng test bảo mật (phân quyền lead/analyst, không tự duyệt, kiểm toán chỉ ghi thêm) và bấm thử trên trình duyệt.

## Giai đoạn 7. Đo lại và cập nhật tài liệu (0,5–1 ngày)

- [ ] MTTD theo incident; MTTA/MTTR theo kết luận analyst và lượt duyệt lead.
- [ ] Bảng kết quả cuối, tách rõ: validation / test đã xem / test sạch (giữ nguyên kết quả cũ).
- [ ] Cập nhật: báo cáo hiện trạng, tài liệu kỹ thuật bảo mật, đề cương, slide.

## Song song: viết quyển đồ án

- [ ] Chương I (lý thuyết) — có thể viết ngay, không phụ thuộc code.
- [ ] Chương II — cập nhật thêm luật, điểm rủi ro, playbook, D3FEND, duyệt hai người.
- [ ] Chương III — sau giai đoạn 7.
- [ ] Kết luận, tài liệu tham khảo, slide, video demo dự phòng.
