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

Code: `platform/rules/` (xem README ở đó). Kết quả: `ml/reports/rules_eval.md`.

- [x] 24 luật Sigma v2 (luật cơ sở + luật tương quan) trong `detections/`, mỗi luật gắn mã MITRE ATT&CK:
  - LANL (16): đăng nhập sai nhiều lần, thành công sau nhiều lần sai, NTLM trên cặp máy mới, NTLM trên cặp máy cũ, nhiều máy đích mới,
    máy nguồn mới, RDP / NewCredentials / Service-Batch tới máy mới, đóng vai tài khoản khác; tương quan: một tài khoản tới nhiều máy,
    một tài khoản từ nhiều máy, một máy nguồn nhiều tài khoản, rải mật khẩu theo ngày và theo giờ; IOC;
  - CERT (8): USB ngoài giờ, lần đầu dùng USB, chép nhiều file ra USB, chép file thực thi ra USB, email kèm tệp ra ngoài,
    domain hiếm, đăng nhập máy lạ, lần đầu đăng nhập ngoài giờ.
  - Bỏ "ngoài giờ từ máy nguồn mới" của LANL: bản gộp toàn bộ log theo ngày không có giờ của từng sự kiện thành công.
- [x] Engine Python (`engine.py`): event_count, value_count, new_terms (kiểu Elastic), điều kiện kèm (`with`), cửa sổ 1 ngày / 1 giờ.
- [x] Ngưỡng chọn **chỉ theo lưu lượng cảnh báo ở train** (≤ 3 cảnh báo/ngày/luật) kèm allowlist thực thể lặp lại ≥ 50% số ngày train; không dùng nhãn.
- [x] Test dương và âm cho từng luật (`test_detections.py`, 48 trường hợp).
- [x] Cảnh báo của luật ghi vào `soc-alerts` (3.243 cảnh báo).
- [ ] Tuỳ chọn: chuyển luật sang ES|QL bằng pySigma để chạy trong Kibana Detection Engine.
- **Đo trên validation** (`ml/reports/rules_eval.md`): chỉ dùng luật, LANL bắt 11/97 tài khoản red team (14/134 tài khoản-ngày) với
  khoảng 17 tài khoản-ngày/ngày, và 2/3 máy nguồn red team; CERT bắt 7/25 insider với khoảng 4,5 cảnh báo/ngày.
  Test (đã xem): LANL 2/26 tài khoản, 1/2 máy nguồn; CERT 14/54 insider.

## Giai đoạn 3. Điểm rủi ro luật + ML và gộp cảnh báo (0,5–1 ngày)

Code: `platform/risk/` (xem README ở đó). Kết quả: `ml/reports/risk_v3.md`.

- [x] Điểm luật = trọng số theo mức độ × hệ số độ ồn (luật bắn nhiều ở train bị giảm, luật hiếm được tăng).
- [x] R(ngày) = R(hôm trước) × decay + Σ điểm luật + điểm ML; tham số chọn trên validation.
- [x] Hàng đợi: LANL 25 tài khoản + 5 máy/ngày; CERT 5 nhân viên/ngày. Incident ghi vào `soc-incidents` (3.270 incident, có `alert_ids` trỏ tới `soc-alerts`).
- [x] Gộp cảnh báo lặp (cùng luật, cùng thực thể, cùng ngày → tính điểm một lần, ghi số lần ×N).
- **Đo:** chỉ luật / chỉ ML / luật + ML / bỏ hệ số độ ồn, trên validation; test ghi là đã xem.
- **Kết quả:** LANL gộp (25 tài khoản + tài khoản của 5 máy nguồn), luật + ML: validation 94/97 tài khoản với 44,8 tài khoản/ngày
  (mốc cũ chỉ ML: 94/97 với 47/ngày); test (đã xem) 16/26 (mốc cũ 12/26). Phần tăng đến từ hàng đợi máy nguồn.
  Hàng đợi tài khoản riêng và CERT (12/25 insider trên validation): luật không thêm được gì so với chỉ ML.
  Hệ số độ ồn không đổi kết quả đo được.

## Giai đoạn 4. Playbook điều tra và D3FEND (1,5–2 ngày)

Code: `platform/playbook/` (xem README ở đó). Kết quả: `ml/reports/playbook_eval.md`.

- [x] LANL: dựng chuỗi trên đồ thị đăng nhập từ một incident — máy nguồn đáng ngờ, các tài khoản liên quan, các máy bị chạm tới, bán kính ảnh hưởng. Độ tin cậy so với các chuỗi gặp ở train; chỉ đề xuất chặn khi vượt ngưỡng (chọn trên validation).
- [x] CERT: dòng thời gian nội gián theo pha (Truy cập → Chuẩn bị → Cài đặt → Đưa dữ liệu ra), đánh dấu bước mới so với 30 ngày trước của chính nhân viên.
- [x] Chỉ dùng dữ liệu tới ngày của incident; không đọc nhãn.
- [x] MITRE D3FEND: tải bảng ánh xạ ATT&CK → D3FEND chính thức một lần, lưu trong repo; mỗi hành động đề xuất gắn mã D3FEND; kiểm tra tự động mã có nằm trong ánh xạ.
- [x] Playbook **không tự thực thi**; chỉ đề xuất. Playbook và 5.889 hành động đề xuất ghi vào 3.270 incident trong `soc-incidents`.
- **Đo:** tỉ lệ tài khoản liên quan tìm đúng, tỉ lệ incident lành tính bị đề xuất chặn (validation).
- **Kết quả:** LANL validation: chuỗi có precision tài khoản 0,75, recall 0,77; đề xuất chặn 20/37 incident độc hại, 7,4% incident lành tính.
  Test (đã xem): 0/13 incident độc hại được đề xuất chặn, recall tài khoản 0,03 — không tổng quát.
  CERT: đề xuất chặn khi đủ 4 pha có bước mới; validation 10/33 incident độc hại (6,9% lành tính), test (đã xem) 27/59 (3,2%).

## Giai đoạn 5. Duyệt hai người và vòng phản hồi IOC (1 ngày)

Code: `platform/api/approval.py` (quy trình), các endpoint `/api/soc/*` trong `platform/api/main.py`, `platform/rules/ioc.py`,
`platform/rules/ioc_replay.py`. Kết quả: `ml/reports/ioc_replay.md`. Giao diện cho các bước này làm ở giai đoạn 6.

- [x] Vai trò: viewer, analyst (điều tra, kết luận, đề xuất hành động), lead (duyệt/từ chối hành động, quản lý IOC, xem kiểm toán), admin (quản trị).
- [x] Hành động có tác động (chặn máy, khoá tài khoản) cần lead duyệt; người đề xuất hoặc người gửi duyệt không tự duyệt được.
  Ghi incident kèm kiểm tra phiên bản: hai người duyệt cùng lúc thì một người nhận lỗi 409.
- [x] Lead duyệt "chặn máy nguồn" → máy vào `soc-ioc` → luật IOC bắt mọi hoạt động sau đó từ máy này (`ioc.py`). Lead thu hồi được IOC.
- [x] Mọi bước ghi vào `soc-audit` (đề xuất, gửi duyệt, duyệt/từ chối, tạo/thu hồi IOC, kết luận; cả lần tự duyệt bị chặn).
- **Đo (mô phỏng theo phát lại):** sau khi duyệt IOC, bao nhiêu lần quay lại của kẻ tấn công bị bắt; ghi rõ đây là mô phỏng.
- **Kết quả (mô phỏng):** validation, lead chỉ duyệt đúng: 1 máy IOC bắt 113/113 tài khoản-ngày red team quay lại
  (87 không có trong hàng đợi tài khoản), khoảng 4 cảnh báo lành tính/ngày. Nếu lead duyệt mọi đề xuất chặn: 18/19 máy là lành tính,
  khoảng 2.050 cảnh báo lành tính/ngày, nên bước lead duyệt là cần thiết. Test (đã xem): không máy IOC nào là máy red team.

## Giai đoạn 6. Bảo mật và giao diện (1–1,5 ngày)

- [x] Đổi mã phiên khi đăng nhập (chống session fixation): mã phiên cũ trình duyệt đang giữ bị huỷ, cấp mã phiên và mã CSRF mới;
  khoá 15 phút sau 5 lần sai trong 15 phút.
- [x] CSP nghiêm ngặt: bỏ `'unsafe-inline'` cho style. 90 style tĩnh chuyển sang lớp CSS trong `app.css`; 20 giá trị động
  (chiều cao cột, màu theo mức độ) đặt bằng CSSOM (`style.setProperty`), cách CSP cho phép. Test chặn style/script inline quay lại.
- [x] Trang mới: danh sách incident (LANL theo đồng hồ phát lại, CERT), chi tiết incident (luật + ML + playbook + D3FEND, hành động,
  kết luận), hàng đợi duyệt của lead, danh sách IOC (thu hồi), nhật ký kiểm toán (kiểm tra chuỗi băm). Mục chỉ dành cho lead bị ẩn
  với vai trò thấp hơn; máy chủ vẫn kiểm tra quyền (hàng đợi duyệt và nhật ký trả 403 cho analyst).
- [x] Mở rộng test bảo mật (đổi mã phiên, khoá 15 phút, CSP, không style inline, hàng đợi duyệt chỉ cho lead, phát hiện sửa nhật ký
  kiểm toán) và bấm thử trên trình duyệt: Chrome headless qua DevTools Protocol, 23/23 bước của quy trình hai người trên server thử
  (ES giả, tài khoản tạm) và 16/16 kiểm tra chỉ đọc mọi trang trên ES thật, không vi phạm CSP, không lỗi JavaScript.

## Giai đoạn 7. Đo lại và cập nhật tài liệu (0,5–1 ngày)

Code: `platform/risk/soc_times_v3.py`, `approval.response_times()`. Kết quả: `ml/reports/soc_times_v3.md`, `ml/reports/final_results.md`.

- [x] MTTD theo incident; MTTA/MTTR theo kết luận analyst và lượt duyệt lead (hiện trên dashboard qua `/api/metrics`).
- [x] Bảng kết quả cuối, tách rõ: validation / test đã xem / test sạch (giữ nguyên kết quả cũ).
- [x] Cập nhật: báo cáo hiện trạng, README, tài liệu kỹ thuật bảo mật. Đề cương và slide chưa có trên máy nên chưa cập nhật.

- **Kết quả:** MTTD theo incident, trung vị: LANL tài khoản 10,14 giờ (validation, 95/97), 10,13 giờ (test đã xem, 7/26);
  CERT insider 14,28 giờ (validation, 13/25), 15,50 giờ (test đã xem, 28/54). Dài hơn MTTD theo alert giờ vì incident chỉ hiện
  ra cuối ngày. MTTA/MTTR theo incident chưa có số: chưa có incident nào được xử lý trên web ở chế độ phát lại.

## Song song: viết quyển đồ án

- [ ] Chương I (lý thuyết) — có thể viết ngay, không phụ thuộc code.
- [ ] Chương II — cập nhật thêm luật, điểm rủi ro, playbook, D3FEND, duyệt hai người.
- [ ] Chương III — sau giai đoạn 7.
- [ ] Kết luận, tài liệu tham khảo, slide, video demo dự phòng.
