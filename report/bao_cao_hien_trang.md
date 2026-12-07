# Báo cáo hiện trạng dự án SOC/UEBA

Cập nhật: 08/12/2026 · Nhánh `feat/soc-expansion` · Mô hình v1 đóng băng ở commit `bed7bf5` (tag `v1-frozen`), có dấu thời gian FreeTSA; mô hình v2 đóng băng ở tag `v2-frozen`

Bảng kết quả cuối, tách validation / test đã xem / test sạch: `ml/reports/final_results.md`. Phần mở rộng SOC (luật, điểm rủi ro, playbook, duyệt hai người, IOC): mục 11.

## Tóm tắt

Hệ thống giám sát và phân tích hành vi người dùng (UEBA) cho SOC, đánh giá trên hai bộ dữ liệu khác nhau:
- **LANL**: log xác thực thật của một mạng nội bộ, 58 ngày, kèm một đợt red team;
- **CERT r4.2**: 1.000 nhân viên giả lập, 5 nguồn log, 70 insider.

Hệ thống phát hiện **bất thường** bằng ML không giám sát. Mô hình không học từ nhãn tấn công. Kết quả được gom thành incident theo điểm rủi ro, đi kèm bằng chứng và IOC. AI Agent giải thích từng incident, còn analyst là người quyết định.

Hệ thống có hai tầng nối với nhau: tầng **xếp ưu tiên** theo user-ngày quyết định hôm nay xem ai; tầng **điều tra** theo giờ cho biết người đó đã làm gì, ở giờ nào, với máy nào. Mỗi incident mở thẳng ra trang điều tra và Agent.

Kết quả chính:

| Bộ dữ liệu | Validation (dùng để chọn) | Test (đã xem) |
|---|---|---|
| LANL theo user-ngày | PR-AUC 0,231 (gấp 191 lần ngẫu nhiên) | PR-AUC 0,043 (140 lần); 14/26 tài khoản ở ngưỡng |
| LANL: incident (25 user + 5 máy/ngày) | 94/97 tài khoản | 12/26 tài khoản, 30 incident/ngày |
| CERT r4.2 | PR-AUC 0,113 | PR-AUC 0,046 (11,9 lần); 29/52 insider ở 5 mục/ngày |

Test sạch (mô hình và tiêu chí khoá trước, mỗi test chạy một lần, kết quả giữ nguyên):

| Test sạch | Kết quả | Kết luận |
|---|---|---|
| CERT r5.2 (nội gián, chưa từng xem), v1 | PR-AUC 0,0275 (lift 10,4×); top 5/ngày bắt 29/83 insider | **ĐẠT** |
| Chèn log công cụ tấn công thật (OTRF) vào LANL, v1 | 0/140 lần chèn | không bắt được |
| LANL ngày 30–57 có chèn mẫu tấn công, v2 | v2 bắt 10/120, v1 1/120; McNemar p = 0,002 | **ĐẠT** |
| CERT r6.2, v2 | v2 bắt 1/3 insider; CI của chênh lệch chứa 0 | **KHÔNG ĐẠT** (n = 3) |

Phần mở rộng SOC ở mục 11 chưa có test sạch: các số ở đó là validation hoặc test đã xem.

---

## 1. Kiến trúc

```
LANL auth.txt.gz (1,05 tỉ dòng) ──┐
CERT r4.2 (5 nguồn log) ──────────┤
                                  ▼
          Feature theo user-ngày (độ hiếm tương đối, đường đi, fan-in,
          độ lệch so với chính user, cửa sổ 7/30 ngày)
                                  ▼
     ML không giám sát: ECOD + Isolation Forest (LANL), Autoencoder (CERT)
     + phát hiện máy bàn đạp + cách ly theo ngày (chống đầu độc baseline)
                                  ▼
          Điểm rủi ro theo thực thể → incident (25 user + 5 máy mỗi ngày)
                                  ▼
     Bằng chứng/IOC (tất định) → AI Agent giải thích → Analyst quyết định
                                  ▼
   Web SOC (FastAPI): đăng nhập, phân quyền, hàng đợi, điều tra, tra log, phát lại
   Lưu trữ: Elasticsearch/Kibana 9.5.3 trên Ubuntu
```

### Hai tầng và cách nối

```
Tầng 1 – XẾP ƯU TIÊN (theo user-ngày, toàn bộ LANL)
  lanl_userday_v2 + máy bàn đạp → điểm rủi ro → 25 user + 5 máy mỗi ngày (tab Incidents)
                     │  mỗi incident user → 1 alert source = "incident"
                     ▼  (incident_alerts.py)
Tầng 2 – ĐIỀU TRA (theo giờ)
  chấm mọi giờ của user bằng mô hình theo giờ đã khoá → giờ điểm cao nhất trong ngày = giờ neo
  → trang điều tra: Bằng chứng/IOC của giờ neo, đường đi đăng nhập, feature so với baseline
  → AI Agent nhận alert + thông tin incident (hạng, điểm rủi ro, điểm ML của cả ngày)
```

- Tầng 1 trả lời "hôm nay xem ai trước". Tầng 2 trả lời "người đó đã làm gì, ở giờ nào, với máy nào".
- **Nạp log cho điều tra:** mẫu ban đầu chỉ có 43/204 user và 122/610 tài khoản trong incident. Đã nạp thêm log ngày 0–29 của 621 tài khoản còn thiếu (10.893.377 sự kiện), nên `lanl-auth` có 27.948.565 bản ghi và tầng 2 điều tra được mọi incident.
- **Chấm bằng mô hình đã khoá:** mọi giờ của user được chấm lại bằng đúng mô hình theo giờ đã lưu, không train lại. Với user có trong mẫu, điểm tính lại khớp tuyệt đối với điểm đã lưu (lệch 0 trên 23.581 cửa sổ).
- **Kết quả:** 547 alert incident (3/550 incident không có giờ nào đủ dữ liệu để chấm). Mức ưu tiên theo bằng chứng: 159 cao, 255 trung bình, 133 thấp.
- **Phát lại:** alert incident chỉ hiện khi ngày đó đã kết thúc, vì điểm tính theo cả ngày (đã kiểm tra trên ES: lúc D20 12:00 chỉ thấy incident tới ngày 19).
- **Không đếm trùng:** hàng đợi Priority và Watchlist (alert theo giờ) vẫn giữ, nhưng không chứa alert incident.

| Thành phần | Công nghệ | Vị trí |
|---|---|---|
| Pipeline ML | Python, pandas, scikit-learn, PyTorch | `ml/src/` |
| Lưu trữ log và alert | Elasticsearch, Kibana | index `lanl-auth`, `alerts-ueba` |
| API và web | FastAPI, HTML/JavaScript thuần | `platform/api/`, `platform/web/` |
| AI Agent | LangChain + Claude (`stali/claude-opus-5-5-medium`) | `platform/agent/` |
| Luật | 24 luật Sigma v2 (cơ sở + tương quan), gắn mã ATT&CK; luật IOC | `platform/rules/` |
| Điểm rủi ro luật + ML | Python | `platform/risk/` |
| Playbook, D3FEND | Python, ánh xạ D3FEND chính thức lưu trong repo | `platform/playbook/` |
| Index SOC (ECS) | Elasticsearch | `soc-events-*`, `soc-alerts`, `soc-incidents`, `soc-ioc`, `soc-audit` |

## 2. Dữ liệu và cách chia

| | LANL | CERT r4.2 |
|---|---|---|
| Quy mô | 1.051.430.459 dòng; 301.462 user-ngày của 26.560 tài khoản người dạng U… (ngày 0–29) | 330.452 user-ngày, 1.000 nhân viên |
| Nhãn | 749 sự kiện red team (chỉ ngày 0–29), chỉ dùng để đánh giá | 70 insider, 3 kịch bản, chỉ dùng để đánh giá |
| Lịch sử | Ngày 0–1 | 30 ngày đầu |
| Train | Ngày 2–7 | Đến 2010-06-30 |
| Validation | Ngày 8–19 (134 user-ngày red, 97 tài khoản) | 2010-07 và 2010-08 (24 insider) |
| Test (đã xem) | Ngày 20–29 (34 user-ngày, 26 tài khoản) | Từ 2010-09-01 (52 insider) |
| Không nhãn | Ngày 30–57, dùng đo lượng việc và để chèn tấn công | |

Mô hình theo giờ trên web dùng một mẫu (toàn bộ user red team + 5% user thường, 17.055.188 sự kiện). Mô hình theo user-ngày dùng toàn bộ dữ liệu.

## 3. Mô hình

### 3.1 LANL theo user-ngày (`lanl_userday_v2.py`)
- **Feature trong ngày:** số sự kiện, số thất bại, số máy nguồn và đích, tỉ lệ NTLM/Kerberos, kiểu logon, giờ hoạt động, entropy giờ.
- **Độ mới lạ, tính tuần tự theo ngày:**
  - độ hiếm của máy **tương đối** với tổng hoạt động của user: −log((H_u(máy)+0,1)/(H_u+1)), bán rã 7 ngày;
  - độ hiếm của **đường đi** nguồn → đích trong toàn mạng;
  - cặp máy mới, cặp máy mới có NTLM thành công;
  - fan-in của máy nguồn;
  - điểm máy bàn đạp.
- **Cách ly theo ngày:** user-ngày có điểm ≥ 0,99 vẫn được chấm, nhưng không được học vào lịch sử.
- **Mô hình:** ECOD trên mọi feature, cộng Isolation Forest (300 cây) trên nhóm feature di chuyển ngang, lấy trung bình sau khi chuẩn hoá ECDF.

### 3.2 Máy bàn đạp (`lanl_pivot.py`)
Với mỗi máy nguồn trong ngày, đếm số tài khoản đăng nhập NTLM mà với chính họ máy đó là lạ. Con số được chuẩn hoá theo tỉ lệ toàn mạng bằng phân phối Poisson. Mỗi ngày đưa ra 5 máy.

### 3.3 Điểm rủi ro → incident (`risk_incidents.py`)
R_u(ngày) = R_u(ngày trước) × 0,5 + điểm ML. Mỗi ngày đưa ra 25 user rủi ro cao nhất cùng 5 máy bàn đạp. Tham số chọn trên validation. Đây là mốc cũ chỉ dùng ML; bản luật + ML ở mục 11.2.

### 3.4 CERT (`cert_eval2.py`)
- Feature theo user-ngày từ 5 nguồn: đăng nhập, USB, file, email, web.
- Độ hiếm domain tính nhân quả.
- Cửa sổ 7/30 ngày và xu hướng cho 11 feature hành vi.
- Độ lệch so với chính user cho mọi feature.
- Autoencoder, 3 seed. Không dùng danh sách domain "xấu".

### 3.5 Bằng chứng, IOC và AI Agent
- **Bằng chứng/IOC:** quay lại log của giờ bị cảnh báo, rút ra các cặp máy mới, NTLM, các lần đăng nhập bằng danh tính khác, và IOC ứng viên. Không gọi LLM.
- **AI Agent:** 6 công cụ chỉ đọc, tối đa 4 vòng.
  - Một lớp kiểm tra chặn mọi truy vấn vượt quá thời điểm alert hoặc chạm vào nhãn.
  - Kết quả được lưu lại, mở lại không gọi model lần nữa.
  - Agent không tự hành động.

## 4. Kết quả

### 4.1 LANL

| Cách | Validation | Test (đã xem) |
|---|---|---|
| User-ngày v2, PR-AUC | **0,231** | 0,043 |
| Tài khoản bắt ở ngưỡng | 77/97 (86 alert/ngày) | 14/26 (108 alert/ngày) |
| Máy bàn đạp, 5 máy/ngày | 93/97 | 8/26 |
| Incident: 25 user + 5 máy | 94/97 (30/ngày) | **12/26** (30/ngày) |
| Incident + theo dõi máy 7 ngày (thiết kế sau test) | 94/97 (42,8/ngày) | 19/26 (45,7/ngày) |

- So với bản 1 (độ hiếm tuyệt đối, không cách ly), v2 hơn rõ trên cả validation và test (bootstrap CI > 0).
- **MTTD trên test:** alert xuất hiện trung vị 0,85 giờ sau sự kiện tấn công đầu tiên trong ngày.

### 4.2 CERT r4.2

| | Validation | Test (đã xem) |
|---|---|---|
| PR-AUC (lift) | 0,113 | 0,046 (11,9 lần) |
| Insider bắt, 5 mục/ngày | | 29/52: KB1 21/22, KB2 3/25, KB3 5/5 |
| Alert/ngày ở ngưỡng | | 2,1 (bắt 27/52) |

- Bootstrap trên test: hơn bản trước (V0 ECOD) và hơn baseline đếm hoạt động (CI > 0).
- Điểm yếu nằm ở KB2, kịch bản lấy dữ liệu dần dần qua nhiều tuần.

### 4.3 AI Agent và bước Bằng chứng

Đo trên 59 lượt gọi:

| Chỉ số | Kết quả |
|---|---|
| Agent kết luận "nghi tấn công" | Precision 100%, recall 60% (validation) |
| Bám dữ liệu | 447/447 máy nhắc tới có thật; 1.194/1.220 con số khớp |
| Rò rỉ | 0/59 lượt có truy vấn vượt thời điểm alert |
| Ổn định | 4/5 alert giữ nguyên kết luận qua 4 lần chạy |
| Bằng chứng xếp cạnh tấn công vào top 3 | 72/80 alert trên validation |

### 4.4 Kiểm chứng độ tin cậy
- Bootstrap theo user cho mọi so sánh chính.
- **Phép thử bỏ dòng red team:** 4/7 alert trúng nhãn trên test thực sự do tấn công gây ra.
- So sánh ở **cùng lượng việc**, không chỉ so ở ngưỡng.

## 5. Phát hiện

1. **Thiên lệch do lấy mẫu.** Mẫu giữ toàn bộ user red team, nên các phép đếm theo máy bị thổi phồng: PR-AUC của một feature giảm từ 0,44 xuống 0,012 khi đếm lại công bằng. Kiểm chứng lại trên toàn bộ dữ liệu cho kết quả khớp (ROC 0,947 so với 0,945).
2. **Đầu độc baseline.** Với cặp (tài khoản red team, máy tấn công), số đếm trung vị ngay trước ngày tấn công là 0 ở validation nhưng 2,17 ở test. Kẻ tấn công quay lại máy quen, nên độ hiếm tuyệt đối mất tác dụng. Độ hiếm tương đối, độ hiếm đường đi và cách ly sửa được lỗi này.
3. **Hai giai đoạn tấn công.** Ở validation, 80% cạnh tấn công là cặp máy mới; ở test chỉ còn 13%. Feature kiểu "mới" bắt tốt giai đoạn lan rộng, nhưng không bắt được giai đoạn quay lại.
4. **Thử nghiệm thất bại được ghi lại:**
   - điểm theo cặp máy thắng trên validation nhưng thua trên test;
   - cửa sổ cho mọi feature của CERT làm loãng tín hiệu.
5. **Rule không đủ.** Trên LANL, 6 rule ban đầu một mình bắt 0/97 tài khoản. Với 24 luật mới (mục 11.1), luật một mình bắt 11/97; luật cộng thêm vào ML có ích ở hàng đợi máy nguồn, không ở hàng đợi tài khoản (mục 11.2).

## 6. Hệ thống vận hành (web)

- **Đăng nhập:** mật khẩu băm scrypt; 4 vai trò: viewer chỉ xem; analyst điều tra, kết luận, đề xuất và gửi duyệt hành động, chạy Agent; lead duyệt/từ chối hành động, quản lý IOC, xem nhật ký kiểm toán; admin quản trị.
- **Bảo vệ:** CSRF; CSP nghiêm ngặt, không `'unsafe-inline'`; đổi mã phiên khi đăng nhập; khoá 15 phút sau 5 lần sai trong 15 phút; ghi có kiểm tra phiên bản (sửa đồng thời bị từ chối 409); nhật ký kiểm toán `soc-audit` nối chuỗi băm SHA-256, ghi cả lần bị từ chối quyền.
- **Hàng đợi:** **Incidents** là tab mặc định (user rủi ro cao và máy bàn đạp của ngày gần nhất đã kết thúc); Hourly priority và Hourly watchlist (alert theo giờ) là tab phụ. Bấm vào user trong Incidents để mở trang điều tra.
- **Thẻ chỉ số:** INCIDENTS (số incident của ngày gần nhất), HOURLY PRIORITY, OPEN, ANALYZED BY AGENT.
- **Trang điều tra:** ô "Daily incident" (hạng, điểm rủi ro, điểm ML của cả ngày, rule), bằng chứng/IOC của giờ neo, đường đi đăng nhập, AI Agent, quyết định và nhật ký.
- **Tra log và phát lại:** phát lại log theo giờ; web chỉ thấy dữ liệu trước mốc giờ phát lại.
- **Trang incident (giai đoạn 6):** danh sách incident theo đồng hồ phát lại, chi tiết incident (luật + ML + playbook + D3FEND, hành động), hàng đợi duyệt của lead, danh sách IOC, nhật ký kiểm toán.
- **Chỉ số SOC:** MTTD, MTTA, MTTR theo giờ phát lại, cả theo alert giờ lẫn theo incident.
- **Kiểm thử:** 9 bộ unit test (logic 35, bảo mật 15, duyệt hai người 16, Agent 12, SIEM 25, luật 7, IOC 2, điểm rủi ro 5, playbook 8), đều đạt; bấm thử trên trình duyệt 23/23 trên server cách ly và 16/16 chỉ đọc trên Elasticsearch thật, không có vi phạm CSP.

## 7. Tuân thủ giấy phép dữ liệu

Dữ liệu CERT chỉ nằm trên máy local, ngoài repo. Repo chỉ chứa chỉ số tổng hợp, không chứa danh sách user hay sự kiện, theo đúng giấy phép của bộ dữ liệu.

## 8. Test sạch (đã xong, không chạy lại)

Mô hình, ngưỡng, chỉ số và tiêu chí đạt được ghi vào `ml/FROZEN.md` (v1) và `ml/FROZEN_v2.md` (v2) rồi commit trước khi tải dữ liệu test sạch.

**Bằng chứng đóng băng** (`ml/freeze_proof/`):
- Lịch sử git local có thể sửa được, nên thời điểm đóng băng được xác nhận thêm bởi bên thứ ba.
- File `.sha256` chứa mã băm SHA-256 của tài liệu đóng băng, code và file mô hình. Code được băm từ nội dung lưu trong git, nên không lệch khi đổi kiểu xuống dòng.
- FreeTSA ký dấu thời gian RFC 3161 cho danh sách này (v1: **2026-11-11 14:15:01 GMT**, trước khi tải xong CERT r5.2). Chỉ mã băm được gửi đi.
- Kiểm tra bằng OpenSSL cho kết quả `Verification: OK`. Hướng dẫn tự kiểm tra nằm trong `ml/freeze_proof/README.md`, có thể chạy trực tiếp khi bảo vệ.

Kết quả ở bảng trong phần Tóm tắt; chi tiết: `cert_clean_test.md`, `inject_eval.md`, `v2_clean_lanl.md`, `v2_clean_cert.md`. Kết quả không đạt được giữ nguyên và báo cáo đầy đủ.

## 9. Hạn chế

- **Chỉ phát hiện bất thường:** mọi IOC là ứng viên, cần analyst xác minh.
- **LANL chỉ có một kẻ tấn công:** 94% sự kiện red team đi ra từ máy C17693.
- **Phần mở rộng SOC chưa có test sạch:** luật, điểm rủi ro, playbook và vòng IOC chỉ có số validation và test đã xem; LANL ngày 30–57 đã dùng cho test sạch v2 nên không còn dữ liệu sạch cho chúng.
- **Playbook LANL không tổng quát sang test:** validation đề xuất chặn 20/37 incident độc hại, test (đã xem) 0/13.
- **Vòng IOC dựa trên một máy:** kết quả validation là mô phỏng với một máy red team duy nhất.
- **MTTA/MTTR theo incident chưa có số:** cần analyst và lead xử lý incident trên web ở chế độ phát lại.
- **CERT r6.2 không đạt** ở test sạch v2 (1/3 insider, n quá nhỏ để kết luận).
- **CERT KB2 còn yếu:** 3/25.
- **Chỉ có log xác thực** (với LANL): không có log tiến trình hay mạng để xác nhận.
- **Phát lại, không phải thời gian thực:** web mô phỏng vận hành bằng cách phát lại log lịch sử.
- **Agent mới được đo trên alert theo giờ:** chưa đo lại trên 547 alert incident. Đo khoảng 30 incident tốn chừng 30.000–40.000đ phí API.
- **Giờ neo là một giờ:** incident tính theo cả ngày, nhưng trang điều tra và Agent xem chi tiết giờ có điểm cao nhất. Các giờ khác trong ngày xem qua tra log.

## 10. Việc tiếp theo

1. Xử lý một số incident trên web ở chế độ phát lại (analyst kết luận, lead duyệt) để có số MTTA/MTTR theo incident; chạy lại `platform/risk/soc_times_v3.py --es`.
2. Đo lại Agent trên incident (nếu đồng ý chi phí API).
3. Viết quyển đồ án theo mẫu của trường, làm slide, tập dượt bảo vệ.
4. Sau khi bảo vệ: đổi mật khẩu elastic, mật khẩu các tài khoản dịch vụ, mật khẩu web và API key Stali.

## 11. Mở rộng SOC (giai đoạn 1–7)

Kế hoạch và tiến độ: `PLAN_SOC_EXPANSION.md`. Mô hình ML đã đóng băng giữ nguyên, không train lại.

### 11.1 Luật phát hiện (`platform/rules/`)
- 24 luật Sigma v2 (luật cơ sở + luật tương quan), mỗi luật gắn mã MITRE ATT&CK; engine Python chạy trên toàn bộ log.
- Ngưỡng chọn **chỉ theo lưu lượng cảnh báo ở train** (≤ 3 cảnh báo/ngày/luật) kèm allowlist, không dùng nhãn.
- Gộp mọi luật: LANL validation 11/97 tài khoản (19,75 cảnh báo/ngày), test (đã xem) 2/26; CERT validation 7/25 insider.

### 11.2 Điểm rủi ro luật + ML (`platform/risk/`)
- R(ngày) = R(hôm trước) × decay + Σ điểm luật (trọng số mức độ × hệ số độ ồn, gộp trùng theo luật/thực thể/ngày) + điểm ML; tham số chọn trên validation.
- LANL gộp (25 tài khoản + tài khoản liên quan của 5 máy nguồn/ngày): validation 94/97 tài khoản với 44,8 tài khoản/ngày (mốc chỉ ML: 94/97 với 47/ngày); test (đã xem) 16/26 (mốc: 12/26). Phần tăng đến từ hàng đợi máy nguồn.
- CERT 5 nhân viên/ngày: luật + ML bằng chỉ ML (validation 12/25, test đã xem 27/54).

### 11.3 Playbook và D3FEND (`platform/playbook/`)
- LANL: chuỗi lan truyền từ máy nguồn (tài khoản liên quan, máy bước 1–2), độ tin cậy so với chuỗi gặp ở train. CERT: dòng thời gian nội gián 4 pha, đánh dấu bước mới so với 30 ngày trước.
- Mỗi hành động gắn mã D3FEND, kiểm tra tự động với ánh xạ chính thức. Playbook chỉ đề xuất, không tự thực thi.
- LANL validation: đề xuất chặn 20/37 incident độc hại, 7,4% incident lành tính; chuỗi precision 0,75, recall 0,77. Test (đã xem): 0/13.
- CERT: validation 10/33, test (đã xem) 27/59 incident độc hại được đề xuất chặn.

### 11.4 Duyệt hai người và vòng IOC (`platform/api/approval.py`, `platform/rules/ioc.py`)
- Hành động có tác động: analyst gửi duyệt → lead duyệt/từ chối; người duyệt phải khác người đề xuất và người gửi. Mọi bước ghi vào `soc-audit`.
- Lead duyệt "chặn máy nguồn" → IOC trong `soc-ioc` → luật IOC bắt hoạt động từ máy đó, từ ngày đầu tiên sau lúc có hiệu lực.
- Mô phỏng phát lại, validation: nếu lead chỉ duyệt đúng, 1 máy IOC bắt 113/113 tài khoản-ngày red team quay lại (87 không có trong hàng đợi), 4,2 cảnh báo lành tính/ngày; nếu duyệt tất cả, 2.051,6 cảnh báo lành tính/ngày. Bước lead duyệt là cần thiết.

### 11.5 Thời gian phát hiện và phản ứng (`platform/risk/soc_times_v3.py`)

| tập | mức | phát hiện | MTTD trung vị |
|---|---|---|---|
| validation | LANL, tài khoản | 95/97 | 10,14 giờ |
| validation | CERT r4.2, insider | 13/25 | 14,28 giờ |
| test (đã xem) | LANL, tài khoản | 7/26 | 10,13 giờ |
| test (đã xem) | CERT r4.2, insider | 28/54 | 15,50 giờ |

- MTTD theo incident dài hơn MTTD theo alert giờ (0,5–1,6 giờ) vì điểm rủi ro tính theo ngày: incident chỉ hiện ra ở cuối ngày.
- MTTA, MTTR và thời gian chờ lead tính từ kết luận của analyst và lượt duyệt của lead theo giờ phát lại (`approval.response_times`, hiện trên dashboard). Chưa có incident nào được xử lý nên chưa có số; không tự tạo số liệu.

## Nguồn số liệu

Mọi số liệu được sinh tự động trong `ml/reports/`:
- LANL: `lanl_userday_v2.md`, `risk_incidents.md`, `pivot.md`, `lanl_rarity_diag.md`, `soc_times.md`, `summary.md`, `robustness.md`, `bootstrap.md`;
- CERT: `cert2.md`;
- Agent: `agent_eval.md`;
- Incident cho điều tra: `incident_alerts.json` (`incident_alerts.py`);
- Mở rộng SOC: `rules_eval.md`, `risk_v3.md`, `playbook_eval.md`, `ioc_replay.md`, `soc_times_v3.md`;
- Bảng kết quả cuối: `final_results.md`.

Chạy demo: `powershell -ExecutionPolicy Bypass -File .\platform\demo.ps1`, rồi mở http://127.0.0.1:8000 và đăng nhập. Lần đầu script hỏi tạo tài khoản admin (mật khẩu từ 10 ký tự, chỉ lưu bản băm trong `platform/api/users.json`, không vào git).

Bằng chứng đóng băng: `ml/FROZEN.md`, `ml/FROZEN.sha256`, `ml/freeze_proof/`.
