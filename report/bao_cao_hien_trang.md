# Báo cáo hiện trạng dự án SOC/UEBA

Cập nhật: 11/11/2026, 21:20 · Repo chỉ trên máy local (nhánh `feat/ml-pipeline`, không có remote) · Mô hình đóng băng ở commit `bed7bf5` (19:33:40), có dấu thời gian FreeTSA lúc 21:15:01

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

**Điểm yếu lớn nhất:** mọi số test hiện đều là "đã xem". Mô hình đã được đóng băng, có dấu thời gian của bên thứ ba, để chạy **test sạch trên CERT r5.2**, bộ dữ liệu chưa từng dùng. Test này đang chờ tải và giải nén dữ liệu.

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
| Rule | 6 rule kiểu Sigma | `platform/rules/` |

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
R_u(ngày) = R_u(ngày trước) × 0,5 + điểm ML. Mỗi ngày đưa ra 25 user rủi ro cao nhất cùng 5 máy bàn đạp. Tham số chọn trên validation. Trên LANL, rule không đóng góp gì: dùng một mình chỉ bắt 0/97.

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
5. **Rule không đủ.** Trên LANL, rule một mình bắt 0/97 tài khoản. Giá trị của rule nằm ở việc gắn nhãn cho alert, không ở phát hiện.

## 6. Hệ thống vận hành (web)

- **Đăng nhập:** mật khẩu băm scrypt; 3 vai trò: viewer chỉ xem, analyst quyết định và chạy Agent, admin chạy lại Agent.
- **Bảo vệ:** CSRF, CSP, khoá tài khoản sau 5 lần sai, nhật ký truy cập chỉ ghi thêm.
- **Hàng đợi:** **Incidents** là tab mặc định (user rủi ro cao và máy bàn đạp của ngày gần nhất đã kết thúc); Hourly priority và Hourly watchlist (alert theo giờ) là tab phụ. Bấm vào user trong Incidents để mở trang điều tra.
- **Thẻ chỉ số:** INCIDENTS (số incident của ngày gần nhất), HOURLY PRIORITY, OPEN, ANALYZED BY AGENT.
- **Trang điều tra:** ô "Daily incident" (hạng, điểm rủi ro, điểm ML của cả ngày, rule), bằng chứng/IOC của giờ neo, đường đi đăng nhập, AI Agent, quyết định và nhật ký.
- **Tra log và phát lại:** phát lại log theo giờ; web chỉ thấy dữ liệu trước mốc giờ phát lại.
- **Chỉ số SOC:** MTTD, MTTA, MTTR theo giờ phát lại.
- **Kiểm thử:** logic 35 test, Agent 12, bảo mật 10, rule, kiểm thử API đầu-cuối, bấm thử trên trình duyệt 22/22 (gồm mở incident và trang điều tra incident).

## 7. Tuân thủ giấy phép dữ liệu

Dữ liệu CERT chỉ nằm trên máy local, ngoài repo. Repo chỉ chứa chỉ số tổng hợp, không chứa danh sách user hay sự kiện, theo đúng giấy phép của bộ dữ liệu.

## 8. Đang làm: test sạch

Mô hình, ngưỡng, chỉ số và tiêu chí đạt đã được ghi vào `ml/FROZEN.md` và commit (`bed7bf5`, lúc 19:33:40) trước khi tải bất kỳ dữ liệu test sạch nào.

**Bằng chứng đóng băng** (`ml/freeze_proof/`):
- Lịch sử git local có thể sửa được, nên thời điểm đóng băng được xác nhận thêm bởi bên thứ ba.
- `ml/FROZEN.sha256` chứa mã băm SHA-256 của `FROZEN.md`, 14 file code và file mô hình. Code được băm từ nội dung lưu trong git, nên không lệch khi đổi kiểu xuống dòng.
- FreeTSA ký dấu thời gian RFC 3161 cho danh sách này lúc **2026-11-11 14:15:01 GMT (21:15:01 giờ Việt Nam)**. Lúc đó dữ liệu CERT r5.2 chưa tải xong. Chỉ mã băm được gửi đi.
- Kiểm tra bằng OpenSSL cho kết quả `Verification: OK`. Hướng dẫn tự kiểm tra nằm trong `ml/freeze_proof/README.md`, có thể chạy trực tiếp khi bảo vệ.

| Test sạch | Dữ liệu | Trạng thái |
|---|---|---|
| CERT r5.2 | 2.000 nhân viên, 4 kịch bản (kịch bản 4 là kịch bản mới) | Đang tải: 7,3/11,1 GB, sau đó khoảng 2 giờ giải nén; còn phải viết phần đọc định dạng r5.2 |
| Log công cụ tấn công chèn vào LANL ngày 30–57 | Mẫu OTRF | **Tạm dừng.** Có thể thay bằng log thật từ lab tự tấn công (Winlogbeat, `ecs_to_auth.py`) |

Test sạch chạy đúng một lần. Báo cáo đủ mọi kịch bản, kể cả kịch bản bắt kém.

## 9. Hạn chế

- **Chỉ phát hiện bất thường:** mọi IOC là ứng viên, cần analyst xác minh.
- **LANL chỉ có một kẻ tấn công:** 94% sự kiện red team đi ra từ máy C17693.
- **Số test hiện tại đều đã xem:** kết luận chính chờ test sạch.
- **CERT KB2 còn yếu:** 3/25.
- **Chỉ có log xác thực** (với LANL): không có log tiến trình hay mạng để xác nhận.
- **Phát lại, không phải thời gian thực:** web mô phỏng vận hành bằng cách phát lại log lịch sử.
- **Agent mới được đo trên alert theo giờ:** chưa đo lại trên 547 alert incident. Đo khoảng 30 incident tốn chừng 30.000–40.000đ phí API.
- **Giờ neo là một giờ:** incident tính theo cả ngày, nhưng trang điều tra và Agent xem chi tiết giờ có điểm cao nhất. Các giờ khác trong ngày xem qua tra log.

## 10. Việc tiếp theo

1. Chạy test sạch CERT r5.2 ở mục 8 (đúng một lần).
2. Đo lại Agent trên alert incident (nếu đồng ý chi phí API).
3. Viết báo cáo 7 chương theo mẫu của trường, làm slide, tập dượt bảo vệ.
4. Tuỳ chọn: lab tự tấn công (domain controller, Kali, Winlogbeat) làm test sạch cho phiên bản sau; CERT r6.2.
5. Sau khi bảo vệ: đổi mật khẩu elastic và API key Stali.

## Nguồn số liệu

Mọi số liệu được sinh tự động trong `ml/reports/`:
- LANL: `lanl_userday_v2.md`, `risk_incidents.md`, `pivot.md`, `lanl_rarity_diag.md`, `soc_times.md`, `summary.md`, `robustness.md`, `bootstrap.md`;
- CERT: `cert2.md`;
- Agent: `agent_eval.md`;
- Incident cho điều tra: `incident_alerts.json` (`incident_alerts.py`).

Chạy demo: `powershell -ExecutionPolicy Bypass -File .\platform\demo.ps1`, rồi mở http://127.0.0.1:8000 và đăng nhập. Lần đầu script hỏi tạo tài khoản admin (mật khẩu từ 10 ký tự, chỉ lưu bản băm trong `platform/api/users.json`, không vào git).

Bằng chứng đóng băng: `ml/FROZEN.md`, `ml/FROZEN.sha256`, `ml/freeze_proof/`.
