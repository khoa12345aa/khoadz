# Báo cáo hiện trạng dự án SOC/UEBA

Cập nhật: 11/11/2026 · Nhánh `feat/ml-pipeline` (chỉ trên máy local) · Mô hình đóng băng ở commit `0be10c6`

## Tóm tắt

Hệ thống giám sát và phân tích hành vi người dùng (UEBA) cho SOC, đánh giá trên hai bộ dữ liệu khác nhau:
- **LANL**: log xác thực thật của một mạng nội bộ, 58 ngày, kèm một đợt red team;
- **CERT r4.2**: 1.000 nhân viên giả lập, 5 nguồn log, 70 insider.

Hệ thống phát hiện **bất thường** bằng ML không giám sát. Mô hình không học từ nhãn tấn công. Kết quả được gom thành incident theo điểm rủi ro, đi kèm bằng chứng và IOC. AI Agent giải thích từng incident, còn analyst là người quyết định.

Kết quả chính:

| Bộ dữ liệu | Validation (dùng để chọn) | Test (đã xem) |
|---|---|---|
| LANL theo user-ngày | PR-AUC 0,231 (gấp 191 lần ngẫu nhiên) | PR-AUC 0,043 (140 lần); 14/26 tài khoản ở ngưỡng |
| LANL: incident (25 user + 5 máy/ngày) | 94/97 tài khoản | 12/26 tài khoản, 30 incident/ngày |
| CERT r4.2 | PR-AUC 0,113 | PR-AUC 0,046 (11,9 lần); 29/52 insider ở 5 mục/ngày |

**Điểm yếu lớn nhất:** mọi số test hiện đều là "đã xem". Mô hình đã được đóng băng để chạy hai **test sạch**: CERT r5.2, và log của công cụ tấn công thật chèn vào LANL. Hai test này đang chuẩn bị dữ liệu.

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

| Cách | Validation | Test (đã xem) | Bản trên GitHub (test) |
|---|---|---|---|
| User-ngày v2, PR-AUC | **0,231** | 0,043 | 0,087 |
| Tài khoản bắt ở ngưỡng | 77/97 (86 alert/ngày) | 14/26 (108 alert/ngày) | 13/26 (115/ngày) |
| Máy bàn đạp, 5 máy/ngày | 93/97 | 8/26 | 10/26 |
| Incident: 25 user + 5 máy | 94/97 (30/ngày) | **12/26** (30/ngày) | 13/26 (25/ngày) |
| Incident + theo dõi máy 7 ngày (thiết kế sau test) | 94/97 (42,8/ngày) | 19/26 (45,7/ngày) | 26/26 (khoảng 39/ngày) |

- So với bản 1 (độ hiếm tuyệt đối, không cách ly), v2 hơn rõ trên cả validation và test (bootstrap CI > 0).
- **MTTD trên test:** alert xuất hiện trung vị 0,85 giờ sau sự kiện tấn công đầu tiên trong ngày.

### 4.2 CERT r4.2

| | Validation | Test (đã xem) |
|---|---|---|
| PR-AUC (lift) | 0,113 | 0,046 (11,9 lần) |
| Insider bắt, 5 mục/ngày | | 29/52: KB1 21/22, KB2 3/25, KB3 5/5 |
| Alert/ngày ở ngưỡng | | 2,1 (bắt 27/52) |

- Bootstrap trên test: hơn bản trước (V0 ECOD) và hơn baseline đếm hoạt động (CI > 0).
- Bản trên GitHub đạt 38/52. Khoảng cách gần như nằm hết ở KB2, kịch bản lấy dữ liệu dần dần qua nhiều tuần.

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
- **Hàng đợi:** Priority, Watchlist, **Incidents** (user rủi ro cao và máy bàn đạp).
- **Trang điều tra:** bằng chứng/IOC, đường đi đăng nhập, AI Agent, quyết định và nhật ký.
- **Tra log và phát lại:** phát lại log theo giờ; web chỉ thấy dữ liệu trước mốc giờ phát lại.
- **Chỉ số SOC:** MTTD, MTTA, MTTR theo giờ phát lại.
- **Kiểm thử:** logic 35 test, Agent 12, bảo mật 10, bấm thử trên trình duyệt 20/20.

## 7. So với bản trên GitHub

| | Bản này | Bản GitHub |
|---|---|---|
| LANL validation | **0,231** | 0,170 |
| LANL test | 0,043 | **0,087** |
| Máy bàn đạp / incident | Ngang | Ngang |
| CERT test (5 mục/ngày) | 29/52 | **38/52** |
| AI Agent | **Có, đã đo** | Đã bỏ |
| Kiểm chứng (bootstrap, nhân quả, đóng băng) | **Chặt hơn** | |
| Giấy phép CERT | **Chỉ commit chỉ số tổng hợp** | Đưa dữ liệu dẫn xuất lên GitHub |

Ở cả hai bản, các phần sửa cho LANL đều được làm sau khi chẩn đoán test, nên số test của cả hai đều không hoàn toàn khách quan.

## 8. Đang làm: test sạch

Mô hình, ngưỡng, chỉ số và tiêu chí đạt đã được ghi vào `ml/FROZEN.md` và commit (`0be10c6`) trước khi có dữ liệu test.

| Test sạch | Dữ liệu | Trạng thái |
|---|---|---|
| CERT r5.2 | 2.000 nhân viên, 4 kịch bản (kịch bản 4 là kịch bản mới) | Đang tải (11,1 GB), sau đó giải nén |
| Log công cụ tấn công thật chèn vào LANL ngày 30–57 | 7 mẫu OTRF: PsExec, WMI, PowerShell Remoting, pass-the-hash, pass-the-ticket, PurpleSharp AD playbook | Đã tải; 2 mẫu khác bị phần mềm diệt virus chặn nên bỏ; đang viết bước chuyển đổi |

Hai test chạy đúng một lần. Báo cáo đủ mọi kịch bản, kể cả kịch bản bắt kém.

## 9. Hạn chế

- **Chỉ phát hiện bất thường:** mọi IOC là ứng viên, cần analyst xác minh.
- **LANL chỉ có một kẻ tấn công:** 94% sự kiện red team đi ra từ máy C17693.
- **Số test hiện tại đều đã xem:** kết luận chính chờ test sạch.
- **CERT KB2 còn yếu:** 3/25.
- **Chỉ có log xác thực** (với LANL): không có log tiến trình hay mạng để xác nhận.
- **Phát lại, không phải thời gian thực:** web mô phỏng vận hành bằng cách phát lại log lịch sử.
- **Trang điều tra trên web vẫn dùng mô hình theo giờ:** mô hình user-ngày mới chỉ hiện ở tab Incidents.

## 10. Việc tiếp theo

1. Hoàn thành hai test sạch ở mục 8.
2. Viết báo cáo 7 chương theo mẫu của trường, làm slide, tập dượt bảo vệ.
3. Tuỳ chọn: lab tự tấn công (domain controller, Kali, Winlogbeat) làm test sạch cho phiên bản sau; CERT r6.2.
4. Sau khi bảo vệ: đổi mật khẩu elastic và API key Stali.

## Nguồn số liệu

Mọi số liệu được sinh tự động trong `ml/reports/`:
- LANL: `lanl_userday_v2.md`, `risk_incidents.md`, `pivot.md`, `lanl_rarity_diag.md`, `soc_times.md`, `summary.md`, `robustness.md`, `bootstrap.md`;
- CERT: `cert2.md`;
- Agent: `agent_eval.md`.

Lịch sử chi tiết các phiên bản: `report/bao_cao_du_an.md`.
