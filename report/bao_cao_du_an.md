# Báo cáo dự án SOC/UEBA trên dữ liệu LANL

Cập nhật: 11/11/2026 · Nhánh `feat/ml-pipeline`, commit `3cb6515`

Hệ thống phát hiện **hành vi xác thực bất thường** trên log LANL, rút bằng chứng theo từng cặp máy và dùng AI Agent để giải thích, còn quyết định cuối cùng thuộc về analyst. Trên validation, mô hình đạt PR-AUC 0,211, gấp 117 lần ngẫu nhiên. Trên test, hàng đợi Priority bắt được 7/34 user-ngày có red team với khoảng 10 mục mỗi ngày, nhưng chưa vượt được baseline chỉ đếm số sự kiện.

Hệ thống là **phát hiện bất thường**, không phải phát hiện tấn công: mô hình không học từ nhãn tấn công, nhãn red team chỉ dùng để chọn cấu hình trên validation và để đánh giá.

---

## 1. Tổng quan hệ thống

```
auth.txt.gz (LANL, 58 ngày)
   │  lanl_load_auth.py: lấy mẫu user, lọc 30 ngày đầu
   ▼
Bảng sự kiện (17 triệu dòng, 2.368 user)
   │  features.py: tổng hợp theo user × giờ
   ▼
Feature hành vi (48 feature)
   │  train.py: baseline + độ hiếm + ECOD + Isolation Forest
   ▼
Điểm bất thường 0–1 cho từng cửa sổ
   │  export_alerts.py: ngưỡng alert
   ▼
Elasticsearch (alerts-ueba, lanl-auth)
   │  FastAPI (platform/api)
   ▼
Bước Bằng chứng và IOC ─► AI Agent (giải thích) ─► Analyst quyết định trên web
```

| Thành phần | Công nghệ | Vị trí |
|---|---|---|
| Lưu trữ log và alert | Elasticsearch, Kibana 9.5.3 trên Ubuntu | index `lanl-auth`, `alerts-ueba` |
| Pipeline ML | Python, pandas, scikit-learn, PyTorch | `ml/src/` |
| Rule | 6 rule kiểu Sigma (YAML) | `platform/rules/` |
| API | FastAPI | `platform/api/` |
| Giao diện | HTML, JavaScript thuần | `platform/web/` |
| AI Agent | LangChain + Claude (`stali/claude-opus-5-5-medium` qua Stali) | `platform/agent/` |

---

## 2. Dữ liệu

**Nguồn:** bộ *Comprehensive, Multi-Source Cyber-Security Events* của Los Alamos National Laboratory: log xác thực thật của mạng nội bộ trong 58 ngày, kèm danh sách 749 sự kiện xâm nhập của một đợt red team được cho phép.

**Lấy mẫu:** giữ toàn bộ user có trong danh sách red team, 5% user thường (chọn cố định theo hash) và 0,2% tài khoản máy. Lý do là tài nguyên: toàn bộ file có khoảng 1,05 tỉ dòng.

**Chia theo thời gian, không xáo trộn:**

| Phần | Ngày | Cửa sổ user × giờ | Cửa sổ có red team | Dùng để |
|---|---|---|---|---|
| Khởi động | 0–1 | | | Tạo lịch sử ban đầu, không chấm điểm |
| Train | 2–7 | 60.877 | 18 | Học baseline và mô hình, không dùng nhãn |
| Validation | 8–19 | 121.526 | 219 (134 user-ngày, 97 user) | Chọn tham số và phiên bản |
| Test | 20–29 | 110.581 | 39 (34 user-ngày, 26 user) | Đánh giá cuối |
| Vận hành | 30–57 | 786.109 (mẫu mở rộng) | Không có nhãn | Đo lượng việc của analyst |

Tỉ lệ cửa sổ có red team: 0,180% trên validation và 0,035% trên test. Giai đoạn ngày 30–57 dùng mẫu mở rộng gồm thêm 5% user mới chưa từng có trong baseline.

---

## 3. Mô hình

### 3.1 Feature hành vi

Mỗi user được tóm thành một vector cho mỗi giờ, tổng cộng 48 feature:

| Nhóm | Số feature | Ví dụ |
|---|---|---|
| Khối lượng | 4 | số sự kiện, số và tỉ lệ thất bại |
| Máy | 6 | số máy đích, máy nguồn, máy đích mới, máy nguồn mới |
| Kiểu xác thực | 3 | tỉ lệ Kerberos, NTLM, Negotiate |
| Kiểu logon | 6 | Network, Interactive, RemoteInteractive, Service… |
| Hướng xác thực | 4 | LogOn, LogOff, TGS, TGT |
| Thời gian | 3 | tỉ lệ ngoài giờ, giờ trong ngày (sin, cos) |
| Giống máy (bot) | 6 | khoảng cách giữa sự kiện, số sự kiện mỗi phút lúc cao điểm |
| Lệch so với baseline | 12 | `dev_*`: độ lệch của 12 chỉ số so với chính user |
| Độ hiếm | 4 | độ hiếm lớn nhất của máy nguồn, máy đích; số máy hiếm |

### 3.2 Baseline thống kê

- Học từ train, 1.439 user, 12 chỉ số. Các chỉ số đếm được lấy log1p.
- Mỗi user có trung bình, độ lệch chuẩn (sàn 0,25) và khoảng tứ phân vị.
- 8 nhóm tương đồng chia bằng KMeans theo hồ sơ hành vi. User có dưới 10 cửa sổ trong train hoặc user mới thì so với nhóm.
- Chỉ xét lệch tăng. Với cửa sổ thuộc train, độ lệch tính kiểu leave-one-out để không tự so với chính nó.
- Bảng này cố định sau khi train và được xuất ra `ml/reports/baseline.json` cho web và Agent.

### 3.3 Độ hiếm có tần suất và cách ly

- Đếm số lần mỗi user dùng từng máy trong các đăng nhập từ xa. Số đếm giảm một nửa sau mỗi 7 ngày.
- Máy chưa dùng hoặc lâu không dùng thì độ hiếm cao, nên kẻ tấn công quay lại máy cũ vẫn bị coi là lạ.
- **Cách ly:** cửa sổ có điểm thống kê vượt phân vị 99,5% của train vẫn được chấm, nhưng không được cộng vào lịch sử, để không "dạy" hệ thống coi hành vi bị nghi là bình thường.

### 3.4 Mô hình phát hiện và ngưỡng

| Mô hình | Dữ liệu vào | Vai trò |
|---|---|---|
| ECOD | Toàn bộ 48 feature | Cộng độ hiếm theo phân phối của từng feature, không có tham số cần chỉnh |
| Isolation Forest | 20 feature nhóm di chuyển ngang (máy, NTLM, độ lệch, độ hiếm) | 200 cây, `max_samples` 256, chọn trên validation |
| **Điểm cuối** | | Trung bình điểm ECOD và IF sau khi chuẩn hoá theo phân phối train, rồi quy về 0–1 |

Các mô hình chỉ để so sánh: Autoencoder, baseline thống kê, rule, và Random Forest có giám sát (cận trên tham khảo).

**Ngưỡng alert:**
- Điểm ≥ 0,995, tức cao hơn 99,5% cửa sổ của train.
- Hoặc điểm ≥ 0,99 **và** trong giờ đó có ít nhất một cặp máy mới với user đăng nhập NTLM thành công. Ngưỡng 0,99 được chọn trên validation (mục 5.6).

### 3.5 Rule

6 rule kiểu Sigma, chỉ dùng để **gắn nhãn** alert, không cộng vào điểm và không tự tạo alert:

| Rule | Điều kiện trong một giờ |
|---|---|
| Successful Login After Multiple Failures | ≥ 5 thất bại, tỉ lệ thất bại ≥ 20%, có thành công |
| Multiple Login Failures | ≥ 10 thất bại |
| Rapid Multi-Host Access | ≥ 10 máy đích và lệch ≥ 3 độ lệch chuẩn so với user |
| Multiple New Destination Hosts Anomaly | ≥ 3 máy đích lần đầu |
| NTLM Network Logon | > 50% NTLM và > 50% network logon, ≥ 3 sự kiện |
| Off-Hours Login from New Source Host | > 50% ngoài giờ và có máy nguồn mới |

### 3.6 Bằng chứng và IOC

Mô hình chỉ biết một giờ là bất thường. Bước này quay lại log của đúng giờ đó, không gọi LLM, và rút ra:
- Các cặp máy nguồn → đích mới với user, kiểu xác thực, số lần, thành công hay thất bại.
- Cặp máy cũ nhưng lần đầu dùng NTLM, và các lần đăng nhập bằng danh tính khác.
- IOC ứng viên (máy nguồn, máy đích, tài khoản), kèm lý do.
- **Mức ưu tiên:** "Priority" khi có ít nhất một cặp máy mới đăng nhập NTLM thành công, ngưỡng K = 1 chọn trên validation.

### 3.7 AI Agent

- Model `stali/claude-opus-5-5-medium` qua cổng Stali, khung LangChain, tối đa 4 vòng gọi công cụ.
- 6 công cụ chỉ đọc: bằng chứng, log trong giờ alert, lịch sử user, so sánh baseline, alert cũ của user (bộ nhớ theo user), tra MITRE.
- Trả về: tóm tắt, giải thích, độ tin cậy, đề xuất, có cần người duyệt hay không. Kết quả được lưu vào alert, mở lại không gọi model lần nữa.
- **Chống rò rỉ:** mọi truy vấn đi qua một lớp kiểm tra, chặn truy vấn đọc quá thời điểm alert hoặc chạm trường `redteam`, và ghi lại toàn bộ truy vấn.
- Agent **không tự hành động** và không đổi trạng thái alert.

---

## 4. Quy trình

### 4.1 Huấn luyện và đánh giá

1. `lanl_load_auth.py`: đọc LANL, lấy mẫu, lọc 30 ngày đầu.
2. `features.py`: tạo feature theo user × giờ, bỏ 2 ngày khởi động.
3. `train.py --train-end-day 8 --val-end-day 20`: học baseline, tính độ lệch, độ hiếm có cách ly, train ECOD và IF, chọn tham số IF trên validation.
4. `evaluate.py`: so sánh các phương pháp, ablation theo nhóm feature.
5. `pair_eval.py`: chọn ngưỡng cho tín hiệu cặp máy trên validation, kiểm tra lượng việc trên ngày 30–44.
6. `export_alerts.py --pair-score 0.99`: xuất alert vào Elasticsearch, rồi `backfill_priority.py` tính mức ưu tiên.
7. `robustness.py`, `bootstrap_compare.py`, `summary.py`: phân tích độ tin cậy và bảng tổng hợp.

### 4.2 Kỷ luật đánh giá

- Mô hình không học từ nhãn tấn công. Nhãn chỉ dùng để chọn trên validation và để đánh giá.
- Mỗi thay đổi đều **chốt tiêu chí trước khi chạy**, chọn trên validation hoặc ngày 30–44, rồi mới đo phần khoá.
- Test (ngày 20–29) không dùng để chọn cấu hình. Tuy vậy, các phiên bản trước đã xem khoảng ngày 12–29, nên test không hoàn toàn mới.
- Ngày 45–57 đã được dùng hai lần để đo (giảm noise và ngưỡng 0,99).

### 4.3 Vận hành trên web

1. **Hàng đợi:** tab Priority gộp theo user-ngày, nặng và mới nhất ở trên. Tab Watchlist chứa các alert còn lại.
2. **Điều tra một alert:** xem Bằng chứng và IOC, đường đi đăng nhập, rồi bấm Run Agent nếu cần giải thích.
3. **Quyết định:** "Confirm suspicious" hoặc "False positive", kèm ghi chú vào nhật ký. Hệ thống chỉ ghi nhận, không tác động lên tài khoản hay máy.
4. **Tra log:** lọc log gốc theo trường và khung giờ để kiểm chứng.
5. **Phát lại:** đồng hồ phát lại LANL theo giờ, web chỉ thấy dữ liệu trước mốc đó. Đây là mô phỏng vận hành, không phải thu log thời gian thực.

---

## 5. Chỉ số đo được

### 5.1 Mô hình (điểm bất thường, trước ngưỡng)

| Chỉ số | Validation | Test |
|---|---|---|
| PR-AUC | 0,211 | 0,012 |
| Lift so với ngẫu nhiên | 117 lần | 33 lần |
| ROC-AUC (chỉ tham khảo) | 0,986 | 0,976 |
| PR-AUC mức user | 0,530 | 0,188 |

ROC-AUC luôn cao khi dữ liệu mất cân bằng mạnh, nên số chính là PR-AUC, lift, precision và recall.

**So sánh phương pháp (PR-AUC):**

| Phương pháp | Validation | Test |
|---|---|---|
| Isolation Forest (nhóm di chuyển ngang) | 0,260 | 0,011 |
| **Kết hợp ECOD + IF (đang dùng)** | **0,211** | **0,012** |
| ECOD | 0,164 | 0,013 |
| Baseline thống kê | 0,105 | 0,004 |
| Chỉ rule | 0,040 | 0,001 |
| Chỉ đếm `n_events` | 0,012 | 0,013 |

**Xem K cửa sổ điểm cao nhất mỗi ngày (precision):**

| Phương pháp | Validation P@25 | Test P@10 | Test P@25 |
|---|---|---|---|
| Kết hợp ECOD + IF | 13,7% | 1,0% | 1,2% |
| Chỉ đếm `n_events` | 4,3% | 4,0% | 2,0% |
| Ngẫu nhiên | 0,18% | 0,04% | 0,04% |

Trên test, `n_events` thắng hoàn toàn nhờ một user (U66, khoảng 8.000 sự kiện mỗi giờ). Bỏ U66 thì PR-AUC của mô hình là 0,009, còn của `n_events` là 0,0014.

### 5.2 Alert

| Chỉ số | Validation | Test |
|---|---|---|
| Số alert | 471 | 325 |
| Alert trúng red team | 109 | 7 |
| Precision | 23,1% | 2,2% |
| Recall theo cửa sổ | 109/219 (49,8%) | 7/39 (17,9%) |
| F1 | 0,32 | 0,04 |
| FPR trên cửa sổ bình thường | 0,298% | 0,288% |

### 5.3 Hàng đợi Priority (thứ analyst thực sự xem)

| Chỉ số | Validation | Test |
|---|---|---|
| Mục mỗi ngày | 14,3 | 9,9 |
| Mục có red team | 69/172 (40,1%) | 7/99 (7,1%) |
| Recall theo user-ngày | 69/134 (51,5%) | 7/34 (20,6%) |

**Ở cùng lượng việc với ngưỡng cũ 0,995** (mỗi ngày lấy đúng số mục bản cũ có):

| Tập | Số mục | Ngưỡng cũ | Ngưỡng 0,99, cắt cùng số mục |
|---|---|---|---|
| Validation | 110 | 53 có red | 54 có red |
| Test | 44 | 4 có red | 4 có red |

Ngưỡng 0,99 tăng recall bằng cách **tăng lượng việc**, không phải bằng cách xếp hạng tốt hơn.

### 5.4 Đóng góp của ML và rule (alert ở ngưỡng 0,995)

| Cách | Validation: precision / recall | Test: precision / recall |
|---|---|---|
| Chỉ ML | 21,7% / 36,5% | 1,6% / 10,3% |
| Chỉ rule | 8,4% / 33,3% | 0,3% / 5,1% |
| ML hoặc rule | 9,6% / 45,7% | 0,6% / 12,8% |
| ML và rule | 27,0% / 24,2% | 0,8% / 2,6% |

### 5.5 Lượng việc khi vận hành (ngày 30–57, không có nhãn)

| Giai đoạn | Alert mỗi ngày | Mục Priority mỗi ngày |
|---|---|---|
| Ngày 30–44 | 32,8 | 8,5 |
| Ngày 45–57 | 28,2 | 8,6 |

Số alert không tăng theo thời gian dù baseline chỉ học từ ngày 2–7. Với user mới chưa có baseline, tỉ lệ cửa sổ thành alert thấp hơn: 0,079% so với 0,184% ở user đã có.

### 5.6 Chọn ngưỡng cho tín hiệu cặp máy

Tiêu chí chốt trước: bắt nhiều user-ngày red team nhất trên validation, với điều kiện ngày 30–44 không quá 10 mục mỗi ngày.

| Ngưỡng điểm | User-ngày red, validation | Mục/ngày, validation | Mục/ngày, ngày 30–44 |
|---|---|---|---|
| 0 (luật chạy độc lập) | 123/134 (91,8%) | 26,2 | 24,7 |
| 0,95 | 113/134 (84,3%) | 24,2 | 21,2 |
| 0,98 | 93/134 (69,4%) | 19,5 | 14,0 |
| **0,99 (chọn)** | **74/134 (55,2%)** | **14,3** | **8,5** |
| 0,995 (trước đây) | 56/134 (41,8%) | 9,2 | 5,0 |

Bảng này đếm user-ngày theo định nghĩa rộng (ngày đó của user có red team ở bất kỳ giờ nào). Bảng 5.3 dùng định nghĩa chặt hơn (chính giờ trong hàng đợi có red team).

### 5.7 AI Agent và bước Bằng chứng

Đo trên 59 lượt gọi: 15 alert đúng và 15 báo nhầm trên validation, 4 đúng và 10 báo nhầm trên test, cộng 5 alert chạy lặp 4 lần. Tập đo được cố ý cân bằng nên precision cao hơn thực tế. Lần đo này dùng bộ 256 alert trước khi thêm ngưỡng 0,99.

| Cách quyết định | Validation: precision / recall | Test: precision / recall |
|---|---|---|
| Agent kết luận "nghi tấn công" | 100% / 60% | 100% / 25% |
| Luật: alert critical | 75% / 60% | 50% / 25% |
| Luật: có cặp máy mới dùng NTLM | 83% / 100% | 80% / 100% |

| Chỉ số khác | Kết quả |
|---|---|
| Bằng chứng đưa cạnh tấn công vào top 3 | 72/80 alert khớp nhãn trên validation |
| Agent bám dữ liệu | Máy nhắc tới: 447/447 có thật. Con số: 1.194/1.220 khớp |
| Độ ổn định | 4/5 alert giữ nguyên kết luận qua 4 lần chạy |
| Rò rỉ | 0/59 lượt có truy vấn vượt thời điểm alert |
| Chi phí | Khoảng 17.000 token, 19 giây, 2 vòng mỗi alert |

**Kết luận:** bước Bằng chứng là phần xếp ưu tiên chính. Agent thận trọng (khi nói "nghi tấn công" thì đúng, nhưng bỏ sót nhiều), nên giá trị của nó nằm ở phần giải thích, không ở kết luận.

---

## 6. Kiểm chứng độ tin cậy

### 6.1 Bootstrap theo user (khoảng tin cậy 95% của chênh lệch PR-AUC)

| So sánh | Validation | Test |
|---|---|---|
| Bản cuối vs bản trước | Hơn rõ (+0,066 đến +0,156) | Hơn rõ (+0,003 đến +0,014) |
| Bản cuối vs `n_events` | Hơn rõ (+0,127 đến +0,291) | Không phân biệt được (−0,020 đến +0,014) |
| Bản cuối vs baseline thống kê | Hơn rõ | Không phân biệt được |
| IF vs ECOD | IF hơn | Không phân biệt được |

### 6.2 Alert khớp nhãn có thật sự do tấn công gây ra?

Bỏ các dòng red team trong giờ alert rồi chấm lại bằng đúng pipeline. Nếu không còn là alert thì alert đó do chính tấn công gây ra.

| Alert | Dòng red | Điểm → sau khi bỏ | Còn là alert? | Hạng cạnh red trong bằng chứng |
|---|---|---|---|---|
| U3005, D26 15h | 5 | 0,9934 → 0,9671 | Không, do tấn công | 1/8 |
| U3406, D26 15h | 1 | 0,9921 → 0,9406 | Không, do tấn công | 1/10 |
| U655, D29 13h | 1 | 0,9959 → 0,9807 | Không, do tấn công | 1/14 |
| U66, D21 09h | 3 | 0,9956 → 0,9904 | Không, do tấn công | 1/47 |
| U66, D26 16h | 1 | 0,9971 → 0,9971 | Có, trùng hợp | 3/116 |
| U737, D27 14h | 1 | 0,9949 → 0,9949 | Có, trùng hợp | 5/26 |
| U737, D29 12h | 5 | 0,9986 → 0,9985 | Có, trùng hợp | 1/30 |

**4/7 alert khớp nhãn thực sự do tấn công gây ra.** Bước Bằng chứng xếp cạnh tấn công đứng đầu ở 5/7 alert.

### 6.3 Vì sao test kém hơn validation

- Tỉ lệ cơ sở thấp hơn 5 lần (0,035% so với 0,180%), giải thích một phần mức giảm PR-AUC. Lift vẫn giảm từ 117 xuống 33 lần.
- Red team ở test thưa: trung vị 1 dòng tấn công trong cửa sổ khoảng 90 sự kiện. Tổng hợp theo giờ làm tín hiệu bị chìm.
- 23/26 user red team trên test đã có baseline riêng, nên tăng ngày train không giải quyết được vấn đề chính.
- 53% alert trên test có feature lệch nhất là "máy mới" (`new_src`, `new_dst`), nhưng chỉ 1 alert trong nhóm này trúng red team.

### 6.4 Ablation

Bỏ nhóm độ hiếm khỏi Isolation Forest làm ROC-AUC trên test giảm từ 0,982 xuống 0,913 và PR-AUC từ 0,011 xuống 0,006. Đây là nhóm feature đóng góp nhiều nhất.

---

## 7. Các phiên bản

| Phiên bản | Thay đổi chính | Chọn theo |
|---|---|---|
| v1 | Kết hợp IF, Autoencoder, thống kê, rule theo trọng số | Validation ngày 8–11 |
| v2 | Thêm 12 feature lệch baseline, sửa 2 rule ngưỡng tuyệt đối | Validation ngày 8–11 |
| v3 | ECOD + IF nhóm di chuyển ngang, độ hiếm, cách ly, validation mở rộng tới ngày 19 | Validation ngày 8–19 |
| v3 + cặp máy | Thêm alert khi điểm ≥ 0,99 và có cặp máy mới dùng NTLM | Validation + ngày 30–44 |

Trên cùng ngày 20–29, v3 hơn v2 rõ: PR-AUC từ 0,004 lên 0,012, alert trúng từ 2/383 lên 4/256.

---

## 8. Hạn chế

- **Chỉ phát hiện bất thường:** hệ thống không khẳng định được tấn công. Mọi IOC là ứng viên cần analyst xác minh.
- **Precision thấp:** trên test, hơn 90% mục trong hàng đợi là báo nhầm. Mẫu chỉ có 5–10% user thường, nên ngoài thực tế precision còn thấp hơn.
- **Test nhỏ và không hoàn toàn mới:** chỉ 39 cửa sổ red team của 26 user. Ngày 20–29 đã từng được các phiên bản trước xem.
- **Chưa vượt baseline đơn giản trên test:** không phân biệt được với `n_events`.
- **Tổng hợp theo giờ làm chìm tấn công nhỏ:** kiểu tấn công âm thầm vào máy quen gần như không thể phát hiện từ log xác thực.
- **Train ngắn và cố định:** chỉ 6 ngày, baseline thống kê không cập nhật theo thời gian.
- **Chỉ có log xác thực:** không có log tiến trình, mạng hay tệp để xác nhận.
- **Một đợt red team, một mạng:** chưa kiểm chứng trên kiểu tấn công khác hay môi trường khác.
- **Phát lại, không phải thời gian thực:** web mô phỏng vận hành bằng cách phát lại log lịch sử.

## 9. Hướng phát triển

- Tiêm kịch bản tấn công tự tạo và dấu vết công cụ thật (OTRF) vào nền LANL để đo phát hiện theo từng kiểu tấn công.
- Thêm feature theo cặp máy vào mô hình để cải thiện xếp hạng ở cùng lượng việc.
- Phát hiện máy bàn đạp (một máy có nhiều tài khoản lạ) tính trên toàn bộ dữ liệu.
- Cập nhật baseline định kỳ bằng cửa sổ trượt có cách ly.
- Thu log trực tiếp từ môi trường thật qua Winlogbeat và Filebeat, học baseline riêng cho môi trường đó.

---

## 10. Nguồn số liệu và cách tái lập

Mọi số liệu trong báo cáo được sinh tự động trong `ml/reports/`:

| File | Nội dung |
|---|---|
| `summary.md` | Bảng tổng hợp với mẫu số cố định (`summary.py`) |
| `metrics.md` | So sánh phương pháp, ablation (`evaluate.py`) |
| `robustness.md` | Tỉ lệ cơ sở, top-K, ML và rule, phép thử bỏ dòng red team (`robustness.py`) |
| `bootstrap.md` | Khoảng tin cậy 95% (`bootstrap_compare.py`) |
| `pair_signal.md` | Chọn ngưỡng tín hiệu cặp máy (`pair_eval.py`) |
| `noise.md` | Giảm noise ngày 30–57 (`noise_eval.py`) |
| `agent_eval.md` | Đo AI Agent (`platform/agent/eval_agent.py`) |
| `edge_diag.md`, `edge_score.md` | Thử điểm theo cặp máy (`edge_diag.py`, `edge_score.py`) |
| `pivot.md` | Máy bàn đạp trên toàn bộ LANL (`lanl_full_hosts.py`, `lanl_pivot.py`) |
| `soc_times.md` | MTTD (`soc_times.py`) |
| `cert.md` | Bộ thứ hai CERT r4.2 (`cert_load.py`, `cert_eval.py`) |

Chạy demo: `powershell -ExecutionPolicy Bypass -File .\platform\demo.ps1`, rồi mở http://127.0.0.1:8000 và đăng nhập. Lần đầu script hỏi tạo tài khoản admin.

---

## 11. Các cải thiện bổ sung

### 11.1 Thiên lệch do lấy mẫu

Mẫu giữ toàn bộ user red team và 5% user thường, nên mọi phép đếm "bao nhiêu user dùng máy này" trên mẫu đều lệch về máy red team dùng. Ví dụ, feature "số user mới trên máy nguồn trong 24 giờ" cho PR-AUC 0,44 trên validation. Khi chỉ đếm trên nhóm 5% chọn theo hash, con số này còn 0,012.

Để kiểm chứng, đã đọc toàn bộ 1,05 tỉ dòng LANL, đếm trên 19.267 tài khoản người, không lấy mẫu. Độ phổ biến máy đích tính trên toàn bộ dữ liệu cho ROC-AUC 0,947, gần bằng 0,945 của cách đếm theo hash. Vậy cách đếm theo hash là ước lượng đúng.

### 11.2 Điểm theo cặp máy (không áp dụng)

Thêm điểm của cạnh lạ nhất trong giờ vào mô hình. Biến thể được chọn đạt cả ba tiêu chí chốt trước trên validation: PR-AUC từ 0,215 lên 0,346, bootstrap CI [+0,06; +0,19]. Nhưng trên test, nó kém hơn mô hình hiện tại (0,0095 so với 0,0117), nên không áp dụng.

Nguyên nhân là hai tập chứa hai giai đoạn tấn công khác nhau:

| Cạnh red team | Validation | Test |
|---|---|---|
| Là cặp máy mới với user | 80,5% | 13% |
| Máy nguồn có user mới trong 24 giờ | 71% | 0% |

Validation là giai đoạn lan rộng, còn test là giai đoạn quay lại máy quen.

### 11.3 Máy bàn đạp trên toàn bộ LANL

Ý tưởng lấy từ bản trên GitHub; code viết lại. Với mỗi máy nguồn trong một ngày, đếm số tài khoản đăng nhập NTLM mà với chính họ máy đó là lạ (số đếm suy giảm < 1, bán rã 7 ngày). Con số này được chuẩn hoá theo tỉ lệ toàn mạng bằng phân phối Poisson. Cấu hình chốt trước: xem 5 máy mỗi ngày.

| Tập | Tài khoản phải xem/ngày | Tài khoản bắt | Ghép với hàng đợi Priority |
|---|---|---|---|
| Validation | 24,5 | 93/97 | 95/97 tài khoản, 32,8 mục/ngày |
| Test | 16,4 | 8/26 | **12/26** tài khoản (trước 5/26), 25,6 mục/ngày |
| Ngày 30–57 | 12–13 | không có nhãn | |

Mọi user-ngày bắt được đều qua đúng máy tấn công, không có lần nào do trùng hợp.

Hạn chế:
- Ý tưởng có sau khi đã chẩn đoán test, nên số test kém khách quan hơn số validation.
- Red team chỉ đi ra từ 4 máy nguồn (C17693 chiếm 94%), nên kết quả gần như đo một kẻ tấn công.

### 11.4 Chỉ số theo tài khoản

Định nghĩa giống bản trên GitHub: điểm user-ngày bằng điểm cao nhất trong ngày; một tài khoản tính là bắt được khi có ít nhất một user-ngày red team của nó được đưa ra.

| Tập | PR-AUC user-ngày | Alert: tài khoản bắt | Priority: tài khoản bắt | Top 25/ngày |
|---|---|---|---|---|
| Validation | 0,305 | 58/97 | 56/97 | 40/97 |
| Test | 0,035 | 8/26 | 5/26 | 6/26 |

Không so trực tiếp được với bản trên GitHub: mẫu chỉ có khoảng 9.100 user-ngày trên test, so với khoảng 110.000 của dữ liệu đầy đủ. Xem 25 mục/ngày trên mẫu dễ hơn nhiều so với trên dữ liệu đầy đủ.

### 11.5 Bộ thứ hai: CERT r4.2

Đây là bộ dữ liệu khác hẳn LANL: 1.000 nhân viên giả lập, 5 nguồn log (đăng nhập, USB, file, email, web), 70 insider theo 3 kịch bản:
- KB1: lấy dữ liệu qua USB ngoài giờ rồi tải lên web;
- KB2: tìm việc rồi lấy dữ liệu trước khi nghỉ;
- KB3: quản trị viên bất mãn cài keylogger.

Cách làm giữ như LANL:
- feature theo user-ngày cộng độ lệch so với chính user trong 30 ngày trước;
- không học từ nhãn và không dùng danh sách domain "xấu"; độ hiếm của domain tính nhân quả;
- chọn mô hình trên validation (chọn ECOD), test đo một lần.

| Tập | Insider | PR-AUC (lift) | ROC-AUC | Alert/ngày | Bắt ở ngưỡng | Top 5/ngày |
|---|---|---|---|---|---|---|
| Validation | 24 | 0,042 (5,8 lần) | 0,862 | 3,4 | 8/24 | 13/24 |
| Test | 52 | 0,016 (4,2 lần) | 0,841 | 3,1 | 20/52 | 20/52 (KB1 12/22, KB2 3/25, KB3 5/5) |

- Trên test, mô hình hơn rõ baseline đếm hoạt động: bootstrap CI [+0,006; +0,016].
- Tốt với kịch bản có đột biến (KB3 5/5, KB1 12/22). Yếu với kịch bản diễn ra từ từ qua nhiều tuần (KB2 3/25).
- Đã thử thêm feature cửa sổ 7/30 ngày (V1) và xu hướng 30 ngày so với 60 ngày trước (V2), theo tiêu chí chốt trước: chỉ thay V0 khi CI bootstrap trên validation > 0. Kết quả là kém hơn: PR-AUC validation của ECOD giảm từ 0,042 xuống còn khoảng 0,02, IF giảm từ 0,031 xuống 0,024–0,028. Vì vậy giữ V0. Test cho kết quả cùng chiều.
  - Cách giải thích có thể là thêm 26 feature cửa sổ, vốn tương quan mạnh với nhau, làm loãng điểm của ECOD và IF. Các feature này cao kéo dài ở những user bận rộn, chứ không riêng insider.
  - Bản trên GitHub đạt 38/52 với Autoencoder kèm feature cửa sổ.
- **Lần 2, học từ bản trên GitHub** (`cert_eval2.py`). Có bốn thay đổi:
  - chỉ tính cửa sổ 7/30 ngày và xu hướng cho 11 feature hành vi;
  - tính độ lệch so với chính user cho mọi feature;
  - Autoencoder và IF, mỗi mô hình 3 seed;
  - train lại trên train + validation trước khi chấm test.

  Chọn **V3 AE** trên validation: PR-AUC 0,113 so với 0,044 của V0 ECOD, CI bootstrap [+0,019; +0,144]. Kết quả trên test (đã xem):

  | | V0 ECOD | **V3 AE** | Bản GitHub |
  |---|---|---|---|
  | PR-AUC (lift) | 0,016 (4,2 lần) | **0,046 (11,9 lần)** | 0,079–0,088 |
  | Insider bắt, 5 mục/ngày | 20/52 | **29/52** | 38/52 |
  | KB1 / KB2 / KB3 | 12 / 3 / 5 | **21 / 3 / 5** | 22 / 11 / 5 |
  | Alert/ngày ở ngưỡng | 3,0 (bắt 18/52) | **2,1 (bắt 27/52)** | |

  - Bootstrap trên test: V3 AE hơn V0 ECOD rõ ràng, CI [+0,015; +0,056].
  - Danh mục URL chọn theo tên (tuyển dụng, đối thủ) chỉ được chạy như biến thể riêng có ghi chú, vì nó dựa vào hiểu biết về kịch bản. Biến thể này cũng không cải thiện KB2 (1/25).
  - KB2 (lấy dữ liệu dần dần) vẫn là điểm yếu.

### 11.7 LANL theo user-ngày trên toàn bộ dữ liệu

Học từ bản trên GitHub; code viết lại (`lanl_full_userday.py`, `lanl_userday_model.py`).
- Một lượt đọc 30 ngày, chỉ giữ tài khoản người, ra 301.462 user-ngày.
- Feature trong ngày cộng độ mới lạ có suy giảm, cạnh mới, fan-in máy nguồn, điểm máy bàn đạp và độ lệch so với chính user.
- Chọn **ECOD + IF di chuyển ngang** trên validation.

| | Validation | Test (đã xem) |
|---|---|---|
| PR-AUC (lift) | **0,178 (147 lần)** | 0,0055 (18 lần) |
| Bản GitHub | 0,170 | 0,087 |
| So với mô hình hiện tại trên cùng user của mẫu | 0,501 so với 0,305, CI [+0,13; +0,25] | 0,050 so với 0,035, CI [−0,005; +0,062] |
| Ghép 20 user-ngày + 5 máy mỗi ngày | 95/97 tài khoản | 9/26 tài khoản (bản GitHub 13/26) |

- Trên validation, bản viết lại đạt mức của bản GitHub và hơn mô hình theo giờ hiện tại. Trên test thì không.
- Đã thử thêm **cách ly** (user-ngày bị cảnh báo không được học vào lịch sử), là thay đổi có sau khi thấy test kém. Trên validation, cách ly thấp hơn một chút (0,171 so với 0,178), nên không được chọn. Trên test, nó tăng PR-AUC từ 0,0055 lên 0,013; con số này chỉ để tham khảo.
- **Nguyên nhân** (`lanl_rarity_diag.py`): lịch sử bị đầu độc. Với cặp (tài khoản red team, máy tấn công), số đếm trung vị ngay trước ngày tấn công là 0 ở validation nhưng 2,17 ở test. Kẻ tấn công quay lại đúng cặp cũ, nên chỉ còn 38% số cặp được coi là "hiếm" theo ngưỡng tuyệt đối (số đếm < 1). Cách đo của bản GitHub thì giữ được: độ hiếm tương đối với tổng hoạt động của user, cộng độ hiếm của đường đi trong toàn mạng, cho ROC 0,952 trên test.
- **Bản 2** (`lanl_userday_v2.py`): độ hiếm tương đối, độ hiếm đường đi, fan-in máy nguồn mới, và cách ly theo ngày khi đang chấm (user-ngày có điểm ≥ 0,99 không được học vào lịch sử). Đây là sửa sau khi chẩn đoán test. Chọn biến thể có cách ly trên validation:

  | | Bản 1 | **Bản 2** | Bản GitHub |
  |---|---|---|---|
  | Validation, PR-AUC | 0,178 | **0,231** | 0,170 |
  | Test (đã xem), PR-AUC (lift) | 0,0055 | **0,043 (140 lần)** | 0,087 |
  | Tài khoản bắt ở ngưỡng, test | 3/26 | **14/26** (108 alert/ngày) | 13/26 (115/ngày) |

  Bản 2 hơn bản 1 trên cả hai tập (bootstrap CI > 0).

### 11.8 Điểm rủi ro theo thực thể → incident

Học từ bản GitHub; code viết lại (`risk_incidents.py`).
- Mỗi phát hiện (ML của bản 2, hoặc 4 rule theo user-ngày) cộng điểm vào user. Điểm giảm dần theo ngày. Rule nào "ồn" trong giai đoạn train thì bị giảm trọng số.
- Mỗi ngày đưa ra 25 user có rủi ro cao nhất cộng 5 máy bàn đạp.
- Tham số chọn trên validation: decay 0,5, ML từ 0,99, không dùng rule. Trên LANL, rule một mình bắt 0/97.

| Cách (test, đã xem) | Tài khoản bắt | Incident/ngày | Bản GitHub |
|---|---|---|---|
| Rủi ro theo ML | 4/26 | 25 | 4/26 |
| Rủi ro + 5 máy bàn đạp | **12/26** | 30 | 13/26 (25/ngày) |
| + theo dõi máy 7 ngày (thiết kế sau test) | **19/26** | 45,7 (khoảng 100 tài khoản phải xem) | 26/26 (khoảng 39/ngày) |

Web có thêm tab **Incidents**, hiển thị user rủi ro cao và máy bàn đạp của ngày gần nhất đã kết thúc trong phát lại.
- Giấy phép CERT cấm phân phối dữ liệu và dữ liệu dẫn xuất, nên repo chỉ chứa chỉ số tổng hợp.

### 11.6 Bảo mật web và chỉ số vận hành SOC

- **Đăng nhập:** mật khẩu băm scrypt có salt; phiên lưu cookie HttpOnly, SameSite=Strict, hết hạn sau 8 giờ.
- **Vai trò:** viewer chỉ xem; analyst quyết định và chạy Agent; admin chạy lại Agent (tốn phí API).
- **Chống tấn công:** CSRF token cho mọi request ghi; CSP `script-src 'self'`; chặn nhúng khung; khoá tài khoản 5 phút sau 5 lần sai trong 5 phút.
- **Nhật ký:** nhật ký truy cập chỉ ghi thêm; nhật ký quyết định ghi tên người đăng nhập và giờ phát lại.
- **Chỉ số SOC:**
  - MTTD trên test: alert ra trung vị 0,85 giờ sau sự kiện tấn công đầu tiên trong ngày (bắt được 10/34 user-ngày); với hàng đợi Priority là 0,78 giờ (9/34).
  - MTTA và MTTR tính từ nhật ký quyết định theo giờ phát lại.
- **Kiểm thử:** 10 test đơn vị, kiểm thử API đầu-cuối và 20 bước bấm thử trên trình duyệt đều đạt.
