# Checklist công việc

Nguồn dữ liệu: **LANL** (auth + redteam). Server ELK (khoa-srv, ES/Kibana 9.5.3) chỉ dùng làm nền
lưu dữ liệu LANL + alert. Log Win/Linux trong ELK là của project endpoint cũ – không thuộc đồ án này.

## 1. Nền tảng

- [x] Repo local + code ML + schema
- [x] Elasticsearch chạy, cluster green (replica 0), truy cập từ máy dev
- [x] Index template + index `lanl-auth`, `alerts-ueba` (`platform/wazuh_elastic/setup_es.sh`)
- [x] Tải LANL `redteam.txt.gz`
- [x] Tải LANL `auth.txt.gz` (7,6 GB, đã kiểm tra `gzip -t`)
- [x] Môi trường Python `ml/.venv` (có torch)

## 2. Data & ML (`ml/`)

- [x] Code A1–A8 (feature, thống kê, IF/AE/LOF, người/bot, đánh giá, MITRE, export alert)
- [x] Chạy thử pipeline bằng dữ liệu giả + đẩy alert vào ES (29 alert, mapping đúng)
- [x] Chạy trên LANL thật → `reports/metrics.md`, `roc_pr.png`, `ablation.csv` (train ngày 2–7, val 8–19, test 20–29; điểm = trung bình ECOD và Isolation Forest nhóm di chuyển ngang)
- [x] Đẩy 256 alert vào `alerts-ueba`
- [x] Nạp đủ mẫu vào `lanl-auth` (17.055.188 dòng, 2.368 user, `ml/src/load_lanl_es.py --all-users`)

## 3. Rule (`platform/rules/`)

- [x] 6 rule Sigma-style + test case, kiểm tra khớp `ml/src/rules.py` (`test_rules.py`)

## 4. AI Agent (`platform/agent/`)

- [x] LangChain + Claude API qua Stali (`LLM_API_KEY`, `LLM_BASE_URL`, `LLM_MODEL` trong `.env`); input alert JSON
- [x] Tool: log trong cửa sổ, lịch sử user, baseline user/peer, alert cũ của user (bộ nhớ), tra MITRE
- [x] Output `agent_analysis` đúng schema, ghi ngược vào `alerts-ueba`

## 5. API + Web (thay cho Kibana dashboard, theo bản phác giao diện, không đưa vào repo)

- [x] FastAPI `platform/api`: dashboard, list/chi tiết alert, đổi trạng thái (có nhật ký), tra log, trace phiên
- [x] Web `platform/web`: Dashboard, Alert, Chi tiết, Xử lý, Tra log + Trace
- [x] Bảng baseline user/peer `ml/reports/baseline.json` (`ml/src/export_baseline.py`)
- [x] Nối nút "Chạy Agent" vào web, kết quả lưu lại để không gọi model lần nữa

## 6. Đóng gói & báo cáo

- [x] Script demo (`platform/demo.ps1`)
- [ ] Báo cáo 7 chương (`report/`), slide, tập bảo vệ

## Mở rộng (tuỳ chọn)

- [x] Adapter log endpoint thật ECS → feature (`ml/src/ecs_to_auth.py`, `score_real.py`)
- [ ] `linux.v2.conf` (grok sshd/login/sudo) cho Logstash

## Nâng cấp sau (nếu còn thời gian)

- [x] Thêm feature lệch so với baseline từng user/peer vào Isolation Forest + Autoencoder
- [x] Sửa rule ngưỡng tuyệt đối (`sigma_bruteforce_then_success`, `sigma_many_hosts_short_time`)
