# Checklist công việc (đồ án 1 người)

Nguồn dữ liệu: **LANL** (auth + redteam). Server ELK (khoa-srv, ES/Kibana 9.5.3) chỉ dùng làm nền
lưu dữ liệu LANL + alert. Log Win/Linux trong ELK là của project endpoint cũ – không thuộc đồ án này.

## 1. Nền tảng
- [x] Repo local + code ML + schema
- [x] Elasticsearch chạy, cluster green (replica 0), truy cập từ máy dev
- [x] Index template + index `lanl-auth`, `alerts-ueba` (`platform/wazuh_elastic/setup_es.sh`)
- [x] Tải LANL `redteam.txt.gz`
- [ ] Tải LANL `auth.txt.gz` (7,6 GB) – đang tải song song, ~4 giờ
- [x] Môi trường Python `ml/.venv` (có torch)

## 2. Data & ML (`ml/`)
- [x] Code A1–A8 (feature, thống kê, IF/AE/LOF, người/bot, đánh giá, MITRE, export alert)
- [x] Chạy thử pipeline bằng dữ liệu giả + đẩy alert vào ES (29 alert, mapping đúng)
- [ ] Chạy trên LANL thật → `reports/metrics.md`, `roc_pr.png`, `ablation.csv`
- [ ] Nạp subset LANL vào index `lanl-auth` (cho dashboard + agent tra lịch sử user)

## 3. Rule (`platform/rules/`)
- [ ] 4–6 rule Sigma-style + test case (ngưỡng đồng bộ `ml/src/rules.py`)

## 4. AI Agent (`platform/agent/`)
- [ ] LangChain + Claude API; input alert JSON
- [ ] Tool: lịch sử user (`lanl-auth`), baseline user/peer, tra MITRE
- [ ] Output `agent_analysis` đúng schema, ghi ngược vào `alerts-ueba`

## 5. API + Dashboard
- [ ] FastAPI: list/chi tiết alert, gọi agent, duyệt/từ chối hành động (có log)
- [ ] Kibana dashboard: severity, MITRE, top user, timeline

## 6. Đóng gói & báo cáo
- [ ] Script demo end-to-end
- [ ] Báo cáo 7 chương (`report/`), slide, tập bảo vệ

## Mở rộng (tuỳ chọn)
- [x] Adapter log endpoint thật ECS → feature (`ml/src/ecs_to_auth.py`, `score_real.py`)
- [ ] `linux.v2.conf` (grok sshd/login/sudo) cho Logstash
