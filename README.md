# SOC / UEBA – Hệ thống giám sát & phân tích hành vi người dùng

Đồ án một người. Chi tiết kế hoạch: `docs/Ke_hoach_SOC_UEBA.docx`. Checklist: `TASKS.md`.

## Cấu trúc
| Thư mục | Phần | Nội dung |
|---|---|---|
| `ml/` | Data & ML | dataset LANL/CERT, feature, mô hình, đánh giá, xuất alert |
| `platform/` | Platform, Agent, Web | Wazuh/Elastic, rule Sigma, AI Agent, API, dashboard |
| `schema/` | Chung | hợp đồng dữ liệu alert giữa ML và platform |
| `docs/` | Chung | kế hoạch, ghi chú |
| `report/` | Chung | báo cáo, slide |

## Quy tắc Git
- Nhánh: `main` (ổn định), làm việc trên nhánh `feat/*` rồi gộp vào `main` khi ổn định.
- Không commit dữ liệu thô, model, `.env` (đã có trong `.gitignore`).

## Chạy nhanh
Elasticsearch/Kibana chạy trên máy Ubuntu riêng (xem `platform/wazuh_elastic/setup_es.sh`).
```powershell
copy .env.example .env                                   # điền ELASTIC_PASSWORD, LLM_API_KEY
powershell -ExecutionPolicy Bypass -File .\platform\demo.ps1   # kiểm thử rồi mở http://127.0.0.1:8000
```
Báo cáo hiện trạng: `report/bao_cao_hien_trang.md`. Mô hình đóng băng: `ml/FROZEN.md`.
