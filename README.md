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
```bash
cp .env.example .env
docker compose up -d      # dựng Elastic/Kibana chạy thử cục bộ
```
