# Hệ thống UEBA hỗ trợ SOC phát hiện hành vi xác thực bất thường

Đồ án tốt nghiệp — Học viện Kỹ thuật Mật mã. Sinh viên: Nguyễn Đình Khoa (AT200331). Đồ án một người.

Hệ thống phát hiện hành vi đăng nhập bất thường (di chuyển ngang, rải mật khẩu, lạm dụng tài khoản) và hành vi nội gián
bằng **học máy không giám sát**. Một **AI Agent** điều tra từng cảnh báo, và một **web SOC** cho analyst xem hàng đợi, kết luận và đo MTTD/MTTA/MTTR.

## Đọc gì trước

| Muốn xem | File |
|---|---|
| Tổng quan, chỉ số, hạn chế | [report/bao_cao_hien_trang.md](report/bao_cao_hien_trang.md) |
| Báo cáo tiến độ (Word) | [report/Bao_cao_tien_do_SOC_UEBA.docx](report/Bao_cao_tien_do_SOC_UEBA.docx) |
| Các kỹ thuật bảo mật của hệ thống | [report/Ky_thuat_bao_mat_he_thong_SOC_UEBA.docx](report/Ky_thuat_bao_mat_he_thong_SOC_UEBA.docx) |
| Toàn bộ chỉ số LANL | [ml/reports/summary.md](ml/reports/summary.md) |
| Mô hình đã đóng băng và bằng chứng thời gian | [ml/FROZEN.md](ml/FROZEN.md), [ml/FROZEN_v2.md](ml/FROZEN_v2.md), [ml/freeze_proof/](ml/freeze_proof/README.md) |
| Kế hoạch mở rộng thành SOC đầy đủ | [PLAN_SOC_EXPANSION.md](PLAN_SOC_EXPANSION.md) |

## Kiến trúc

```
Log xác thực (LANL) / log hoạt động (CERT)
   → chuẩn hoá, đặc trưng theo user-giờ và user-ngày                  ml/src/
   → baseline hành vi (cá nhân, nhóm ngang hàng KMeans, độ hiếm có suy giảm)
   → mô hình không giám sát: ECOD + Isolation Forest (LANL), Autoencoder (CERT)
   → luật Sigma, máy pivot, điểm rủi ro cộng dồn → incident             platform/rules/, ml/src/
   → Elasticsearch                                                     platform/wazuh_elastic/
   → AI Agent (LangChain + Claude, chỉ đọc, có kiểm toán)              platform/agent/
   → API FastAPI + web SOC (đăng nhập, phân quyền, CSRF, CSP)          platform/api/, platform/web/
```

## Kết quả chính

Dữ liệu chia theo thời gian: train → validation (chọn ngưỡng) → test. Tập test LANL ngày 20–29 đã từng được xem trong
quá trình phát triển, nên hệ thống được kiểm tra thêm bằng các **test sạch**: mô hình và tiêu chí đạt được khoá trước,
có mã băm SHA-256 và dấu thời gian RFC 3161 của bên thứ ba (FreeTSA), và mỗi test chỉ chạy một lần.

| Đánh giá | Kết quả | Kết luận |
|---|---|---|
| LANL, cửa sổ user-giờ, test ngày 20–29 (đã xem) | PR-AUC 0,0117 (lift 33×), ROC-AUC 0,976 | tham khảo |
| Test sạch 1 — CERT r5.2 (nội gián, chưa từng xem) | PR-AUC 0,0275 (lift 10,4×); top 5/ngày bắt 29/83 insider; CI 95% của chênh lệch so với baseline [0,0113; 0,0462] | **ĐẠT** |
| Test sạch 2 — chèn log công cụ tấn công thật (OTRF) vào LANL, v1 | 0/140 lần chèn | không bắt được |
| Test sạch v2 — LANL có chèn mẫu tấn công | v2 bắt 10/120, v1 1/120; McNemar p = 0,002 | **ĐẠT** |
| Test sạch v2 — CERT r6.2 | v2 bắt 1/3 insider; CI của chênh lệch chứa 0 | **KHÔNG ĐẠT** (n = 3) |

Kết quả không đạt được giữ nguyên và báo cáo đầy đủ. Chi tiết: `ml/reports/cert_clean_test.md`, `inject_eval.md`,
`v2_clean_lanl.md`, `v2_clean_cert.md`.

Phần mở rộng SOC (luật, điểm rủi ro, playbook, duyệt hai người, IOC) chưa có test sạch; số dưới đây là validation và
test đã xem:

| Đánh giá | Validation | Test (đã xem) |
|---|---|---|
| LANL, hàng đợi incident luật + ML (25 tài khoản + 5 máy nguồn/ngày) | 94/97 tài khoản, 44,8 tài khoản/ngày | 16/26 tài khoản |
| CERT r4.2, 5 nhân viên/ngày, luật + ML | 12/25 insider | 27/54 insider |
| LANL, playbook đề xuất chặn: incident độc hại / tỉ lệ lành tính | 20/37, 7,4% | 0/13, 8,0% |
| MTTD theo incident, trung vị (LANL tài khoản / CERT insider) | 10,1 giờ / 14,3 giờ | 10,1 giờ / 15,5 giờ |

Bảng đầy đủ, tách validation / test đã xem / test sạch: `ml/reports/final_results.md`.

## Cấu trúc thư mục

| Thư mục | Nội dung |
|---|---|
| `ml/src/` | đặc trưng, baseline, mô hình, đánh giá, test sạch, xuất alert/incident |
| `ml/reports/` | chỉ số và log chạy, tất cả do script sinh ra |
| `ml/freeze_proof/` | mã băm và dấu thời gian FreeTSA của các bản đóng băng |
| `platform/` | cấu hình Elasticsearch, luật Sigma, AI Agent, API và web |
| `schema/` | định dạng alert giữa ML và platform |
| `report/`, `docs/` | báo cáo, kế hoạch |

Các mốc đã gắn tag: `v1-frozen`, `v1-clean-tests`, `v2-frozen`.

## Dữ liệu

Repo không chứa dữ liệu thô. LANL "Comprehensive, Multi-Source Cyber-Security Events" tải từ trang của LANL.
CERT Insider Threat r4.2/r5.2/r6.2 tải từ CMU SEI; theo giấy phép, repo chỉ chứa chỉ số tổng hợp, không chứa dữ liệu
hay kết quả theo từng nhân viên.

## Chạy thử

Elasticsearch/Kibana chạy trên một máy Ubuntu riêng (`platform/wazuh_elastic/setup_es.sh`).

```powershell
copy .env.example .env          # điền ELASTIC_PASSWORD, LLM_API_KEY (file .env không được commit)
powershell -ExecutionPolicy Bypass -File .\platform\demo.ps1   # chạy test, tạo tài khoản web, mở http://127.0.0.1:8000
```

Huấn luyện và chấm lại trên LANL: `ml/run_lanl.ps1` (xem `ml/README.md`).
