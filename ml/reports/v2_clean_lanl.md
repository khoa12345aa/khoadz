# Test sạch v2 LANL (tự sinh từ v2_clean_lanl.py score, tầng 2 từ v2_hourly_secondary.py)

Mô hình và dữ liệu đóng băng: FROZEN_v2.md (FreeTSA 15/11/2026 17:17:53 GMT; danh sách mẫu, dự đoán, mã băm dữ liệu chèn 17:25:21 GMT).
Chạy một lần. Lần chạy đầu bị ngắt do mất điện sau bước sinh dữ liệu, trước khi chấm (chưa in kết quả nào; log: v2_clean_lanl_bi_ngat_mat_dien.log), nên bước chấm được chạy lại từ đầu.

Dữ liệu: 12/88 mẫu được quy tắc chọn giữ lại (EVTX-ATTACK-SAMPLES Lateral Movement + Credential Access và 2 mẫu OTRF chưa mở), 10 lần chèn/mẫu, ngày 30–57, 2 lượt.

## Kết quả theo mẫu
| mẫu | v1 | v2 | tầng 2 (giờ) | điểm giờ trung vị (gốc → chèn) |
|---|---|---|---|---|
| Credential_Access__CA_4624_4625_LogonType2_LogonProc_chrome | 0/10 | 0/10 | 0/10 | 0.70 → 0.86 |
| Credential_Access__kerberos_pwd_spray_4771 | 0/10 | 9/10 | 0/10 | 0.69 → 0.87 |
| Credential_Access__remote_pwd_reset_rpc_mimikatz_postzerologon_target_DC | 1/10 | 1/10 | 0/10 | 0.50 → 0.89 |
| Credential_Access__remote_sam_registry_access_via_backup_operator_priv | 0/10 | 0/10 | 0/10 | 0.73 → 0.93 |
| Credential_Access__tutto_malseclogon | 0/10 | 0/10 | 0/10 | 0.50 → 0.60 |
| Lateral_Movement__ImpersonateUser-via local Pass The Hash Sysmon and Security | 0/10 | 0/10 | 0/10 | 0.63 → 0.85 |
| Lateral_Movement__LM_4624_mimikatz_sekurlsa_pth_source_machine | 0/10 | 0/10 | 0/10 | 0.67 → 0.69 |
| Lateral_Movement__LM_ScheduledTask_ATSVC_target_host | 0/10 | 0/10 | 0/10 | 0.71 → 0.91 |
| Lateral_Movement__LM_WMI_4624_4688_TargetHost | 0/10 | 0/10 | 0/10 | 0.73 → 0.93 |
| Lateral_Movement__remote task update 4624 4702 same logonid | 0/10 | 0/10 | 0/10 | 0.59 → 0.92 |
| OTRF empire_psremoting_stager | 0/10 | 0/10 | 0/10 | 0.67 → 0.93 |
| OTRF empire_smbexec_dcerpc_smb_svcctl | 0/10 | 0/10 | 0/10 | 0.49 → 0.93 |

**Tổng: v1 1/120 (Wilson 0%–5%), v2 10/120 (Wilson 5%–15%).** Tầng 2: 0/120 ở ngưỡng 0,995.

## Tiêu chí (PLAN_v2.md mục 3)
- (a) McNemar chính xác: v2 bắt mà v1 không 9, ngược lại 0, p = 0.0020 → **đạt**.
- (b) Red team LANL validation: v2 95/97 (v1 94/97), ngưỡng ≥ 90/97 → **đạt**. Test đã xem: v2 12/26, v1 12/26.

Kết luận: **ĐẠT**. Toàn bộ phần cải thiện đến từ kênh spray (9/10 lần chèn password spraying, bắt qua hàng đợi máy). Các mẫu di chuyển ngang một bước, pass-the-hash tại chỗ và đăng nhập NTLM vào DC vẫn bị bỏ sót bởi cả hai mô hình, đúng như dự đoán ghi trước.