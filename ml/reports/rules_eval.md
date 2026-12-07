# Đánh giá luật phát hiện (tự sinh bởi platform/rules/evaluate.py)

Ngưỡng và allowlist chọn **chỉ trên train, theo lưu lượng cảnh báo** (tune.py, không dùng nhãn). LANL: train ngày 2–7, validation 8–19, test 20–29 (**đã xem**), chạy trên toàn bộ log (1,05 tỷ sự kiện), không phải mẫu. CERT r4.2: train 02–06/2010, validation 07–08/2010, test từ 09/2010 (**đã xem**); chỉ chỉ số tổng hợp.

Cảnh báo trúng = thực thể của cảnh báo có hoạt động red team (LANL) hoặc hoạt động độc hại của insider (CERT) trong cùng ngày.

## LANL

### Gộp mọi luật (chỉ dùng luật, chưa có ML)

| tập | thực thể | cảnh báo/ngày | thực thể-ngày/ngày | thực thể-ngày độc hại bắt được | thực thể độc hại bắt được |
|---|---|---|---|---|---|
| validation | tài khoản | 19.75 | 16.67 | 14/134 | 11/97 |
| validation | máy nguồn | 7.33 | 6.0 | 6/11 | 2/3 |
| test (đã xem) | tài khoản | 25.2 | 23.1 | 5/34 | 2/26 |
| test (đã xem) | máy nguồn | 11.3 | 11.0 | 2/10 | 1/2 |

### Từng luật (validation)

| luật | thực thể | ngưỡng | allowlist | cảnh báo/ngày (train) | cảnh báo/ngày | precision | thực thể-ngày bắt | thực thể bắt |
|---|---|---|---|---|---|---|---|---|
| lanl_failed_logons_account | tài khoản | 500 | 16 | 1.5 | 3.75 | 0.0% | 0/134 | 0/97 |
| lanl_ioc_source_activity | máy nguồn | 1 | 0 | — | 0.0 | — | 0/11 | 0/3 |
| lanl_many_destinations | tài khoản | 40 | 4 | 0.833 | 0.92 | 54.5% | 6/134 | 4/97 |
| lanl_many_sources_for_account | tài khoản | 15 | 7 | 2.5 | 4.42 | 5.7% | 3/134 | 3/97 |
| lanl_new_credentials_logon | tài khoản | 1 | 0 | 1.167 | 0.75 | 11.1% | 1/134 | 1/97 |
| lanl_new_destination_burst | tài khoản | 20 | 0 | 0.333 | 0.25 | 66.7% | 2/134 | 2/97 |
| lanl_new_identity_switch | tài khoản | 3 | 5 | 2.0 | 1.42 | 5.9% | 1/134 | 1/97 |
| lanl_new_ntlm_network_logon | tài khoản | 15 | 2 | 1.5 | 1.58 | 31.6% | 6/134 | 5/97 |
| lanl_new_remote_interactive | tài khoản | 5 | 0 | 2.0 | 0.92 | 0.0% | 0/134 | 0/97 |
| lanl_new_service_batch_logon | tài khoản | 2 | 0 | 1.833 | 0.5 | 0.0% | 0/134 | 0/97 |
| lanl_new_source_for_account | tài khoản | 15 | 1 | 0.167 | 0.42 | 20.0% | 1/134 | 1/97 |
| lanl_ntlm_on_known_pair | tài khoản | 6 | 0 | 3.0 | 1.92 | 0.0% | 0/134 | 0/97 |
| lanl_password_spray_hourly | máy nguồn | 10 | 8 | 0.667 | 1.33 | 37.5% | 3/11 | 1/3 |
| lanl_password_spray_source | máy nguồn | 6 | 34 | 2.167 | 3.25 | 15.4% | 6/11 | 2/3 |
| lanl_source_many_accounts | máy nguồn | 15 | 34 | 2.5 | 2.75 | 12.1% | 4/11 | 1/3 |
| lanl_success_after_failures | tài khoản | 50 | 7 | 2.833 | 2.92 | 2.9% | 1/134 | 1/97 |

### Từng luật (test, đã xem)

| luật | cảnh báo/ngày | precision | thực thể-ngày bắt | thực thể bắt |
|---|---|---|---|---|
| lanl_failed_logons_account | 7.0 | 0.0% | 0/34 | 0/26 |
| lanl_ioc_source_activity | 0.0 | — | 0/10 | 0/2 |
| lanl_many_destinations | 1.5 | 33.3% | 5/34 | 2/26 |
| lanl_many_sources_for_account | 5.9 | 0.0% | 0/34 | 0/26 |
| lanl_new_credentials_logon | 0.4 | 0.0% | 0/34 | 0/26 |
| lanl_new_destination_burst | 0.0 | — | 0/34 | 0/26 |
| lanl_new_identity_switch | 0.8 | 0.0% | 0/34 | 0/26 |
| lanl_new_ntlm_network_logon | 0.4 | 0.0% | 0/34 | 0/26 |
| lanl_new_remote_interactive | 0.6 | 0.0% | 0/34 | 0/26 |
| lanl_new_service_batch_logon | 0.3 | 0.0% | 0/34 | 0/26 |
| lanl_new_source_for_account | 0.1 | 0.0% | 0/34 | 0/26 |
| lanl_ntlm_on_known_pair | 3.6 | 0.0% | 0/34 | 0/26 |
| lanl_password_spray_hourly | 0.3 | 0.0% | 0/10 | 0/2 |
| lanl_password_spray_source | 5.8 | 3.4% | 2/10 | 1/2 |
| lanl_source_many_accounts | 5.2 | 1.9% | 1/10 | 1/2 |
| lanl_success_after_failures | 4.6 | 0.0% | 0/34 | 0/26 |

Chẩn đoán allowlist (dùng nhãn chỉ để báo cáo): lanl_many_destinations: 2 thực thể độc hại nằm trong allowlist, lanl_many_sources_for_account: 4 thực thể độc hại nằm trong allowlist, lanl_new_ntlm_network_logon: 2 thực thể độc hại nằm trong allowlist, lanl_new_source_for_account: 1 thực thể độc hại nằm trong allowlist

## CERT r4.2

### Gộp mọi luật (chỉ dùng luật, chưa có ML)

| tập | thực thể | cảnh báo/ngày | thực thể-ngày/ngày | thực thể-ngày độc hại bắt được | thực thể độc hại bắt được |
|---|---|---|---|---|---|
| validation | tài khoản | 4.85 | 4.5 | 8/309 | 7/25 |
| test (đã xem) | tài khoản | 4.0 | 3.8 | 16/634 | 14/54 |

### Từng luật (validation)

| luật | thực thể | ngưỡng | allowlist | cảnh báo/ngày (train) | cảnh báo/ngày | precision | thực thể-ngày bắt | thực thể bắt |
|---|---|---|---|---|---|---|---|---|
| cert_email_external_attachment | tài khoản | 8 | 0 | 1.517 | 1.5 | 0.0% | 0/309 | 0/25 |
| cert_executable_to_usb | tài khoản | 2 | 0 | 0.377 | 0.16 | 0.0% | 0/309 | 0/25 |
| cert_first_off_hours_logon | tài khoản | 1 | 0 | 0.172 | 0.15 | 33.3% | 3/309 | 3/25 |
| cert_first_usb_use | tài khoản | 1 | 0 | 0.013 | 0.16 | 40.0% | 4/309 | 4/25 |
| cert_many_files_to_usb | tài khoản | 30 | 0 | 0.828 | 0.66 | 0.0% | 0/309 | 0/25 |
| cert_new_host_logon | tài khoản | 5 | 0 | 2.079 | 0.45 | 3.6% | 1/309 | 1/25 |
| cert_rare_domain | tài khoản | 2 | 0 | 0.007 | 0.05 | 100.0% | 3/309 | 3/25 |
| cert_usb_off_hours | tài khoản | 5 | 0 | 1.702 | 1.73 | 1.9% | 2/309 | 2/25 |

### Từng luật (test, đã xem)

| luật | cảnh báo/ngày | precision | thực thể-ngày bắt | thực thể bắt |
|---|---|---|---|---|
| cert_email_external_attachment | 1.42 | 0.0% | 0/634 | 0/54 |
| cert_executable_to_usb | 0.25 | 1.5% | 1/634 | 1/54 |
| cert_first_off_hours_logon | 0.08 | 21.7% | 5/634 | 5/54 |
| cert_first_usb_use | 0.09 | 25.0% | 6/634 | 6/54 |
| cert_many_files_to_usb | 0.44 | 0.0% | 0/634 | 0/54 |
| cert_new_host_logon | 0.08 | 4.8% | 1/634 | 1/54 |
| cert_rare_domain | 0.01 | 100.0% | 4/634 | 4/54 |
| cert_usb_off_hours | 1.63 | 2.0% | 9/634 | 7/54 |

Chẩn đoán allowlist (dùng nhãn chỉ để báo cáo): không thực thể độc hại nào nằm trong allowlist.
