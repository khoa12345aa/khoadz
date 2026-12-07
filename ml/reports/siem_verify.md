# Kiểm tra nền SIEM (tự sinh bởi platform/siem/verify_siem.py)

Thời điểm: 2026-12-07 21:17:03 UTC. Kết quả: **ĐẠT** (20/20).

| kiểm tra | kết quả | chi tiết |
|---|---|---|
| TLS certificate verified (ES_CA_CERT) | đạt | CA file set |
| soc_app authenticates with only role soc_app | đạt | ['soc_app'] |
| soc_pipeline authenticates with only role soc_pipeline | đạt | ['soc_pipeline'] |
| all SOC indices exist and are readable by soc_app | đạt | 6/6 |
| soc_app can append to soc-audit | đạt | seq 4 |
| soc_app cannot overwrite an audit record | đạt |  |
| soc_app cannot update an audit record | đạt |  |
| soc_app cannot delete an audit record | đạt |  |
| soc_app cannot delete_by_query on soc-audit | đạt |  |
| soc_app cannot delete the soc-audit index | đạt |  |
| soc_pipeline cannot write soc-audit | đạt |  |
| soc_app cannot write events | đạt |  |
| soc_pipeline cannot overwrite events | đạt |  |
| soc_pipeline cannot delete events | đạt |  |
| soc_app cannot read lanl-auth (has label field) | đạt |  |
| soc-events-lanl loaded | đạt | 27,948,565 docs |
| no label field in ECS events | đạt | 0 docs with redteam |
| soc-events-cert loaded (local only) | đạt | 4,335,799 docs |
| audit hash chain intact | đạt | 4 records |
| no audit records stuck in local fallback file | đạt |  |
