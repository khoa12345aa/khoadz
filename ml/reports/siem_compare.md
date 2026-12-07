# So sánh chế độ cũ và nền SIEM (tự sinh bởi platform/siem/compare_modes.py)

Thời điểm: 2026-12-07 21:14:28 UTC. 80 alert, lấy đều trong 872 alert của alerts-ueba.
Mỗi alert: bằng chứng theo cặp máy, dấu vết, số sự kiện trong giờ alert, lịch sử 14 ngày, công cụ Agent (tóm tắt cửa sổ, lịch sử 7 ngày).

Kết quả: **ĐẠT**, 80/80 alert giống hệt.

| alert | nguồn | sự kiện (cũ) | sự kiện (ECS) | khác biệt |
|---|---|---|---|---|
| 00184f39 | incident | 324 | 324 | giống hệt |
| 034adc58 | ml | 194 | 194 | giống hệt |
| 04c8c4bc | incident | 148 | 148 | giống hệt |
| 072e1a47 | ml | 196 | 196 | giống hệt |
| 0d36eed3 | incident | 264 | 264 | giống hệt |
| 10355a1a | incident | 1 | 1 | giống hệt |
| 1403f2e3 | incident | 319 | 319 | giống hệt |
| 16e828c7 | ml | 139 | 139 | giống hệt |
| 1a35b771 | incident | 7540 | 7540 | giống hệt |
| 20a56b94 | ml | 64 | 64 | giống hệt |
| 22d2dd1d | ml | 24 | 24 | giống hệt |
| 257fb3b2 | ml | 63 | 63 | giống hệt |
| 27c89463 | incident | 2 | 2 | giống hệt |
| 2b7a2218 | incident | 80 | 80 | giống hệt |
| 2dce52cb | ml | 847 | 847 | giống hệt |
| 30292738 | ml | 123 | 123 | giống hệt |
| 33381c16 | ml | 143 | 143 | giống hệt |
| 35852c53 | incident | 273 | 273 | giống hệt |
| 37d0b0e9 | incident | 1 | 1 | giống hệt |
| 3b5aea99 | incident | 324 | 324 | giống hệt |
| 3dc39298 | ml | 203 | 203 | giống hệt |
| 4020345d | ml | 42 | 42 | giống hệt |
| 429248da | incident | 857 | 857 | giống hệt |
| 44a68c9f | incident | 7852 | 7852 | giống hệt |
| 47c8b727 | ml | 97 | 97 | giống hệt |
| 4a06ba34 | incident | 254 | 254 | giống hệt |
| 4cb75bd6 | incident | 193 | 193 | giống hệt |
| 4e60404f | ml | 75 | 75 | giống hệt |
| 50f88275 | ml | 221 | 221 | giống hệt |
| 54649d40 | incident | 555 | 555 | giống hệt |
| 56e30793 | incident | 190 | 190 | giống hệt |
| 5b80e63a | ml | 96 | 96 | giống hệt |
| 5d795f01 | incident | 190 | 190 | giống hệt |
| 5fceb5b3 | incident | 1 | 1 | giống hệt |
| 6457786a | ml | 521 | 521 | giống hệt |
| 67a531d0 | ml | 131 | 131 | giống hệt |
| 697c3d43 | incident | 821 | 821 | giống hệt |
| 6b0801d3 | incident | 2354 | 2354 | giống hệt |
| 6ce8204f | incident | 102 | 102 | giống hệt |
| 70548e29 | incident | 495 | 495 | giống hệt |
| 72657ed8 | incident | 116 | 116 | giống hệt |
| 74f18450 | incident | 141 | 141 | giống hệt |
| 790f7b59 | incident | 315 | 315 | giống hệt |
| 7ba668d8 | incident | 37 | 37 | giống hệt |
| 7dff26a2 | ml | 163 | 163 | giống hệt |
| 827686b4 | ml | 750 | 750 | giống hệt |
| 855b0429 | ml | 91 | 91 | giống hệt |
| 89aa24a5 | ml | 102 | 102 | giống hệt |
| 8ca67c3e | incident | 98 | 98 | giống hệt |
| 8f707da5 | incident | 77 | 77 | giống hệt |
| 91492274 | incident | 481 | 481 | giống hệt |
| 945463e9 | ml | 708 | 708 | giống hệt |
| 96345999 | ml | 88 | 88 | giống hệt |
| 9a1864f4 | incident | 1 | 1 | giống hệt |
| 9ba0e05b | incident | 408 | 408 | giống hệt |
| a09603f2 | incident | 242 | 242 | giống hệt |
| a3a6b7b5 | incident | 214 | 214 | giống hệt |
| a78b7b98 | ml | 174 | 174 | giống hệt |
| aa681c6d | ml | 214 | 214 | giống hệt |
| ad74e209 | ml | 7 | 7 | giống hệt |
| afa357af | ml | 138 | 138 | giống hệt |
| b2244e07 | ml | 199 | 199 | giống hệt |
| b66bf440 | incident | 3 | 3 | giống hệt |
| ba8e652b | incident | 293 | 293 | giống hệt |
| bcc85acd | incident | 77 | 77 | giống hệt |
| bed20615 | incident | 47 | 47 | giống hệt |
| c17f2e35 | ml | 112 | 112 | giống hệt |
| c2d4e853 | incident | 52 | 52 | giống hệt |
| c5aace96 | incident | 440 | 440 | giống hệt |
| c805d34b | incident | 1 | 1 | giống hệt |
| cc988b17 | incident | 167 | 167 | giống hệt |
| d04dfa12 | ml | 112 | 112 | giống hệt |
| d291ab10 | ml | 408 | 408 | giống hệt |
| d5bf9f64 | ml | 191 | 191 | giống hệt |
| d8151449 | ml | 202 | 202 | giống hệt |
| da3edb60 | ml | 200 | 200 | giống hệt |
| dc30ccab | incident | 2 | 2 | giống hệt |
| de8721c2 | ml | 71 | 71 | giống hệt |
| e34ff2bc | ml | 725 | 725 | giống hệt |
| e8f95749 | incident | 222 | 222 | giống hệt |
