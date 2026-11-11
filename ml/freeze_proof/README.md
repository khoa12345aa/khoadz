# Bằng chứng đóng băng mô hình

Mô hình, ngưỡng và tiêu chí đạt của test sạch được ghi trong `ml/FROZEN.md`, commit lúc 2026-11-11 19:33:40 +0700.
Vì lịch sử git có thể sửa được trên máy local, thời điểm đóng băng được xác nhận thêm bởi bên thứ ba:

- `ml/FROZEN.sha256`: mã băm SHA-256 của `FROZEN.md`, 14 file code và file mô hình `ueba_models.joblib`.
- `FROZEN.tsr`: dấu thời gian RFC 3161 do FreeTSA (freetsa.org) ký cho `FROZEN.sha256`, lúc **2026-11-11 14:15:01 GMT**
  (21:15:01 giờ Việt Nam). Chỉ mã băm được gửi đi, không gửi code hay dữ liệu.
- `FROZEN.tsq`: yêu cầu đã gửi. `freetsa_cacert.pem`, `freetsa_tsa.crt`: chứng chỉ công khai của FreeTSA để kiểm tra.
- Mã băm của `FROZEN.sha256`: `811ba73b41e0f44fb90eee960509aecd536751e4d5ac37b95be5ec15c07fe951`, đã gửi email kèm theo.

Tại thời điểm đóng dấu, dữ liệu test sạch CERT r5.2 chưa tải xong và chưa giải nén.

## Kiểm tra

Chạy trong thư mục `ml/` (cần OpenSSL, có sẵn trong Git for Windows):

```bash
# 1. Dấu thời gian có hợp lệ và đúng là của FROZEN.sha256 không
openssl ts -verify -in freeze_proof/FROZEN.tsr -data FROZEN.sha256 \
  -CAfile freeze_proof/freetsa_cacert.pem -untrusted freeze_proof/freetsa_tsa.crt
openssl ts -reply -in freeze_proof/FROZEN.tsr -text | grep "Time stamp"

# 2. Code và mô hình hiện tại có đúng là bản đã khoá không
#    code: so với nội dung lưu trong git (dòng chú thích đầu FROZEN.sha256 ghi commit)
git show 4f582e6:ml/src/lanl_userday_v2.py | sha256sum
#    mô hình nhị phân:
sha256sum models/ueba_models.joblib
```

Nếu mọi mã băm trùng với `FROZEN.sha256` và bước 1 trả `Verification: OK`, thì code và mô hình dùng cho test sạch
đúng là bản đã tồn tại trước 21:15:01 ngày 11/11/2026.
