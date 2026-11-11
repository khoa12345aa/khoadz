# Khởi động web SOC/UEBA để demo. Chạy từ PowerShell: .\platform\demo.ps1
# Mật khẩu chỉ giữ trong phiên PowerShell này, không ghi ra file.
$ErrorActionPreference = "Stop"
$env:PYTHONIOENCODING = "utf-8"
$api = Join-Path $PSScriptRoot "api"
$python = Join-Path $PSScriptRoot "..\ml\.venv\Scripts\python.exe"
$esUrl = if ($env:ES_URL) { $env:ES_URL } else { "https://192.168.157.134:9200" }

if (-not $env:ELASTIC_PASSWORD) {
    $secure = Read-Host "Mật khẩu elastic" -AsSecureString
    $env:ELASTIC_PASSWORD = [System.Net.NetworkCredential]::new("", $secure).Password
}

Write-Host "[1/3] Kiểm tra Elasticsearch tại $esUrl" -ForegroundColor Cyan
foreach ($index in "alerts-ueba", "lanl-auth") {
    $count = curl.exe -sk -m 10 -u "elastic:$($env:ELASTIC_PASSWORD)" "$esUrl/$index/_count"
    if ($LASTEXITCODE -ne 0 -or $count -notmatch '"count":(\d+)') { throw "Không đọc được index $index. Máy ảo Ubuntu đã bật chưa, mật khẩu có đúng không?" }
    Write-Host "      $index`: $($Matches[1]) bản ghi"
}

Write-Host "[2/3] Kiểm thử logic (không tốn phí API)" -ForegroundColor Cyan
# unittest in kết quả ra stderr, PowerShell 5.1 coi đó là lỗi nếu đang ở chế độ Stop
$ErrorActionPreference = "Continue"
foreach ($test in (Join-Path $api "test_logic.py"), (Join-Path $api "test_security.py"), (Join-Path $PSScriptRoot "agent\test_agent.py")) {
    & $python $test *> $null
    if ($LASTEXITCODE -ne 0) { Write-Host "      Không đạt: $test" -ForegroundColor Red; exit 1 }
    Write-Host "      Đạt: $(Split-Path $test -Leaf)"
}
$ErrorActionPreference = "Stop"

if (-not (Test-Path (Join-Path $api "users.json"))) {
    Write-Host "      Chưa có tài khoản web. Tạo tài khoản admin đầu tiên (mật khẩu >= 10 ký tự, chỉ lưu bản băm):" -ForegroundColor Yellow
    $ErrorActionPreference = "Continue"
    for ($try = 1; $try -le 3 -and -not (Test-Path (Join-Path $api "users.json")); $try++) {
        $name = (Read-Host "      Tên đăng nhập (chữ, số, không dấu cách)").Trim()
        if ($name -notmatch '^[A-Za-z0-9._-]{1,64}$') { Write-Host "      Tên không hợp lệ, nhập lại." -ForegroundColor Red; continue }
        & $python (Join-Path $api "security.py") add $name admin
    }
    $ErrorActionPreference = "Stop"
    if (-not (Test-Path (Join-Path $api "users.json"))) {
        Write-Host "      Chưa tạo được tài khoản. Chạy lại script, hoặc: $python $(Join-Path $api 'security.py') add <tên> admin" -ForegroundColor Red
        exit 1
    }
    Write-Host "      Đã tạo tài khoản $name (admin)." -ForegroundColor Green
}

Write-Host "[3/3] Mở http://127.0.0.1:8000 và đăng nhập (Ctrl+C để dừng)" -ForegroundColor Green
Set-Location $api
& $python -m uvicorn main:app --host 127.0.0.1 --port 8000
