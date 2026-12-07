# Khởi động web SOC/UEBA để demo. Chạy từ PowerShell:
#   .\platform\demo.ps1          # chế độ cũ: tài khoản elastic, index lanl-auth, nhật ký ra file
#   .\platform\demo.ps1 -Siem    # nền SIEM (giai đoạn 1): tài khoản soc_app, log ECS soc-events-lanl, kiểm toán soc-audit
# Mật khẩu chỉ giữ trong phiên PowerShell này, không ghi ra file.
param([switch]$Siem)
$ErrorActionPreference = "Stop"
$env:PYTHONIOENCODING = "utf-8"
$api = Join-Path $PSScriptRoot "api"
$python = Join-Path $PSScriptRoot "..\ml\.venv\Scripts\python.exe"
$esUrl = if ($env:ES_URL) { $env:ES_URL } else { "https://192.168.157.134:9200" }

if ($Siem) {
    $env:ELASTIC_USER = "soc_app"; $env:LOGS_INDEX = "soc-events-lanl"; $env:AUDIT_STORE = "es"
    $ca = Join-Path $PSScriptRoot "siem\certs\http_ca.crt"
    if (-not $env:ES_CA_CERT -and (Test-Path $ca)) { $env:ES_CA_CERT = $ca }
    if (-not $env:ES_CA_CERT) { throw "Chưa có chứng chỉ CA của Elasticsearch (xem platform/siem/README.md, mục 1)." }
    $dotenv = Join-Path $PSScriptRoot "..\.env"
    if (-not $env:SOC_APP_PASSWORD -and (Test-Path $dotenv)) {
        $line = Select-String -Path $dotenv -Pattern '^SOC_APP_PASSWORD=(.+)$' | Select-Object -First 1
        if ($line) { $env:SOC_APP_PASSWORD = $line.Matches[0].Groups[1].Value.Trim() }
    }
    if (-not $env:SOC_APP_PASSWORD) {
        $secure = Read-Host "Mật khẩu soc_app" -AsSecureString
        $env:SOC_APP_PASSWORD = [System.Net.NetworkCredential]::new("", $secure).Password
    }
    # Schannel của Windows đòi kiểm tra thu hồi, CA tự cấp của ES không có CRL; vẫn kiểm tra CA
    $curlAuth = "soc_app:$($env:SOC_APP_PASSWORD)"; $tls = @("--cacert", $env:ES_CA_CERT, "--ssl-no-revoke")
    $indices = "alerts-ueba", "soc-events-lanl", "soc-audit"
} else {
    if (-not $env:ELASTIC_PASSWORD) {
        $secure = Read-Host "Mật khẩu elastic" -AsSecureString
        $env:ELASTIC_PASSWORD = [System.Net.NetworkCredential]::new("", $secure).Password
    }
    $curlAuth = "elastic:$($env:ELASTIC_PASSWORD)"; $tls = @("-k")
    $indices = "alerts-ueba", "lanl-auth"
}

Write-Host "[1/3] Kiểm tra Elasticsearch tại $esUrl" -ForegroundColor Cyan
foreach ($index in $indices) {
    $count = curl.exe -s @tls -m 10 -u $curlAuth "$esUrl/$index/_count"
    if ($LASTEXITCODE -ne 0 -or $count -notmatch '"count":(\d+)') { throw "Không đọc được index $index. Máy ảo Ubuntu đã bật chưa, mật khẩu có đúng không?" }
    Write-Host "      $index`: $($Matches[1]) bản ghi"
}

Write-Host "[2/3] Kiểm thử logic (không tốn phí API)" -ForegroundColor Cyan
# unittest in kết quả ra stderr, PowerShell 5.1 coi đó là lỗi nếu đang ở chế độ Stop
$ErrorActionPreference = "Continue"
foreach ($test in (Join-Path $api "test_logic.py"), (Join-Path $api "test_security.py"), (Join-Path $api "test_approval.py"), (Join-Path $PSScriptRoot "agent\test_agent.py"), (Join-Path $PSScriptRoot "siem\test_siem.py"), (Join-Path $PSScriptRoot "rules\test_detections.py"), (Join-Path $PSScriptRoot "rules\test_ioc.py"),(Join-Path $PSScriptRoot "risk\test_risk.py"), (Join-Path $PSScriptRoot "playbook\test_playbook.py")) {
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
