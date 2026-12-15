# One-command local demo (no Docker, no Redis, no Postgres needed).
#   powershell -ExecutionPolicy Bypass -File infrastructure\scripts\demo.ps1
# Optional: -Reset wipes demo data first.
param([switch]$Reset)
$ErrorActionPreference = "Stop"
$root = Resolve-Path "$PSScriptRoot\..\.."
$backend = Join-Path $root "backend"
$frontend = Join-Path $root "frontend"
$data = Join-Path $backend "data\demo"

if ($Reset -and (Test-Path $data)) { Remove-Item -Recurse -Force $data }
New-Item -ItemType Directory -Force $data | Out-Null

if (-not (Test-Path "$backend\.venv")) {
    python -m venv "$backend\.venv"
    & "$backend\.venv\Scripts\pip" install -r "$backend\requirements.txt"
}
if (-not (Test-Path "$frontend\node_modules")) { Push-Location $frontend; npm install; Pop-Location }
if (-not (Test-Path "$frontend\.next\BUILD_ID")) { Push-Location $frontend; npm run build; Pop-Location }

$env:DATABASE_URL = "sqlite:///" + ((Join-Path $data "demo.db") -replace "\\", "/")
$env:STORAGE_DIR = Join-Path $data "storage"
$env:QUEUE_MODE = "inline"
$env:ENVIRONMENT = "development"

Push-Location $backend
& .\.venv\Scripts\alembic upgrade head
& .\.venv\Scripts\python -m app.cli.seed_demo
Pop-Location

$apiCmd = "`$host.UI.RawUI.WindowTitle='CloudGuard BACKEND - DO NOT CLOSE during demo'; `$env:DATABASE_URL='$($env:DATABASE_URL)'; `$env:STORAGE_DIR='$($env:STORAGE_DIR)'; `$env:QUEUE_MODE='inline'; .\.venv\Scripts\uvicorn app.main:app --port 8000"
Start-Process powershell -WorkingDirectory $backend -ArgumentList "-NoExit", "-Command", $apiCmd
Start-Process powershell -WorkingDirectory $frontend -ArgumentList "-NoExit", "-Command", "`$host.UI.RawUI.WindowTitle='CloudGuard WEBSITE - DO NOT CLOSE during demo'; `$env:BACKEND_URL='http://localhost:8000'; npx next start -p 3000"

Start-Sleep -Seconds 6
Start-Process "http://localhost:3000/login"
Write-Host ""
Write-Host "CloudGuard demo running:  http://localhost:3000"
Write-Host "Login: demo@cloudguard.local / DemoPassw0rd!"
Write-Host "Two windows titled 'CloudGuard ... DO NOT CLOSE' are the app. Keep them open; close them only to stop the demo."
