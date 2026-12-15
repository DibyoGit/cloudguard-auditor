# One-time local setup on Windows (PowerShell). Run from the repository root:
#   powershell -ExecutionPolicy Bypass -File infrastructure\scripts\dev-setup.ps1
$ErrorActionPreference = "Stop"

foreach ($cmd in "python", "node", "npm", "git") {
    if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { throw "$cmd is not installed" }
}

if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    $secret = python -c "import secrets; print(secrets.token_urlsafe(48))"
    (Get-Content ".env") -replace "^JWT_SECRET=.*", "JWT_SECRET=$secret" | Set-Content ".env" -Encoding utf8
    Write-Host "Created .env - change POSTGRES_PASSWORD before starting Docker."
}

Push-Location backend
if (-not (Test-Path ".venv")) { python -m venv .venv }
.\.venv\Scripts\python -m pip install --upgrade pip
.\.venv\Scripts\pip install -r requirements-dev.txt
if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    $secret = .\.venv\Scripts\python -c "import secrets; print(secrets.token_urlsafe(48))"
    (Get-Content ".env") -replace "^JWT_SECRET=.*", "JWT_SECRET=$secret" | Set-Content ".env" -Encoding utf8
}
Pop-Location

Push-Location frontend
npm install
Pop-Location

Write-Host "Done. See README.md 'Run without Docker' for the next steps."
