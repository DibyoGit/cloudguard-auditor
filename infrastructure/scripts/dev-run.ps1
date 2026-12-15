# Start the API (inline queue, no Redis needed) and the frontend in two new windows.
# Prerequisite: PostgreSQL running (docker compose up -d postgres) or DATABASE_URL pointing to SQLite.
$root = Resolve-Path "$PSScriptRoot\..\.."
Start-Process powershell -WorkingDirectory "$root\backend" -ArgumentList "-NoExit", "-Command", ".\.venv\Scripts\alembic upgrade head; .\.venv\Scripts\uvicorn app.main:app --reload --port 8000"
Start-Process powershell -WorkingDirectory "$root\frontend" -ArgumentList "-NoExit", "-Command", "npm run dev"
Write-Host "API: http://localhost:8000/docs   UI: http://localhost:3000"
