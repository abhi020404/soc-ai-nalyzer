# AITCIP Platform Launcher

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  Starting AI IOC Analyzer (AITCIP) Platform" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Start backend process from workspace root
Write-Host "[*] Starting FastAPI Backend server on port 8000..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", ".\backend\venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000"

# 2. Start frontend process
Write-Host "[*] Starting Vite React + Tailwind CSS Dev Server on port 5173..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd frontend; npm run dev"

Write-Host "----------------------------------------------------------" -ForegroundColor Yellow
Write-Host "[+] Complete! The servers are spinning up." -ForegroundColor Green
Write-Host "    - API Docs:   http://localhost:8000/docs" -ForegroundColor Cyan
Write-Host "    - Dashboard:  http://localhost:5173" -ForegroundColor Cyan
Write-Host "    Default Login Credentials:" -ForegroundColor Green
Write-Host "      Username: admin" -ForegroundColor Yellow
Write-Host "      Password: admin123" -ForegroundColor Yellow
Write-Host "==========================================================" -ForegroundColor Cyan
