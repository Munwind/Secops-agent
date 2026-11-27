@echo off
chcp 65001 >nul
setlocal
title He thong da tac tu SecOps
cd /d "%~dp0"

echo.
echo   He thong da tac tu SecOps - MoMo Tech Contest 2026
echo   ---------------------------------
echo.

where python >nul 2>nul || (echo [!] Chua co Python 3.10+. Cai tu https://www.python.org/downloads/ roi chay lai. & pause & exit /b 1)

if not exist ".env" (
  echo [*] Tao file .env tu .env.example ^(dien NVIDIA_API_KEY de dung LLM that^)
  copy /y ".env.example" ".env" >nul
)

if not exist "backend\.venv\Scripts\python.exe" (
  echo [*] Lan dau: tao moi truong Python va cai thu vien ^(1-3 phut^)...
  python -m venv "backend\.venv" || (echo [!] Khong tao duoc venv & pause & exit /b 1)
  "backend\.venv\Scripts\python.exe" -m pip install -q --disable-pip-version-check -r "backend\requirements.txt" || (echo [!] Cai thu vien that bai & pause & exit /b 1)
)

if not exist "web\out\index.html" (
  where npm >nul 2>nul || (echo [!] Chua co Node.js 18+ de build giao dien. Cai tu https://nodejs.org roi chay lai. & pause & exit /b 1)
  echo [*] Build giao dien dashboard...
  pushd web
  if not exist "node_modules" call npm ci --no-audit --no-fund
  call npm run build || (popd & echo [!] Build giao dien that bai & pause & exit /b 1)
  popd
)

netstat -ano | findstr ":8000 " | findstr LISTENING >nul && (
  echo [*] Server da chay san, mo trinh duyet...
  start "" "http://127.0.0.1:8000/"
  exit /b 0
)

echo [*] Khoi dong server tai http://127.0.0.1:8000  ^(dong cua so nay de tat^)
start "" /b cmd /c "timeout /t 6 /nobreak >nul && start "" http://127.0.0.1:8000/"
set PYTHONUTF8=1
cd backend
".venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port 8000
pause
