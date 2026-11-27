@echo off
chcp 65001 >nul
title Bang dieu khien tan cong (demo)
cd /d "%~dp0"
if not exist "backend\.venv\Scripts\python.exe" (
  echo Chua cai dat. Hay chay CHAY-DEMO.bat truoc.
  pause
  exit /b 1
)
echo Bang dieu khien tan cong gia lap: http://127.0.0.1:8800
echo Chi nham vao vi mau cua ban demo. He thong SecOps phai dang chay (CHAY-DEMO.bat).
set PYTHONUTF8=1
"backend\.venv\Scripts\python.exe" attacker\console.py
pause
