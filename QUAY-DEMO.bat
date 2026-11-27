@echo off
chcp 65001 >nul
setlocal
title SecOps Agents - Quay demo
cd /d "%~dp0"
echo.
echo   Demo tu dong theo ba\kich-ban-demo.md (khoang 4 phut, co giong doc va nhac nen)
echo   Can mang de tao giong doc (Edge TTS). Khong co mang: QUAY-DEMO.bat --no-voice
echo   Video MP4 se luu trong demo\output\
echo.
if not exist "backend\.venv\Scripts\python.exe" (echo [!] Hay chay CHAY-DEMO.bat mot lan truoc. & pause & exit /b 1)

netstat -ano | findstr ":8000 " | findstr LISTENING >nul || (
  echo [*] Server chua chay, dang bat CHAY-DEMO.bat...
  start "SecOps Agents" "%~dp0CHAY-DEMO.bat"
  timeout /t 25 /nobreak >nul
)

"backend\.venv\Scripts\python.exe" -c "import playwright" 2>nul || (
  echo [*] Lan dau: cai Playwright va trinh duyet Chromium...
  "backend\.venv\Scripts\python.exe" -m pip install -q --disable-pip-version-check playwright imageio-ffmpeg edge-tts
  "backend\.venv\Scripts\python.exe" -m playwright install chromium
)
"backend\.venv\Scripts\python.exe" -c "import imageio_ffmpeg" 2>nul || "backend\.venv\Scripts\python.exe" -m pip install -q imageio-ffmpeg
"backend\.venv\Scripts\python.exe" -c "import edge_tts" 2>nul || "backend\.venv\Scripts\python.exe" -m pip install -q edge-tts

netstat -ano | findstr ":8800 " | findstr LISTENING >nul || (
  echo [*] Cong cu tan cong chua chay, dang bat TAN-CONG-DEMO.bat...
  start "Tan cong demo" "%~dp0TAN-CONG-DEMO.bat"
  timeout /t 6 /nobreak >nul
)

set PYTHONUTF8=1
"backend\.venv\Scripts\python.exe" demo\demo_tour.py %*
echo.
echo Xong. Mo thu muc demo\output de lay video.
start "" "%~dp0demo\output"
pause
