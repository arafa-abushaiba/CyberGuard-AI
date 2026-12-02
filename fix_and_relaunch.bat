@echo off
title CyberGuard Fix And Relaunch
echo ========================================
echo Killing any stale Python/Streamlit/Uvicorn processes...
echo ========================================
taskkill /F /IM python.exe /T >nul 2>&1
taskkill /F /IM pythonw.exe /T >nul 2>&1
timeout /t 2 /nobreak >nul
echo.
echo ========================================
echo Installing/upgrading dependencies...
echo ========================================
cd /d "%~dp0"
python -m pip install --upgrade -r requirements.txt
echo.
echo ========================================
echo Dependencies installed. Launching CyberGuard AI...
echo ========================================
timeout /t 2 /nobreak >nul
start "" "%~dp0START_HERE.bat"
echo.
echo Done. You can close this window.
pause
