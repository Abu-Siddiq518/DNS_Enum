@echo off
title Domain Recon - Enumeration Suite
color 0A

echo.
echo  ============================================
echo    DOMAIN RECON — Enumeration Suite
echo  ============================================
echo.

:: Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python is not installed or not in PATH.
    echo Please install Python 3.8+ from https://python.org
    pause
    exit /b 1
)

echo [*] Python found.

:: Install dependencies
echo [*] Installing required packages...
pip install -r requirements.txt --quiet

if errorlevel 1 (
    echo [ERROR] Failed to install packages.
    pause
    exit /b 1
)

echo [*] Dependencies installed.
echo.
echo [*] Starting Flask server on http://localhost:5000
echo [*] Press CTRL+C to stop the server.
echo.

:: Open browser after 1.5 seconds
start /b cmd /c "timeout /t 2 >nul && start http://localhost:5000"

:: Start Flask app
python app.py

pause
