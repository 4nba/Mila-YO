@echo off
title Mila YO - System L3 Hybrid TUN (Admin)
cd /d "%~dp0"
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges for Wintun L3 TUN mode...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
echo Starting Mila YO in system-wide L3 Hybrid TUN mode...
echo Press Ctrl+C to stop and automatically restore Windows routes.
echo.
milayo-cli.exe run --tun --tun-mode hybrid %*
pause
