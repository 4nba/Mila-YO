@echo off
title Mila YO (DPI + Smart-DNS + Telegram WS)
cd /d "%~dp0"
echo Starting Mila YO in user-space mode (no admin rights needed)...
echo   SOCKS5 DPI : 127.0.0.1:10808
echo   Smart-DNS  : 127.0.0.1:1053
echo   TG WS Proxy: 127.0.0.1:1443
echo   Control API: 127.0.0.1:17890 (/status)
echo.
milayo-cli.exe run %*
pause
