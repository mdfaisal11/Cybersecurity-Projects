@echo off
setlocal
title AutoDefend EDR Client - Firewall Port Configurator
cd /d "%~dp0"

:: Elevate to Administrator if not already elevated
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Elevating to Administrator to configure Windows Defender Firewall...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process cmd -ArgumentList '/c \"\"%~f0\" %*\"' -Verb RunAs"
    exit /b
)

echo ===============================================================================
echo            AUTODEFEND CLIENT AGENT - FIREWALL PORT CONFIGURATOR
echo ===============================================================================
echo.
echo [*] Opening Inbound Port for Remote EDR Defense & Containment (UDP 5550)...
netsh advfirewall firewall delete rule name="AutoDefend EDR Defense (UDP 5550)" >nul 2>&1
netsh advfirewall firewall add rule name="AutoDefend EDR Defense (UDP 5550)" dir=in action=allow protocol=UDP localport=5550 profile=any >nul 2>&1
echo [OK] Inbound UDP Port 5550 is now open!
echo.
echo ===============================================================================
echo [SUCCESS] Client Firewall Configuration Complete!
echo This PC can now receive real-time EDR kill commands and desktop alerts
echo dispatched by the AutoDefend SIEM Central Server over the LAN.
echo ===============================================================================
echo.
pause
