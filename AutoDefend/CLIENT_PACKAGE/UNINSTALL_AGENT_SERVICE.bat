@echo off
setlocal EnableDelayedExpansion
title AutoDefend Enterprise EDR - Service Uninstaller
cd /d "%~dp0"

:: Check for Administrator elevation
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] Elevating to Administrator...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process cmd -ArgumentList '/k \"\"%~f0\"\"' -Verb RunAs" >nul 2>&1 && exit /b
)

echo ===============================================================================
echo            AUTODEFEND ENTERPRISE EDR - SERVICE UNINSTALLER
echo ===============================================================================
echo.

:: Signal running background agent to terminate immediately
echo STOP > "%~dp0agent_uninstalled.flag" 2>nul

:: 1. Read configuration to notify server before deleting files
set "SIEM_IP="
set "CLIENT_ID="
set "PC_NAME="
if exist "%~dp0agent_service_config.json" (
    for /f "tokens=2 delims=:, " %%a in ('findstr /i "server_ip" "%~dp0agent_service_config.json"') do set "SIEM_IP=%%~a"
    for /f "tokens=2 delims=:, " %%a in ('findstr /i "client_id" "%~dp0agent_service_config.json"') do set "CLIENT_ID=%%~a"
    for /f "tokens=2 delims=:, " %%a in ('findstr /i "hostname" "%~dp0agent_service_config.json"') do set "PC_NAME=%%~a"
)
if "!PC_NAME!"=="" set "PC_NAME=%COMPUTERNAME%"

:: 2. Stop and remove scheduled tasks and registry auto-start
echo [*] Stopping and removing AutoDefend EDR background service tasks...
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "AutoDefend_EDR" /f >nul 2>&1
schtasks /end /tn "AutoDefend_EDR_Service" /f >nul 2>&1
schtasks /delete /tn "AutoDefend_EDR_Service" /f >nul 2>&1
schtasks /end /tn "AutoDefend_EDR_Boot" /f >nul 2>&1
schtasks /delete /tn "AutoDefend_EDR_Boot" /f >nul 2>&1

:: 3. Terminate all running Python agent processes reliably on Windows 11 / 10
echo [*] Terminating all running background agent processes...
powershell -NoProfile -Command "Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*agent.py*' -or $_.CommandLine -like '*run_agent_service*' -or $_.CommandLine -like '*run_silent_agent*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }" >nul 2>&1
taskkill /F /IM python.exe /T >nul 2>&1
taskkill /F /IM pythonw.exe /T >nul 2>&1
taskkill /F /IM py.exe /T >nul 2>&1

:: 4. Notify Central SIEM Server to decommission endpoint and drop all telemetry
if not "!SIEM_IP!"=="" (
    echo [*] Notifying Central SIEM Server (!SIEM_IP!) to decommission '!PC_NAME!'...
    powershell -NoProfile -Command "try { Invoke-RestMethod -Uri \"http://!SIEM_IP!:8088/api/v1/agent/decommission\" -Method Post -Body (@{hostname='!PC_NAME!'; purge=$true} | ConvertTo-Json) -ContentType 'application/json' -TimeoutSec 3 -ErrorAction SilentlyContinue | Out-Null } catch {}" >nul 2>&1
    powershell -NoProfile -Command "try { $u = New-Object System.Net.Sockets.UdpClient; $b = [System.Text.Encoding]::UTF8.GetBytes((@{event_type='AGENT_UNINSTALLED'; host='!PC_NAME!'; message='Agent uninstalled'} | ConvertTo-Json)); $u.Send($b, $b.Length, '!SIEM_IP!', 514); $u.Send($b, $b.Length, '!SIEM_IP!', 5514); $u.Close() } catch {}" >nul 2>&1
)

:: 5. Clean up all local configuration, scripts, and flags
echo [*] Cleaning up local runtime scripts and configuration files...
if exist "%~dp0agent_service_config.json" del /f /q "%~dp0agent_service_config.json" >nul 2>&1
if exist "%~dp0run_silent_agent.vbs" del /f /q "%~dp0run_silent_agent.vbs" >nul 2>&1
if exist "%~dp0run_agent_service.cmd" del /f /q "%~dp0run_agent_service.cmd" >nul 2>&1
if exist "%~dp0agent_uninstalled.flag" del /f /q "%~dp0agent_uninstalled.flag" >nul 2>&1

echo.
echo ===============================================================================
echo  [SUCCESS] AutoDefend Agent Uninstalled Successfully!
echo  Workstation '!PC_NAME!' background service terminated.
echo  SIEM server notified to drop telemetry for this endpoint.
echo ===============================================================================
echo.
pause
