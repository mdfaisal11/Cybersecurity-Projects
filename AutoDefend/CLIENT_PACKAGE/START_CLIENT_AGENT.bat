@echo off
setlocal EnableDelayedExpansion
title AutoDefend Enterprise EDR - Client Agent
cd /d "%~dp0"
chcp 65001 >nul
set PYTHONIOENCODING=utf-8
set PYTHONUTF8=1

:: -----------------------------------------------------------------------------
:: Elevate to Administrator for Full Sensor Access & Windows Event Log Telemetry
:: -----------------------------------------------------------------------------
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process cmd -ArgumentList '/k \"\"%~f0\"\"' -Verb RunAs" >nul 2>&1 && exit /b
    echo [!] Notice: Running in Standard Mode. For full Defender threat telemetry, right-click and choose Run as Administrator.
    echo.
)

echo ===============================================================================
echo            AUTODEFEND ENTERPRISE EDR - ENDPOINT CLIENT AGENT
echo                 Continuous Protection and Active Containment
echo ===============================================================================
echo.

:: -----------------------------------------------------------------------------
:: Step 1: Detect or Automatically Install Python Runtime
:: -----------------------------------------------------------------------------
echo [*] Checking Python runtime environment on this Client PC...

set "PY_CMD="

python -c "import sys" >nul 2>&1
if %errorlevel% equ 0 (
    set "PY_CMD=python"
    goto :PYTHON_READY
)

py -c "import sys" >nul 2>&1
if %errorlevel% equ 0 (
    set "PY_CMD=py"
    goto :PYTHON_READY
)

for %%P in (
    "%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python310\python.exe"
    "C:\Program Files\Python313\python.exe"
    "C:\Program Files\Python312\python.exe"
    "C:\Program Files\Python311\python.exe"
    "C:\Program Files\Python310\python.exe"
    "C:\Python312\python.exe"
    "C:\Python311\python.exe"
    "C:\Python310\python.exe"
) do (
    if exist %%P (
        %%P -c "import sys" >nul 2>&1
        if not errorlevel 1 (
            set "PY_CMD=%%~P"
            goto :PYTHON_READY
        )
    )
)

:: If not found, AUTOMATICALLY INSTALL PYTHON
echo.
echo ===============================================================================
echo [!] Python was not detected on this Client PC.
echo [*] AutoDefend is now AUTOMATICALLY installing Python 3.12...
echo [*] Please wait a moment while the runtime is downloaded and installed...
echo ===============================================================================
echo.

if exist "%~dp0install_python.ps1" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_python.ps1"
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "$ProgressPreference = 'SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; $installer = Join-Path $env:TEMP 'python-setup.exe'; (New-Object Net.WebClient).DownloadFile('https://www.python.org/ftp/python/3.12.3/python-3.12.3-amd64.exe', $installer); Start-Process -FilePath $installer -ArgumentList '/quiet InstallAllUsers=0 PrependPath=1 Include_pip=1' -Wait; Remove-Item $installer -Force -ErrorAction SilentlyContinue"
)

:: Refresh Registry Environment Paths into Current Session
for /f "tokens=2*" %%A in ('reg query "HKCU\Environment" /v Path 2^>nul') do set "USER_PATH=%%B"
for /f "tokens=2*" %%A in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" /v Path 2^>nul') do set "SYS_PATH=%%B"
set "PATH=%USER_PATH%;%SYS_PATH%;%PATH%"

for %%P in (
    "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
    "C:\Program Files\Python312\python.exe"
    "C:\Program Files\Python313\python.exe"
    "C:\Python312\python.exe"
) do (
    if exist %%P (
        set "PY_CMD=%%~P"
        goto :PYTHON_READY
    )
)

python -c "import sys" >nul 2>&1
if %errorlevel% equ 0 (
    set "PY_CMD=python"
    goto :PYTHON_READY
)

py -c "import sys" >nul 2>&1
if %errorlevel% equ 0 (
    set "PY_CMD=py"
    goto :PYTHON_READY
)

echo [ERROR] Python installation could not be completed automatically.
echo Please check your internet connection and re-run START_CLIENT_AGENT.bat.
pause
exit /b 1

:PYTHON_READY
for %%I in ("%PY_CMD%") do set "PY_DIR=%%~dpI"
if exist "%PY_DIR%" set "PATH=%PY_DIR%;%PY_DIR%\Scripts;%PATH%"

echo [OK] Using Python Interpreter: %PY_CMD%
echo.

:: -----------------------------------------------------------------------------
:: Step 2: Automatically Verify and Install Agent Dependency
:: -----------------------------------------------------------------------------
"%PY_CMD%" -c "import psutil" >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Automatically installing agent dependency psutil...
    "%PY_CMD%" -m pip install psutil --quiet
    echo [OK] psutil dependency installed.
) else (
    echo [OK] Agent dependency psutil verified.
)
echo.

:: -----------------------------------------------------------------------------
:: Step 3: Configure Server IP, Tenant, Department, PC Name, and User Credentials
:: -----------------------------------------------------------------------------
:: Configuration defaults
set "CONFIG_FILE=%~dp0agent_service_config.json"
set "DEF_SERVER=192.168.236.144"
set "DEF_TENANT=HEAD-OFFICE"
set "DEF_DEPT=IT-Operations"
set "DEF_HOST=%COMPUTERNAME%"
if /i "!DEF_HOST!"=="SERVERPC" set "DEF_HOST=CLIENT-PC1"
if /i "!DEF_HOST!"=="SOC-SERVER-01" set "DEF_HOST=CLIENT-PC1"
if /i "!DEF_HOST!"=="MDPC" set "DEF_HOST=CLIENT-PC1"
if /i "!DEF_HOST!"=="FAISAL" set "DEF_HOST=CLIENT-PC1"
set "DEF_USER=%USERNAME%"
set "DEF_PWD=admin123"

:: Reset previous saved configuration for clean start
if exist "%CONFIG_FILE%" del /f /q "%CONFIG_FILE%" >nul 2>&1
if exist "%~dp0agent_uninstalled.flag" del /f /q "%~dp0agent_uninstalled.flag" >nul 2>&1

:: Restore full network connectivity and lift any lingering firewall quarantine
echo [*] Ensuring full Internet connectivity and lifting any lingering firewall quarantine...
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Block_Out" >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Block_In" >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Allow_SIEM_Out" >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Allow_SIEM_In" >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Allow_Local" >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Allow_Local_In" >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Allow_DNS" >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Allow_DHCP" >nul 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-NetFirewallRule -DisplayName 'AutoDefend_Block_*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'AutoDefend_Block_(192|10|172|127|8_8|1_1)' } | Remove-NetFirewallRule -ErrorAction SilentlyContinue" >nul 2>&1
ipconfig /flushdns >nul 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue" >nul 2>&1

:START_CLIENT_INPUT
echo ===============================================================================
echo            AUTODEFEND ENDPOINT CONFIGURATION AND ENROLLMENT
echo ===============================================================================
echo.

set "SERVER_IP="
echo [1] AutoDefend Central SIEM Server IP:
echo     (Look at START_SERVER.bat on your Server PC, e.g. 192.168.236.144)
set /p "SERVER_IP=    Enter Server IP [Default: !DEF_SERVER!]: "
if "!SERVER_IP!"=="" set "SERVER_IP=!DEF_SERVER!"
set "SERVER_IP=!SERVER_IP: =!"

echo.
set "OFFICE_ID="
echo [2] Enterprise Office Scope / Tenant:
echo     (Enter your Organization / Branch Name, e.g. HEAD-OFFICE, BRANCH-1)
set /p "OFFICE_ID=    Enter Office Scope [Default: !DEF_TENANT!]: "
if "!OFFICE_ID!"=="" set "OFFICE_ID=!DEF_TENANT!"
set "OFFICE_ID=!OFFICE_ID: =-!"

echo.
set "CLIENT_NAME="
echo [3] Client Workstation Hostname:
set /p "CLIENT_NAME=    Enter Client PC Name [Default: !DEF_HOST!]: "
if "!CLIENT_NAME!"=="" set "CLIENT_NAME=!DEF_HOST!"
set "CLIENT_NAME=!CLIENT_NAME: =-!"

set "DEPT=IT-Operations"
set "USER_NAME=%DEF_USER%"
set "PASSWORD=admin123"

echo.
echo [*] Enrolling workstation '!CLIENT_NAME!' under Office '!OFFICE_ID!' with SIEM Server (!SERVER_IP!)...
"%PY_CMD%" "%~dp0agent.py" --server "!SERVER_IP!" --client "!OFFICE_ID!" --department "!DEPT!" --hostname "!CLIENT_NAME!" --username "!USER_NAME!" --enroll

:: Save verified configuration to JSON file
(
    echo {
    echo   "server_ip": "!SERVER_IP!",
    echo   "client_id": "!OFFICE_ID!",
    echo   "department": "!DEPT!",
    echo   "hostname": "!CLIENT_NAME!",
    echo   "username": "!USER_NAME!"
    echo }
) > "%CONFIG_FILE%"

echo.
echo ===============================================================================
echo Connecting to AutoDefend Server: !SERVER_IP!
echo Enterprise Office Scope:        !OFFICE_ID!
echo Client Workstation Hostname:    !CLIENT_NAME!
echo Assigned User:                  !USER_NAME!
echo EDR Defense Port:               UDP 5550 (ACTIVE)
echo Web SOC Console:                http://!SERVER_IP!:8501
echo ===============================================================================
echo.
echo Starting Endpoint Security Agent...
"%PY_CMD%" "%~dp0agent.py" --server "!SERVER_IP!" --client "!OFFICE_ID!" --department "!DEPT!" --hostname "!CLIENT_NAME!" --username "!USER_NAME!"
if !errorlevel! neq 0 (
    echo.
    echo [ERROR] Agent stopped with error code !errorlevel!.
)
echo.
pause
