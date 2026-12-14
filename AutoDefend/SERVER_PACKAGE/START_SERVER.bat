@echo off
setlocal
title AutoDefend Enterprise SIEM - Server Master Launcher
cd /d "%~dp0"
chcp 65001 >nul
set PYTHONIOENCODING=utf-8
set PYTHONUTF8=1

:: Check for Administrator elevation (Required for Windows Defender Firewall configuration)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Requesting Administrator elevation to configure Windows Defender Firewall...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process cmd -ArgumentList '/k \"\"%~f0\"\"' -Verb RunAs" >nul 2>&1 && exit /b
)

echo ===============================================================================
echo              AUTODEFEND ENTERPRISE SIEM / SOAR / XDR PLATFORM
echo                    Central Security Operations Server
echo ===============================================================================
echo.

:: -----------------------------------------------------------------------------
:: Step 1: Detect or Automatically Install Python Runtime
:: -----------------------------------------------------------------------------
echo [*] Checking Python runtime environment on this Server VM...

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
echo [!] Python was not detected on this Server VM.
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
echo Please check your internet connection and re-run START_SERVER.bat.
pause
exit /b 1

:PYTHON_READY
for %%I in ("%PY_CMD%") do set "PY_DIR=%%~dpI"
if exist "%PY_DIR%" set "PATH=%PY_DIR%;%PY_DIR%Scripts;%PATH%"

echo [OK] Using Python Interpreter: %PY_CMD%
echo.

:: -----------------------------------------------------------------------------
:: Step 2: Automatically Verify and Install Server Dependencies
:: -----------------------------------------------------------------------------
echo [*] Checking server dependencies...
"%PY_CMD%" -c "import streamlit, pandas, plotly, psutil" >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Automatically installing required server packages via pip...
    "%PY_CMD%" -m pip install -r requirements.txt --quiet
    echo [OK] All dependencies successfully installed.
) else (
    echo [OK] All server dependencies verified.
)
echo.

:: -----------------------------------------------------------------------------
:: Step 3: Initialize Central Security Database and Backup Snapshot
:: -----------------------------------------------------------------------------
echo [1/3] Initializing Central Security Database and Threat Intelligence...
"%PY_CMD%" -c "import database; database.init_db(); database.backup_database()"

:: Configure Server Firewall Ports automatically and set network profile to Private
echo [*] Automatically configuring Windows Defender Firewall and Network Isolation...
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Block_Out" >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Block_In" >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend SIEM Web Console (TCP 8501)" >nul 2>&1
netsh advfirewall firewall add rule name="AutoDefend SIEM Web Console (TCP 8501)" dir=in action=allow protocol=TCP localport=8501 profile=any >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend SIEM Syslog (UDP 514)" >nul 2>&1
netsh advfirewall firewall add rule name="AutoDefend SIEM Syslog (UDP 514)" dir=in action=allow protocol=UDP localport=514 profile=any >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend SIEM Syslog Fallback (UDP 5514)" >nul 2>&1
netsh advfirewall firewall add rule name="AutoDefend SIEM Syslog Fallback (UDP 5514)" dir=in action=allow protocol=UDP localport=5514 profile=any >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend EDR Defense (UDP 5550)" >nul 2>&1
netsh advfirewall firewall add rule name="AutoDefend EDR Defense (UDP 5550)" dir=in action=allow protocol=UDP localport=5550 profile=any >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend SIEM HTTP Collector (TCP 8088)" >nul 2>&1
netsh advfirewall firewall add rule name="AutoDefend SIEM HTTP Collector (TCP 8088)" dir=in action=allow protocol=TCP localport=8088 profile=any >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend SIEM HTTP Fallback (TCP 8550)" >nul 2>&1
netsh advfirewall firewall add rule name="AutoDefend SIEM HTTP Fallback (TCP 8550)" dir=in action=allow protocol=TCP localport=8550 profile=any >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend SIEM ICMP Ping (IPv4-In)" >nul 2>&1
netsh advfirewall firewall add rule name="AutoDefend SIEM ICMP Ping (IPv4-In)" dir=in action=allow protocol=ICMPv4:8,any profile=any >nul 2>&1

powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-NetConnectionProfile | Where-Object { $_.InterfaceAlias -like '*VMware*' -or $_.InterfaceAlias -like '*Ethernet*' -or $_.InterfaceAlias -like '*vEthernet*' } | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue" >nul 2>&1

:: -----------------------------------------------------------------------------
:: Step 4: Launch Log Receiver and Web Console
:: -----------------------------------------------------------------------------
echo [2/3] Starting Standalone EDR and Syslog Ingestion Pipeline on UDP 514 and 5514...
start "AutoDefend Receiver" cmd /k ""%PY_CMD%" receiver.py"
ping -n 3 127.0.0.1 >nul

echo [3/3] Starting SOC Analyst Web Console on 0.0.0.0:8501...
start "AutoDefend Web Console" cmd /k ""%PY_CMD%" -m streamlit run app.py --server.port 8501 --server.address 0.0.0.0 --server.headless true --browser.gatherUsageStats false"

echo ===============================================================================
echo [SUCCESS] AutoDefend Enterprise SIEM and XDR Platform is Live!
echo.
echo - Local Web Console:       http://localhost:8501
echo - Ingestion Ports:         UDP 514 (Primary) and UDP 5514 (Secondary)
echo - HTTP Event Ingestion:    TCP 8088 (HEC and Agent Registration API)
echo - Active Defense / EDR:    UDP 5550 (Containment and Process Termination)
echo.
echo *******************************************************************************
echo   DETECTED SERVER IP ADDRESSES FOR CLIENT COMPUTERS:
for /f "tokens=2 delims=:" %%a in ('ipconfig ^| findstr /c:"IPv4 Address"') do (
    for /f "tokens=1" %%b in ("%%a") do echo     -> http://%%b:8501  [Enter %%b on Client PC]
)
echo.
echo   * VMware Virtual Machines: Use your VMnet IP (e.g. 192.168.236.1)
echo   * Physical PCs / Laptops:  Use your LAN/Wi-Fi IP (e.g. 192.168.1.70)
echo *******************************************************************************
echo ===============================================================================
echo.
echo Keep the receiver and web console windows open while running the SIEM.
pause
