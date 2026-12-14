@echo off
setlocal EnableDelayedExpansion
title AutoDefend Enterprise EDR - Silent Background Service Installer
cd /d "%~dp0"

:: Check for Administrator elevation
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] Elevating to Administrator...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process cmd -ArgumentList '/k \"\"%~f0\"\"' -Verb RunAs" >nul 2>&1 && exit /b
)

echo ===============================================================================
echo        AUTODEFEND ENTERPRISE EDR - SILENT BACKGROUND SERVICE INSTALLER
echo                 Persistent Endpoint Detection and Response
echo ===============================================================================
echo.
echo [*] Installing persistent EDR endpoint protection as a silent background service...
echo.

set "SCRIPT_DIR=%~dp0"
set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"

:: Detect python runtime - resolve full absolute path
set "PY_EXE="
for /f "delims=" %%I in ('powershell -NoProfile -Command "(Get-Command python -ErrorAction SilentlyContinue).Source" 2^>nul') do (
    if exist "%%I" set "PY_EXE=%%I"
)

if not defined PY_EXE (
    for %%P in (
        "%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
        "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
        "%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
        "C:\Program Files\Python313\python.exe"
        "C:\Program Files\Python312\python.exe"
        "C:\Python312\python.exe"
    ) do (
        if not defined PY_EXE (
            if exist %%P set "PY_EXE=%%~P"
        )
    )
)

if not defined PY_EXE (
    echo.
    echo [!] Python runtime was not found on this computer.
    echo [*] Automatically downloading and installing Python 3.12...
    if exist "%SCRIPT_DIR%\install_python.ps1" (
        powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%\install_python.ps1"
    ) else (
        powershell -NoProfile -ExecutionPolicy Bypass -Command "$ProgressPreference = 'SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; $installer = Join-Path $env:TEMP 'python-setup.exe'; (New-Object Net.WebClient).DownloadFile('https://www.python.org/ftp/python/3.12.3/python-3.12.3-amd64.exe', $installer); Start-Process -FilePath $installer -ArgumentList '/quiet InstallAllUsers=0 PrependPath=1 Include_pip=1' -Wait; Remove-Item $installer -Force -ErrorAction SilentlyContinue"
    )
    for %%P in (
        "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
        "%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
        "C:\Program Files\Python312\python.exe"
    ) do (
        if exist %%P set "PY_EXE=%%~P"
    )
)

if not defined PY_EXE (
    echo [ERROR] Python could not be located. Please install Python 3.10+ and try again.
    pause
    exit /b 1
)

:: Verify psutil
"%PY_EXE%" -c "import psutil" >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Installing psutil dependency...
    "%PY_EXE%" -m pip install psutil --quiet
)

:: Configuration defaults
set "CONFIG_FILE=%~dp0agent_service_config.json"
set "DEF_SERVER=192.168.236.144"
set "DEF_HOST=%COMPUTERNAME%"
if /i "!DEF_HOST!"=="SERVERPC" set "DEF_HOST=CLIENT-PC1"
if /i "!DEF_HOST!"=="SOC-SERVER-01" set "DEF_HOST=CLIENT-PC1"
if /i "!DEF_HOST!"=="MDPC" set "DEF_HOST=CLIENT-PC1"
if /i "!DEF_HOST!"=="FAISAL" set "DEF_HOST=CLIENT-PC1"
set "DEF_USER=%USERNAME%"

:: Remember previous configuration if updating
if exist "%CONFIG_FILE%" (
    for /f "tokens=2 delims=:, " %%a in ('findstr /i "server_ip" "%CONFIG_FILE%"') do if not "%%~a"=="" set "DEF_SERVER=%%~a"
    for /f "tokens=2 delims=:, " %%a in ('findstr /i "hostname" "%CONFIG_FILE%"') do if not "%%~a"=="" set "DEF_HOST=%%~a"
)

:: Reset previous saved configuration and uninstallation flags for clean start
if exist "%CONFIG_FILE%" del /f /q "%CONFIG_FILE%" >nul 2>&1
if exist "%~dp0run_silent_agent.vbs" del /f /q "%~dp0run_silent_agent.vbs" >nul 2>&1
if exist "%~dp0run_agent_service.cmd" del /f /q "%~dp0run_agent_service.cmd" >nul 2>&1
if exist "%~dp0agent_uninstalled.flag" del /f /q "%~dp0agent_uninstalled.flag" >nul 2>&1

:: Terminate any lingering previous background agent processes before clean install
powershell -NoProfile -Command "Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*agent.py*' -or $_.CommandLine -like '*run_agent_service*' -or $_.CommandLine -like '*run_silent_agent*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }" >nul 2>&1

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

:: Automatically configure Windows Defender Firewall and Security Auditing
echo [*] Automatically configuring Windows Security Auditing and EDR Firewall rules...
netsh advfirewall firewall add rule name="AutoDefend EDR Defense (UDP 5550)" dir=in action=allow protocol=UDP localport=5550 profile=any >nul 2>&1
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable >nul 2>&1
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f >nul 2>&1
reg add "HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f >nul 2>&1
auditpol /set /subcategory:"Logon" /success:enable /failure:enable >nul 2>&1
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable >nul 2>&1
auditpol /set /subcategory:"Security Group Management" /success:enable /failure:enable >nul 2>&1

echo.
echo ===============================================================================
echo            AUTODEFEND ENDPOINT CONFIGURATION AND ENROLLMENT
echo ===============================================================================
echo.

set "SIEM_IP="
echo [1] AutoDefend Central SIEM Server IP:
echo     (Look at START_SERVER.bat on your Server PC, e.g. 192.168.236.144)
set /p "SIEM_IP=    Enter Server IP [Default: !DEF_SERVER!]: "
if "!SIEM_IP!"=="" set "SIEM_IP=!DEF_SERVER!"
set "SIEM_IP=!SIEM_IP: =!"

echo.
set "CLIENT_ID="
echo [2] Enterprise Office Scope / Tenant:
echo     (Enter your Organization / Branch Name, e.g. HEAD-OFFICE, BRANCH-1)
set /p "CLIENT_ID=    Enter Office Scope [Default: HEAD-OFFICE]: "
if "!CLIENT_ID!"=="" set "CLIENT_ID=HEAD-OFFICE"
set "CLIENT_ID=!CLIENT_ID: =-!"

echo.
set "PC_NAME="
echo [3] Client Workstation Hostname:
set /p "PC_NAME=    Enter Client PC Name [Default: !DEF_HOST!]: "
if "!PC_NAME!"=="" set "PC_NAME=!DEF_HOST!"
set "PC_NAME=!PC_NAME: =-!"

set "DEPT=IT-Operations"
set "USER_NAME=%DEF_USER%"
set "PASSWORD=admin123"

echo.
echo [*] Enrolling workstation '!PC_NAME!' under Office '!CLIENT_ID!' with SIEM Server (!SIEM_IP!)...
"%PY_EXE%" "%~dp0agent.py" --server "!SIEM_IP!" --client "!CLIENT_ID!" --department "!DEPT!" --hostname "!PC_NAME!" --username "!USER_NAME!" --enroll

:: Save updated configuration to JSON file
(
    echo {
    echo   "server_ip": "!SIEM_IP!",
    echo   "client_id": "!CLIENT_ID!",
    echo   "department": "!DEPT!",
    echo   "hostname": "!PC_NAME!",
    echo   "username": "!USER_NAME!"
    echo }
) > "%CONFIG_FILE%"

:: Create silent launcher batch with automatic watchdog loop to prevent service crashes
set "RUN_CMD=%~dp0run_agent_service.cmd"
(
    echo @echo off
    echo title AutoDefend EDR Agent Service
    echo cd /d "%~dp0"
    echo :SERVICE_LOOP
    echo if exist "%~dp0agent_uninstalled.flag" exit /b 0
    echo "!PY_EXE!" "%~dp0agent.py" --server !SIEM_IP! --client !CLIENT_ID! --department !DEPT! --hostname !PC_NAME! --username !USER_NAME!
    echo if exist "%~dp0agent_uninstalled.flag" exit /b 0
    echo timeout /t 5 /nobreak ^>nul 2^>^&1
    echo goto :SERVICE_LOOP
) > "%RUN_CMD%"

set "VBS_LAUNCHER=%~dp0run_silent_agent.vbs"
(
    echo Set WshShell = CreateObject^("WScript.Shell"^)
    echo WshShell.CurrentDirectory = "%~dp0"
    echo WshShell.Run Chr^(34^) ^& "%RUN_CMD%" ^& Chr^(34^), 0, False
) > "%VBS_LAUNCHER%"

:: Stop and remove previous scheduled tasks if they exist
schtasks /end /tn "AutoDefend_EDR_Service" /f >nul 2>&1
schtasks /delete /tn "AutoDefend_EDR_Service" /f >nul 2>&1
schtasks /end /tn "AutoDefend_EDR_Boot" /f >nul 2>&1
schtasks /delete /tn "AutoDefend_EDR_Boot" /f >nul 2>&1

:: 1. Register in Windows Registry Run keys (Both HKCU and HKLM for 100% startup reliability)
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "AutoDefend_EDR" /t REG_SZ /d "wscript.exe \"%VBS_LAUNCHER%\"" /f >nul 2>&1
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /v "AutoDefend_EDR" /t REG_SZ /d "wscript.exe \"%VBS_LAUNCHER%\"" /f >nul 2>&1

:: 2. Register Startup Boot trigger in Task Scheduler (Starts on PC power-on even before user logs in)
schtasks /create /tn "AutoDefend_EDR_Boot" /tr "wscript.exe \"%VBS_LAUNCHER%\"" /sc onstart /ru SYSTEM /rl HIGHEST /f >nul 2>&1

:: 3. Register Logon trigger in Task Scheduler with highest admin privileges
schtasks /create /tn "AutoDefend_EDR_Service" /tr "wscript.exe \"%VBS_LAUNCHER%\"" /sc onlogon /rl HIGHEST /f >nul 2>&1

:: Start background instance immediately
wscript.exe "%VBS_LAUNCHER%" >nul 2>&1

echo.
echo ===============================================================================
echo  [SUCCESS] AutoDefend Enterprise EDR is Active and Running!
echo.
echo  - Service Mode:        Silent Windows Background Service (Zero Window)
echo  - Auto-Start:          ENABLED (Starts automatically on system boot / logon)
echo  - Central SIEM Server: !SIEM_IP!
echo  - Office Scope:        !CLIENT_ID!
echo  - PC Hostname:         !PC_NAME!
echo  - Assigned User:       !USER_NAME!
echo  - EDR Active Defense:  UDP 5550 (Remote Process Kill ^& Firewall Containment)
echo  - SOC Web Console:     http://!SIEM_IP!:8501
echo ===============================================================================
echo.
pause
