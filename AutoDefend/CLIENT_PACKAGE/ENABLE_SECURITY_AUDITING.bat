@echo off
setlocal
title AutoDefend EDR Client - Windows Security Auditing Configurator
cd /d "%~dp0"

:: Elevate to Administrator if not already elevated
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Elevating to Administrator to configure Windows audit policies...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process cmd -ArgumentList '/c \"\"%~f0\" %*\"' -Verb RunAs"
    exit /b
)

echo ===============================================================================
echo        AutoDefend Enterprise EDR - Windows Security Auditing Configurator
echo ===============================================================================
echo.
echo [*] 1. Enabling Process Creation Auditing (Event ID 4688)...
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable >nul 2>&1

echo [*] 2. Enabling Command-Line Auditing in Process Creation Events...
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f >nul 2>&1

echo [*] 3. Enabling PowerShell Script Block Logging (Event ID 4104)...
reg add "HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f >nul 2>&1

echo [*] 4. Enabling Logon / Authentication Auditing (Event IDs 4624, 4625)...
auditpol /set /subcategory:"Logon" /success:enable /failure:enable >nul 2>&1

echo [*] 5. Enabling User Account and Group Membership Auditing (Event IDs 4720, 4728)...
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable >nul 2>&1
auditpol /set /subcategory:"Security Group Management" /success:enable /failure:enable >nul 2>&1

echo.
echo ===============================================================================
echo [OK] Windows Advanced Security Auditing successfully configured!
echo The AutoDefend EDR Agent will now receive full process, command-line,
echo and PowerShell telemetry from the operating system.
echo ===============================================================================
echo.
pause
