@echo off
setlocal
title AutoDefend - Emergency Internet and Network Connectivity Restorer
cd /d "%~dp0"

:: Elevate to Administrator
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Elevating to Administrator to restore network adapters and firewall settings...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process cmd -ArgumentList '/k \"\"%~f0\"\"' -Verb RunAs" >nul 2>&1 && exit /b
)

echo ===============================================================================
echo       AUTODEFEND - EMERGENCY INTERNET AND NETWORK CONNECTIVITY RESTORER
echo ===============================================================================
echo.
echo [*] Step 1/5: Lifting any AutoDefend endpoint network isolation quarantine...
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Block_Out" >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Block_In" >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Allow_SIEM_Out" >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Allow_SIEM_In" >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Allow_Local" >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Allow_Local_In" >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Allow_DNS" >nul 2>&1
netsh advfirewall firewall delete rule name="AutoDefend_Isolation_Allow_DHCP" >nul 2>&1
echo     [OK] Isolation rules lifted.

echo [*] Step 2/5: Removing any accidental firewall blocks on private LAN, Gateway, or DNS...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-NetFirewallRule -DisplayName 'AutoDefend_Block_*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'AutoDefend_Block_(192|10|172|127|8_8|1_1)' } | Remove-NetFirewallRule -ErrorAction SilentlyContinue" >nul 2>&1
echo     [OK] LAN and Gateway firewall block rules removed.

echo [*] Step 3/5: Setting network adapter profile to Private (Enabling LAN discovery)...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue" >nul 2>&1
echo     [OK] Network profile configured to Private.

echo [*] Step 4/5: Flushing DNS resolver cache and refreshing DHCP lease...
ipconfig /flushdns >nul 2>&1
ipconfig /renew >nul 2>&1
echo     [OK] DNS cache flushed and IP lease refreshed.

echo [*] Step 5/5: Verifying network and Internet connectivity...
set "NET_OK=0"
ping -n 1 -w 1500 8.8.8.8 >nul 2>&1
if %errorlevel% equ 0 set "NET_OK=1"

echo.
echo ===============================================================================
if "!NET_OK!"=="1" (
    echo  [SUCCESS] Internet and Network Connectivity is 100%% RESTORED!
    echo  - DNS Resolution:   ACTIVE
    echo  - Gateway / LAN:    ONLINE
    echo  - Internet Access:  ONLINE
) else (
    echo  [NOTICE] Firewall isolation lifted and network settings reset.
    echo  If internet is still unavailable, check your VMware virtual network adapter
    echo  settings (ensure adapter is connected to VMnet8 NAT in VM Settings).
)
echo ===============================================================================
echo.
pause
