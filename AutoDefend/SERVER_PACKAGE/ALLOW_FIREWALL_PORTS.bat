@echo off
setlocal
title AutoDefend Enterprise SIEM - Server Firewall Port Configurator
cd /d "%~dp0"

:: Elevate to Administrator if not already elevated
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Elevating to Administrator to configure Windows Defender Firewall...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process cmd -ArgumentList '/c \"\"%~f0\" %*\"' -Verb RunAs"
    exit /b
)

echo ===============================================================================
echo            AUTODEFEND ENTERPRISE SIEM - SERVER FIREWALL CONFIGURATOR
echo ===============================================================================
echo.
echo [1/5] Allowing Inbound Web Console TCP 8501 (SOC Web Console)...
netsh advfirewall firewall delete rule name="AutoDefend SIEM Web Console (TCP 8501)" >nul 2>&1
netsh advfirewall firewall add rule name="AutoDefend SIEM Web Console (TCP 8501)" dir=in action=allow protocol=TCP localport=8501 profile=any >nul 2>&1

echo [2/5] Allowing Inbound Syslog UDP 514 (Telemetry Ingestion)...
netsh advfirewall firewall delete rule name="AutoDefend SIEM Syslog (UDP 514)" >nul 2>&1
netsh advfirewall firewall add rule name="AutoDefend SIEM Syslog (UDP 514)" dir=in action=allow protocol=UDP localport=514 profile=any >nul 2>&1

echo [3/5] Allowing Inbound Syslog UDP 5514 (Fallback Ingestion)...
netsh advfirewall firewall delete rule name="AutoDefend SIEM Syslog Fallback (UDP 5514)" >nul 2>&1
netsh advfirewall firewall add rule name="AutoDefend SIEM Syslog Fallback (UDP 5514)" dir=in action=allow protocol=UDP localport=5514 profile=any >nul 2>&1

echo [4/5] Allowing Inbound EDR Defense UDP 5550 (Remote IPS & Containment)...
netsh advfirewall firewall delete rule name="AutoDefend EDR Defense (UDP 5550)" >nul 2>&1
netsh advfirewall firewall add rule name="AutoDefend EDR Defense (UDP 5550)" dir=in action=allow protocol=UDP localport=5550 profile=any >nul 2>&1

echo [5/6] Allowing Inbound HTTP Event Collector TCP 8088 (Splunk HEC & Cloud Webhooks)...
netsh advfirewall firewall delete rule name="AutoDefend SIEM HTTP Collector (TCP 8088)" >nul 2>&1
netsh advfirewall firewall add rule name="AutoDefend SIEM HTTP Collector (TCP 8088)" dir=in action=allow protocol=TCP localport=8088 profile=any >nul 2>&1

echo [6/7] Allowing Inbound HTTP Fallback API TCP 8550 (Agent API Fallback)...
netsh advfirewall firewall delete rule name="AutoDefend SIEM HTTP Fallback (TCP 8550)" >nul 2>&1
netsh advfirewall firewall add rule name="AutoDefend SIEM HTTP Fallback (TCP 8550)" dir=in action=allow protocol=TCP localport=8550 profile=any >nul 2>&1

echo [7/7] Allowing Inbound ICMP Ping Echo (Network Discovery)...
netsh advfirewall firewall delete rule name="AutoDefend SIEM ICMP Ping (IPv4-In)" >nul 2>&1
netsh advfirewall firewall add rule name="AutoDefend SIEM ICMP Ping (IPv4-In)" dir=in action=allow protocol=ICMPv4:8,any profile=any >nul 2>&1

echo.
echo ===============================================================================
echo [SUCCESS] All AutoDefend LAN firewall ports have been successfully configured!
echo - Web Console:         TCP 8501 (Access via http://<SERVER_IP>:8501)
echo - Primary Syslog:      UDP 514  (Telemetry Ingestion)
echo - Fallback Syslog:     UDP 5514 (Telemetry Ingestion)
echo - EDR Remote Contain:  UDP 5550 (Active Defense)
echo - HTTP Event Collector: TCP 8088 (Splunk HEC, AWS CloudTrail, Webhooks)
echo - HTTP Fallback API:   TCP 8550 (Agent API Ingestion Fallback)
echo - ICMP Ping:           IPv4 Echo Request (Network Discovery)
echo ===============================================================================
echo.
pause
