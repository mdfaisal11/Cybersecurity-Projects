===============================================================================
       AUTODEFEND ENTERPRISE EDR AGENT - CLIENT WORKSTATION DEPLOYMENT
===============================================================================
Target Machines:  Windows 11 / 10 / Server Workstations on Network
SIEM Server IP:   Enter your Server IP (e.g. 192.168.236.144)
Web Console URL:  http://<SERVER_IP>:8501

-------------------------------------------------------------------------------
1-STEP COMPLETE DEPLOYMENT (RECOMMENDED):
-------------------------------------------------------------------------------

1. Right-click "INSTALL_AGENT_SERVICE.bat" -> Select "Run as Administrator".
2. Enter your Server IP, Enterprise Office Scope, and Hostname:
   - Server IP:    (Displayed on START_SERVER.bat console on your Server PC)
   - Office Scope: (e.g. TBCCOLLEGE, ENTERPRISE-OFFICE, or DEFAULT - Default: TBCCOLLEGE)
   - Hostname:     (Defaults to this PC's Computer Name, e.g. TBCPC1)

THAT'S IT! The installer automatically:
  [+] Configures Windows Defender Firewall inbound port (UDP 5550)
  [+] Enables Windows Security Auditing (Process Creation & Command-Line)
  [+] Enables PowerShell Script Block Logging (Event 4104)
  [+] Registers auto-start on Windows boot & user logon (persistent background service)
  [+] Streams live telemetry, CPU/RAM, and Battery Health to the SIEM Console
  [+] Stays permanently connected without disconnecting!

-------------------------------------------------------------------------------
PERSISTENT AUTO-START ON PC BOOT:
-------------------------------------------------------------------------------
The agent is configured to launch automatically whenever Windows powers on or
reboots. You do NOT need to restart the agent manually after a reboot.

-------------------------------------------------------------------------------
UNINSTALLING THE AGENT:
-------------------------------------------------------------------------------
To remove the agent from this workstation at any time:
  - Right-click "UNINSTALL_AGENT_SERVICE.bat" -> Select "Run as Administrator".
  - This immediately terminates background tasks, unregisters the boot service,
    and removes all local configuration.

-------------------------------------------------------------------------------
ACCESSING THE SOC WEB CONSOLE:
-------------------------------------------------------------------------------
  - Open browser on any PC on the network: http://<SERVER_IP>:8501
  - Login: admin / admin123
  - View live endpoint status, Security Battery Health, alerts, and defend tools.
===============================================================================
