===============================================================================
       AUTODEFEND ENTERPRISE SIEM / SOAR / XDR — SERVER DEPLOYMENT GUIDE
===============================================================================
Target Machine:   Windows Central Security Server
Web Console URL:  http://localhost:8501 (Local)
                  http://<SERVER_IP>:8501 (e.g. http://192.168.236.129:8501)
Listening Ports:  TCP 8501 (Web Console), UDP 514 / 5514 (Syslog), UDP 5550 (EDR)

-------------------------------------------------------------------------------
1. HOW TO HOST & RUN AUTODEFEND SIEM (STEP-BY-STEP):
-------------------------------------------------------------------------------

Step 1: Open Firewall Ports (Run ONCE as Administrator)
   - Double-click "ALLOW_FIREWALL_PORTS.bat"
   - Click "Yes" when prompted for Administrator rights.
   - This automatically allows inbound TCP 8501, UDP 514, UDP 5514, UDP 5550.

Step 2: Start the SIEM Server Stack
   - Double-click "START_SERVER.bat"
   - Automatically:
       * Checks/installs Python and required packages (Streamlit, Pandas, Plotly)
       * Initializes SQLite database and seeds default multi-tenant accounts
       * Starts the UDP Syslog & Telemetry Receiver daemon
       * Launches the AutoDefend SOC Web Console on 0.0.0.0:8501

Step 3: Access the Platform in Any Web Browser
   - On the server machine: Open http://localhost:8501
   - From any computer on the local network: Open http://<SERVER_IP>:8501
     (e.g., http://192.168.236.129:8501)
   - The official AutoDefend portal will load immediately.
   - Click "Log In" or "Access Cloud Console" to sign in.

-------------------------------------------------------------------------------
2. MULTI-TENANT ACCOUNTS & CREDENTIALS:
-------------------------------------------------------------------------------

👑 SUPER ADMINISTRATOR (Global Enterprise Fleet):
   - Username: admin
   - Password: admin123
   - Capabilities: Full fleet visibility across all offices. Includes an active
     Office Scope Switcher in the sidebar to switch between "All Offices" and
     individual branches (TBC-OFFICE, ISMT-OFFICE).

🏢 TBC-OFFICE CLIENT (The British College Branch):
   - Username: TBC-OFFICE
   - Password: tbc123
   - Capabilities: Strictly isolated to TBC-OFFICE. Can ONLY see logs, alerts,
     cases, and workstations belonging to TBC-OFFICE (e.g. tbc-office1-pc1,
     tbc-office1-pc2). Cannot see ISMT-OFFICE.

🏢 ISMT-OFFICE CLIENT (ISMT College Branch):
   - Username: ISMT-OFFICE
   - Password: ismt123
   - Capabilities: Strictly isolated to ISMT-OFFICE. Can ONLY see logs, alerts,
     cases, and workstations belonging to ISMT-OFFICE (e.g. ismt-office1-pc1,
     ismt-office1-pc2). Cannot see TBC-OFFICE.

➕ REGISTER NEW BRANCH:
   - Anyone can register a new branch office directly from the Cloud Console
     Sign-Up tab (e.g., KUSOM-OFFICE, PULCHOWK-OFFICE).

-------------------------------------------------------------------------------
3. CONNECTING CLIENT WORKSTATIONS:
-------------------------------------------------------------------------------
   - Copy the "CLIENT_PACKAGE" folder to any client computer on the network.
   - Run "ALLOW_FIREWALL_PORTS.bat" on the client (opens UDP 5550).
   - Run "START_CLIENT_AGENT.bat" on the client, enter Server IP (e.g. 192.168.236.129),
     select branch office (e.g. TBC-OFFICE), and the agent connects instantly!
===============================================================================
