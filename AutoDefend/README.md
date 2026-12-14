# 🛡️ AutoDefend Enterprise SIEM / SOAR / XDR Platform

An end-to-end, multi-tenant Cyber Defense, Threat Intelligence, and Active Response ecosystem supporting Windows and Linux endpoints with MITRE ATT&CK correlation, real-time EDR containment, automated compliance auditing (PCI-DSS 4.0, ISO 27001, HIPAA, NIST CSF), and autonomous AI triage.

---

## 📁 Systematic Project Architecture

The AutoDefend workspace is organized into three clean, self-contained packages:

```text
AutoDefend/
│
├── CLIENT_PACKAGE/                 # Monitored Endpoints (Windows & Linux)
│   ├── START_CLIENT_AGENT.bat      # 1-Click Windows EDR Manager (Interactive / 24/7 Service)
│   ├── start_client_agent.sh       # 1-Click Linux EDR Manager (Interactive / Systemd Service)
│   ├── agent.py                    # Cross-platform EDR telemetry & auto-kill engine
│   ├── requirements.txt            # Client dependencies (psutil)
│   ├── README_CLIENT.txt           # Client operations & enrollment guide
│   └── systemd/
│       └── autodefend-agent.service # 24/7 Linux systemd service unit
│
├── SERVER_PACKAGE/                 # Central SIEM / SOAR / XDR Operations Server
│   ├── START_SERVER.bat            # 1-Click Windows Master Server Manager (All-in-One)
│   ├── start_server.sh             # 1-Click Linux Master Server Manager (Interactive / Systemd)
│   ├── app.py                      # SOC Web Console entry point & fallback collector
│   ├── dashboard.py                # SOC Analyst Console, Incident Visualizations & Visual Dashboards
│   ├── receiver.py                 # Standalone Syslog (UDP 514/5514) & HTTP HEC (TCP 8088/8550) Pipeline
│   ├── database.py                 # SQLite persistence, schema, retention & database reset engine
│   ├── detection.py                # Rule engine, signature evaluator & MITRE ATT&CK mapping
│   ├── correlation.py              # Multi-stage event correlation & attack chain analysis
│   ├── playbooks.py                # SOAR automated active defense & containment playbooks
│   ├── compliance.py               # Regulatory compliance engine (PCI-DSS, ISO 27001, HIPAA, NIST)
│   ├── threat_intel.py             # Threat feed ingestion & IP reputation analyzer
│   ├── threat_intel.json           # Known malicious indicators of compromise (IOCs)
│   ├── ai_triage.py                # Autonomous AI incident triage & severity scoring
│   ├── ueba.py                     # User and Entity Behavioral Analytics (anomalous logon & spikes)
│   ├── fim.py                      # File Integrity Monitoring (FIM) file sensor
│   ├── sca.py                      # Security Configuration Assessment (CIS benchmarks)
│   ├── vulnerability.py            # CVE vulnerability intelligence scanner
│   ├── notifier.py                 # Multi-channel SOC alerting (Webhook, Email, Telegram)
│   ├── requirements.txt            # Server dependencies (streamlit, pandas, plotly, psutil)
│   ├── README_SERVER.txt           # Server operations, API ports & credentials guide
│   └── systemd/
│       ├── autodefend-receiver.service
│       └── autodefend-web.service
│
├── DOCS/                           # Formal Reports & Project Documentation
│   ├── AUTODEFEND_ENTERPRISE_MASTER_PROJECT_PROPOSAL_25_PAGES.docx
│   ├── AUTODEFEND_ENTERPRISE_MASTER_PROJECT_PROPOSAL_25_PAGES.pdf
│   └── PROJECT_PROPOSAL_SHORT.txt
│
└── README.md                       # Master Quick-Start Guide (This Document)
```

---

## ⚡ 1-Click Quick-Start Guide

### Step 1: Launch Central SIEM Server

#### On Windows Server / PC:
1. Open the `SERVER_PACKAGE` folder.
2. Right-click `START_SERVER.bat` and select **"Run as administrator"**.
3. Choose option `[1] Start Full AutoDefend SIEM` (Default).
   - Automatically opens Windows Defender Firewall ports (`TCP 8501, 8088, 8550`, `UDP 514, 5514, 5550`).
   - Launches the Ingestion Receiver and the SOC Analyst Web Console in managed windows.
4. Access the SOC Console in your browser:
   - Local: `http://localhost:8501`
   - Network (from external VMs/PCs): `http://<SERVER_IP>:8501`
   - Default Login: **Username:** `admin` | **Password:** `admin123`

#### On Linux Server:
```bash
cd SERVER_PACKAGE
chmod +x start_server.sh
sudo ./start_server.sh
```

---

### Step 2: Deploy EDR Agent on Monitored Endpoints

#### On Windows Workstations:
1. Copy or share `CLIENT_PACKAGE` to the Windows machine.
2. Right-click `START_CLIENT_AGENT.bat` and select **"Run as administrator"**.
3. Choose:
   - `[1]` for Live Terminal Mode (Interactive).
   - `[2]` for 24/7 Silent Background Service (Runs permanently on PC boot).
4. Enter the SIEM Server IP displayed on your server screen (e.g. `192.168.236.144`).
5. Enter your Organization / HeadOffice scope (e.g. `CCRCCOLLEGE` or `HEAD-OFFICE`).
   - If the Organization already exists in the SIEM database, enrollment happens **instantly with zero credentials required**.
   - If the Organization is new, provide enrollment credentials once.

#### On Linux Workstations (Kali Linux / Ubuntu / Debian):
```bash
cd CLIENT_PACKAGE
chmod +x start_client_agent.sh
sudo ./start_client_agent.sh
```
Choose `[1]` for Live terminal mode or `[2]` to install as a persistent systemd service.

---

## 🛡️ Enterprise Defense & Protection Highlights

| Threat Category | MITRE ATT&CK ID | AutoDefend EDR & SIEM Action |
|---|---|---|
| **Path Traversal / LFI** | `T1190` | Real-time URL and path sanitization, parameter inspection, and process containment. |
| **Reverse Shells / C2** | `T1059 / T1071` | Immediate socket identification, surgical process termination, and parent block. |
| **Ransomware / Shadow Deletion** | `T1490 / T1486` | Real-time interception of `vssadmin` / `wbadmin` commands and file entropy spike alerting. |
| **Credential Dumping (LSASS)** | `T1003.001` | Interception of memory scrapers and mini-dump attempts with surgical process kill. |
| **Brute Force & Spray** | `T1110` | Automatic source IP isolation across firewall and multi-tenant threshold alerting. |
| **File Integrity Monitoring** | `T1492 / T1055` | SHA-256 hash tracking across critical system configurations (`hosts`, `passwd`, `.ssh`). |

---

## 🌐 Network Ports & Protocol Matrix

| Port | Protocol | Purpose | Direction |
|---|---|---|---|
| `8501` | TCP | Streamlit SOC Analyst Web Console | Inbound to SIEM |
| `8088` | TCP | HTTP Event Collector (HEC) & Office Enrollment API | Inbound to SIEM |
| `8550` | TCP | HTTP Secondary Fallback Collector | Inbound to SIEM |
| `514`  | UDP | Primary Syslog Ingestion Pipeline | Inbound to SIEM |
| `5514` | UDP | Secondary Syslog Fallback Port | Inbound to SIEM |
| `5550` | UDP | EDR Active Response (Kill command & Isolation broadcast) | Outbound from SIEM to Agent |

---

## 🧹 Maintenance & Clean-Slate Reset

To restore the Central SIEM Database to a clean, pristine baseline:
- **Windows:** Run `START_SERVER.bat` -> Select Option `[4] Clean & Reset Central Security Database`.
- **Linux:** Run `sudo ./start_server.sh --clean-db` (or Option `[4]`).
- **CLI Direct:** `python database.py --reset` (inside `SERVER_PACKAGE`).
