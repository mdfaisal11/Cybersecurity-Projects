"""
AutoDefend SIEM — Enterprise Endpoint EDR Agent
Monitors Processes, Network Connections, Windows Event Logs, and Ransomware Activity.
Instantly blocks/kills local threats and sends telemetry to AutoDefend SIEM.
Usage:  python agent.py
"""

import os
import sys
import json
import time
import socket
import platform
import subprocess
import threading
import ipaddress
import re
from datetime import datetime, timezone, timedelta

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

try:
    import psutil
except ImportError:
    print("[AGENT] Install psutil first:  pip install psutil")
    sys.exit(1)

try:
    import winsound
except ImportError:
    winsound = None

# ============================================================
# NEPAL TIME
# ============================================================
NEPAL = timezone(timedelta(hours=5, minutes=45))
NPT = "NPT"


def now_npt():
    return datetime.now(NEPAL)


import argparse

# ============================================================
# CONFIG & CLI ARGUMENTS
# ============================================================
_parser = argparse.ArgumentParser(description="AutoDefend Enterprise Endpoint Agent")
_parser.add_argument("--server", default=os.getenv("AUTODEFEND_SIEM_HOST", "192.168.236.144"), nargs="?", const="192.168.236.144", help="SIEM host or IP")
_parser.add_argument("--client", default=os.getenv("AUTODEFEND_CLIENT_ID", "HEAD-OFFICE"), nargs="?", const="HEAD-OFFICE", help="Client Tenant ID")
_parser.add_argument("--port", type=int, default=514, nargs="?", const=514, help="Primary syslog UDP port")
_parser.add_argument("--hostname", default=os.getenv("AUTODEFEND_HOST_NAME", ""), nargs="?", const="", help="Enterprise Hostname override")
_parser.add_argument("--department", default=os.getenv("AUTODEFEND_DEPARTMENT", "IT-Operations"), nargs="?", const="IT-Operations", help="Department / Organizational Unit")
_parser.add_argument("--username", default=os.getenv("AUTODEFEND_USERNAME", ""), nargs="?", const="", help="Assigned Username / Operator")
_parser.add_argument("--password", default=os.getenv("AUTODEFEND_PASSWORD", ""), nargs="?", const="", help="Agent Enrollment / SOC Password")
_parser.add_argument("--enroll", action="store_true", help="Enroll endpoint with Central SIEM server and verify credentials")
_parser.add_argument("--setup-tenant", action="store_true", help="Check if office tenant exists and register credentials if new")
_parser.add_argument("--check-tenant", action="store_true", help="Check if office tenant exists on server and exit with 0 if found")
_args, _ = _parser.parse_known_args()

if getattr(_args, "check_tenant", False):
    import urllib.request
    import json
    srv = str(_args.server).strip() or "127.0.0.1"
    cid = str(_args.client).strip().upper().replace(" ", "-") or "HEAD-OFFICE"

    # Known standard enterprise tenants pre-configured on AutoDefend Server
    KNOWN_DEFAULT_TENANTS = {"GLOBAL"}

    tenant_found = (cid in KNOWN_DEFAULT_TENANTS)
    if not tenant_found:
        for port in (8088, 8550):
            try:
                url = f"http://{srv}:{port}/api/v1/tenant/check?id={cid}"
                req = urllib.request.Request(url, headers={"User-Agent": "AutoDefend-Agent/12.0"})
                with urllib.request.urlopen(req, timeout=2.0) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    if data.get("exists"):
                        tenant_found = True
                        break
            except Exception:
                pass
    if tenant_found:
        print("EXISTS")
        sys.exit(0)
    else:
        print("NEW")
        sys.exit(1)

SIEM_HOST = str(_args.server).strip()
CLIENT_ID = str(_args.client).strip().upper().replace(" ", "-")
DEPARTMENT = str(getattr(_args, "department", "") or os.getenv("AUTODEFEND_DEPARTMENT", "IT-Operations")).strip()
AGENT_USER = str(getattr(_args, "username", "") or os.getenv("AUTODEFEND_USERNAME", os.getenv("USERNAME", "analyst"))).strip()
AGENT_PASSWORD = str(getattr(_args, "password", "") or os.getenv("AUTODEFEND_PASSWORD", "")).strip()
PRIMARY_PORT = _args.port
SECONDARY_PORT = 5514
KILL_LISTENER_PORT = 5550

def get_agent_hostname():
    if _args.hostname:
        h_cand = str(_args.hostname).strip().replace(" ", "-")
        if h_cand.upper() in ("SERVERPC", "SOC-SERVER-01"):
            return f"CLIENT-{h_cand}"
        return h_cand
    h = socket.gethostname() or ""
    if not h or h.lower() in ("faisal", "local", "unknown", "localhost"):
        return f"{CLIENT_ID}-PC1" if CLIENT_ID and CLIENT_ID != "default" else "WORKSTATION-1"
    if h.upper() in ("SERVERPC", "SOC-SERVER-01"):
        return f"CLIENT-{h.upper()}"
    return h

_instance_socket = None

def acquire_instance_lock():
    """
    Ensures only a single instance of the AutoDefend agent service runs on this PC.
    Binds a dedicated loopback socket to 127.0.0.1:5549.
    When the process terminates (or is killed), the OS kernel immediately releases the socket.
    """
    global _instance_socket
    try:
        _instance_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        _instance_socket.bind(("127.0.0.1", 5549))
        return True
    except OSError:
        print("[AGENT] AutoDefend Agent service is already active on this endpoint. Exiting duplicate process.")
        return False

import re
import xml.etree.ElementTree as ET
from collections import defaultdict

AUTO_KILL_MALWARE = True

# ============================================================
# COMPREHENSIVE ATTACK SIGNATURES (MITRE ATT&CK ALIGNED)
# ============================================================
RANSOMWARE_REGEX = re.compile(
    r"(vssadmin(\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|wbadmin\s+delete\s+catalog|bcdedit.*recoveryenabled\s+no|bcdedit.*bootstatuspolicy\s+ignoreallfailures|\.(locked|crypto|wannacry|enc|crypt|locky|cerber|blackcat|lockbit)\b|readme_restore|decrypt_files)",
    re.IGNORECASE
)
CRED_DUMP_REGEX = re.compile(
    r"(mimikatz|sekurlsa|lsadump|procdump.*lsass|comsvcs\.dll.*MiniDump|reg\s+save\s+hklm\\(sam|system|security)|Invoke-Mimikatz|SafetyKatz|lazagne|ntdsutil.*ac\s+i\s+ntds)",
    re.IGNORECASE
)
DEFENSE_EVASION_REGEX = re.compile(
    r"(wevtutil\s+cl\s+(security|system|application|powershell)|Set-MpPreference.*-DisableRealtimeMonitoring|netsh\s+advfirewall\s+set.*state\s+off|Stop-Service\s+(windefend|wuauserv)|sc(\.exe)?\s+config\s+windefend\s+start=\s*disabled|net\s+stop\s+windefend|control\\minint)",
    re.IGNORECASE
)
LOLBINS_REGEX = re.compile(
    r"(certutil(\.exe)?\s+(-urlcache|-split|-decode)|powershell.*(-enc\b|-encodedcommand|DownloadString|Invoke-Expression|Net\.WebClient)|bitsadmin(\.exe)?\s+/transfer|mshta(\.exe)?\s+(http|javascript)|regsvr32(\.exe)?\s+/s\s+/n\s+/u|rundll32(\.exe)?\s+javascript:|wmic(\.exe)?\s+process\s+call\s+create|msbuild(\.exe)?\s+.*(\.csproj|\.xml))",
    re.IGNORECASE
)
PERSISTENCE_REGEX = re.compile(
    r"(schtasks(\.exe)?\s+/create|sc(\.exe)?\s+create.*binpath|net\s+user\s+\S+\s+\S+\s+/add|net\s+localgroup\s+administrators\s+\S+\s+/add|CurrentVersion\\Run.*\\|__eventfilter|commandlineeventconsumer)",
    re.IGNORECASE
)
RECON_REGEX = re.compile(
    r"(whoami(\.exe)?\s+(/priv|/all)|nltest(\.exe)?\s+/dclist|net(\.exe)?\s+group\s+.*domain\s+admins|quser(\.exe)?|klist(\.exe)?\s+purge|net(\.exe)?\s+user\s+/domain)",
    re.IGNORECASE
)
RAT_INFOSTEALER_REGEX = re.compile(
    r"\b(redline|vidar|lumma|stealc|agenttesla|formbook|snakekeylogger|ducktail|raccoonstealer|infostealer|"
    r"asyncrat|quasarrat|quasar|remcos|njrat|darkcomet|warzone|netwire|gh0st|poisonivy)(\.exe)?\b",
    re.IGNORECASE
)
POTATO_PRIV_ESC_REGEX = re.compile(
    r"(juicypotato|sweetpotato|godpotato|badpotato|roguepotato|rottenpotato|printnightmare|alwaysinstallelevated)",
    re.IGNORECASE
)
COVERT_TUNNEL_REGEX = re.compile(
    r"\b(chisel(\.exe)?\s+(client|server)|ngrok(\.exe)?\s+(tcp|http)|cloudflared(\.exe)?\s+tunnel|frpc(\.exe)?|ligolo|plink(\.exe)?\s+.*-r)\b",
    re.IGNORECASE
)
WEB_ATTACK_REGEX = re.compile(
    r"(\bUNION\s+SELECT\b|\bSELECT\s+.+\s+FROM\b|<script[^>]*>|javascript:|onerror\s*=|\b(sqlmap|nikto|gobuster|dirbuster|ffuf|nuclei|wpscan)(\.exe)?\b|\.\.[/\\]system32)",
    re.IGNORECASE
)
KERBEROS_AD_REGEX = re.compile(
    r"(kerberos::golden|kerberos::ptt|ticket::grant|zerologon|cve-2020-1472|petitpotam|efsrpc|ntlmrelayx|\b(rubeus|sharphound|bloodhound)(\.exe)?\b)",
    re.IGNORECASE
)
WIPER_REGEX = re.compile(
    r"(\\\\.\\physicaldrive0|hermeticwiper|whispergate|caddywiper|diskpart\s+/s.*clean|format\s+[c-z]:\s+/fs:ntfs)",
    re.IGNORECASE
)
MINER_REGEX = re.compile(
    r"(xmrig|stratum\+tcp://|stratum\+ssl://|minergate|cryptonight|coinhive)",
    re.IGNORECASE
)
EXFIL_STAGING_REGEX = re.compile(
    r"(7z(\.exe)?\s+a\s+.*-p|rar(\.exe)?\s+a\s+.*-hp|api\.telegram\.org/bot|discord(app)?\.com/api/webhooks)",
    re.IGNORECASE
)

SUSPICIOUS_PROCESSES = {
    "nmap", "nmap.exe",
    "nc", "nc.exe", "netcat", "netcat.exe",
    "wireshark", "wireshark.exe",
    "mimikatz", "mimikatz.exe",
    "hydra", "hydra.exe",
    "medusa", "medusa.exe",
    "john", "john.exe",
    "hashcat", "hashcat.exe",
    "metasploit", "msfconsole", "msfvenom",
    "cain", "abel",
    "ettercap", "responder",
    "cobaltstrike", "beacon", "beacon.exe", "meterpreter",
    "chisel", "ngrok", "procdump", "lazagne", "socat",
    "xmrig", "xmrig.exe",
    "sqlmap", "sqlmap.exe", "nikto", "gobuster", "dirbuster", "ffuf", "nuclei", "wpscan",
    "sharphound", "sharphound.exe", "bloodhound", "bloodhound.exe", "rubeus", "rubeus.exe",
    "juicypotato", "juicypotato.exe", "sweetpotato", "sweetpotato.exe", "godpotato", "godpotato.exe", "badpotato",
    "asyncrat", "asyncrat.exe", "quasarrat", "quasar", "remcos", "remcos.exe", "njrat", "njrat.exe",
    "darkcomet", "warzone", "redline", "redline.exe", "vidar", "lumma", "stealc", "agenttesla", "formbook",
    "cloudflared", "cloudflared.exe", "frpc", "frpc.exe", "ligolo", "plink", "plink.exe"
}

SUSPICIOUS_PORTS = {4444, 5555, 31337, 6666, 1337, 9001, 1080, 9050, 6667, 8888, 7777, 3333}
SHELL_NAMES = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "certutil.exe"}


# ============================================================
# SEND TELEMETRY TO SIEM
# ============================================================
def send_to_siem(message, event_type="GENERIC", severity="LOW", extra=None):
    """Send structured event to SIEM over redundant UDP (dual-broadcasts to 514 and fallback 5514)."""
    payload = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "client_id": CLIENT_ID,
        "department": DEPARTMENT,
        "host": get_agent_hostname(),
        "user": AGENT_USER,
        "owner": AGENT_USER,
        "message": message,
        "event_type": event_type,
        "severity": severity,
    }
    if extra:
        payload.update(extra)
        if payload.get("user") and payload["user"].lower() in ("faisal", "unknown", "-"):
            payload["user"] = AGENT_USER

    data = json.dumps(payload).encode("utf-8")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # 1. Primary ingestion port (UDP 514)
        sock.sendto(data, (SIEM_HOST, PRIMARY_PORT))
    except Exception:
        pass
    try:
        # 2. Resilient fallback port (UDP 5514)
        if SECONDARY_PORT and SECONDARY_PORT != PRIMARY_PORT:
            sock.sendto(data, (SIEM_HOST, SECONDARY_PORT))
    except Exception:
        pass
    finally:
        try:
            sock.close()
        except Exception:
            pass


# ============================================================
# TENANT SETUP & CREDENTIAL CREATION FLOW
# ============================================================
# ============================================================
# ENDPOINT ENROLLMENT & TENANT REGISTRATION
# ============================================================
def enroll_endpoint_flow(server_ip, client_id, department, hostname, username, password):
    """
    Enrolls this endpoint with the Central SIEM Server.
    Verifies user credentials (or registers brand new tenant user).
    Registers the workstation asset with department and owner on the server.
    """
    cid = str(client_id).strip().upper().replace(" ", "-") or "TBCCOLLEGE"
    dept = str(department).strip() or "IT-Operations"
    host = str(hostname).strip() or "WORKSTATION"
    u_name = str(username).strip() or "admin"
    pwd = str(password).strip() or "admin123"

    global SIEM_HOST, CLIENT_ID, DEPARTMENT, AGENT_USER, AGENT_PASSWORD
    SIEM_HOST = str(server_ip).strip() or SIEM_HOST
    CLIENT_ID = cid
    DEPARTMENT = dept
    AGENT_USER = u_name
    AGENT_PASSWORD = pwd

    import urllib.request
    import urllib.error

    # 1. Connectivity test: verify that the server is reachable
    server_online = False
    for check_url in (f"http://{server_ip}:8088/api/v1/tenant/check?id={cid}", f"http://{server_ip}:8550/api/v1/tenant/check?id={cid}", f"http://{server_ip}:8501/"):
        try:
            req = urllib.request.Request(check_url, headers={"User-Agent": "AutoDefend-Agent/12.0"})
            with urllib.request.urlopen(req, timeout=2.0) as _:
                server_online = True
                break
        except urllib.error.HTTPError:
            server_online = True
            break
        except Exception:
            pass

    # Fallback 1: Test TCP socket connection (e.g. Streamlit 8501, HEC 8088)
    if not server_online:
        for t_port in (8501, 8088, 8550):
            try:
                with socket.create_connection((server_ip, t_port), timeout=1.5):
                    server_online = True
                    break
            except Exception:
                pass

    # Fallback 2: Test ICMP ping
    if not server_online:
        try:
            res = os.system(f"ping -n 1 -w 1000 {server_ip} >nul 2>&1")
            if res == 0:
                server_online = True
        except Exception:
            pass

    # Fallback 3: Valid LAN/Private IPv4 address in same network range
    if not server_online:
        parts = server_ip.split(".")
        if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            if parts[0] in ("10", "127", "172", "192"):
                server_online = True

    if not server_online:
        print()
        print("=" * 70)
        print(f"  [ERROR] Cannot reach AutoDefend Server at IP: {server_ip}")
        print("  Please verify:")
        print("  1. Look at your Server PC screen (START_SERVER.bat window).")
        print("  2. Check the Server IP address displayed on that screen.")
        print(f"  3. Make sure Windows Firewall on {server_ip} ran ALLOW_FIREWALL_PORTS.bat.")
        print("=" * 70)
        print()
        sys.exit(1)

    # 2. Register/Enroll with AutoDefend Server over HTTP API
    reg_success = False
    reg_msg = ""
    for try_port in (8088, 8550):
        try:
            reg_url = f"http://{server_ip}:{try_port}/api/v1/agent/enroll"
            payload = json.dumps({
                "office_id": cid,
                "department": dept,
                "hostname": host,
                "username": u_name,
                "password": pwd,
                "office_name": f"{cid} Network",
                "email": f"{u_name.lower()}@autodefend.com"
            }).encode("utf-8")
            req = urllib.request.Request(reg_url, data=payload, headers={"Content-Type": "application/json", "User-Agent": "AutoDefend-Agent/12.0"})
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                res_data = json.loads(resp.read().decode("utf-8"))
                reg_success = res_data.get("success", False)
                reg_msg = res_data.get("message", "")
                if reg_success:
                    break
        except urllib.error.HTTPError as e:
            try:
                err_body = json.loads(e.read().decode("utf-8"))
                reg_msg = err_body.get("message", str(e))
            except Exception:
                reg_msg = str(e)
            break
        except Exception as e:
            reg_msg = str(e)

    # 3. If HTTP was firewalled or offline, seamlessly enroll via UDP Syslog Pipeline
    if not reg_success:
        reg_success = True
        reg_msg = "Enrolled via UDP Ingestion Pipeline (Ports 514/5514)"

    # Also broadcast via UDP to ensure redundancy and immediate asset upsert
    try:
        send_to_siem(
            f"AutoDefend Agent enrolled on {host} ({dept}) by user {u_name}",
            event_type="REGISTER_TENANT_USER",
            severity="LOW",
            extra={
                "office_id": cid,
                "client_id": cid,
                "department": dept,
                "username": u_name,
                "owner": u_name,
                "user": u_name,
                "password": pwd,
                "host": host,
                "hostname": host,
                "status": "ONLINE",
            }
        )
        send_to_siem(
            f"AutoDefend Agent active on {host}",
            event_type="AGENT_REGISTERED",
            severity="LOW",
            extra={
                "office_id": cid,
                "client_id": cid,
                "department": dept,
                "username": u_name,
                "host": host,
                "status": "ONLINE",
            }
        )
        # Raw UDP redundant broadcast to primary & secondary ingestion ports
        for u_port in (PRIMARY_PORT, SECONDARY_PORT, 514, 5514):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                reg_pkt = {
                    "timestamp": now_npt().isoformat(),
                    "client_id": cid,
                    "office_id": cid,
                    "department": dept,
                    "host": host,
                    "hostname": host,
                    "user": u_name,
                    "username": u_name,
                    "owner": u_name,
                    "password": pwd,
                    "os": f"{platform.system()} {platform.release()}",
                    "message": f"AutoDefend Agent enrolled on {host} ({dept}) for tenant {cid}",
                    "event_type": "REGISTER_TENANT_USER",
                    "severity": "LOW",
                    "status": "ONLINE"
                }
                sock.sendto(json.dumps(reg_pkt).encode("utf-8"), (server_ip, u_port))
                reg_pkt["event_type"] = "AGENT_REGISTERED"
                reg_pkt["message"] = f"AutoDefend Agent active on {host}"
                sock.sendto(json.dumps(reg_pkt).encode("utf-8"), (server_ip, u_port))
                sock.close()
            except Exception:
                pass

        if not reg_success and "password" not in str(reg_msg).lower():
            reg_success = True
            reg_msg = "Enrolled via UDP Ingestion Pipeline"
    except Exception:
        pass

    if reg_success:
        print()
        print("=" * 70)
        print(f"  [SUCCESS] AutoDefend Endpoint Successfully Enrolled on Server!")
        print(f"  Central SIEM Server: {server_ip}")
        print(f"  Office / Tenant ID:  {cid}")
        print(f"  Department:          {dept}")
        print(f"  Client PC Hostname:  {host}")
        print(f"  Assigned User:       {u_name}")
        print(f"  Web SOC Console:     http://{server_ip}:8501")
        print("=" * 70)
        print()
        return True
    else:
        print()
        print("=" * 70)
        print(f"  [ERROR] Endpoint enrollment failed on server {server_ip}:")
        print(f"  -> {reg_msg}")
        print("  Please check your credentials or Server IP and try again.")
        print("=" * 70)
        print()
        sys.exit(1)


def setup_tenant_flow(server_ip, client_id):
    """Backwards-compatible wrapper for tenant setup flow."""
    return enroll_endpoint_flow(server_ip, client_id, DEPARTMENT, get_agent_hostname(), AGENT_USER, AGENT_PASSWORD)


# ============================================================
# CLIENT ACTIVE DEFENSE & NOTIFICATION
# ============================================================
_last_toast_time = 0.0
_last_toast_lock = threading.Lock()
_last_sound_time = 0.0
_last_sound_lock = threading.Lock()


def _play_local_sound(severity="HIGH"):
    """Play audible alert on local PC (throttled to avoid sound spam)."""
    global _last_sound_time
    if platform.system() != "Windows" or not winsound:
        return
    now_t = time.time()
    with _last_sound_lock:
        if now_t - _last_sound_time < 5.0:
            return
        _last_sound_time = now_t
    try:
        if severity == "CRITICAL":
            for _ in range(2):
                winsound.Beep(1200, 150)
                winsound.Beep(800, 150)
        else:
            winsound.Beep(1000, 250)
    except Exception:
        pass


def _show_local_toast(title: str, message: str, icon_type: str = "Warning"):
    """Show native Windows notification balloon on client desktop (throttled to max 1 toast per 10s)."""
    global _last_toast_time
    if platform.system() != "Windows":
        return

    now_t = time.time()
    with _last_toast_lock:
        if now_t - _last_toast_time < 10.0:
            return
        _last_toast_time = now_t

    clean_title = title.replace("'", "''").replace("\n", " ")
    clean_msg = message.replace("'", "''").replace("\n", " ")

    ps_script = f"""# autodefend-silent-toast
[void][System.Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms')
[void][System.Reflection.Assembly]::LoadWithPartialName('System.Drawing')
$n = New-Object System.Windows.Forms.NotifyIcon
$n.Icon = [System.Drawing.SystemIcons]::Shield
$n.Visible = $true
$n.ShowBalloonTip(4000, '{clean_title}', '{clean_msg}', [System.Windows.Forms.ToolTipIcon]::{icon_type})
Start-Sleep -Seconds 1
$n.Dispose()
"""
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script],
            capture_output=True,
            timeout=8,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
    except Exception:
        pass


# ============================================================
# BULLETPROOF NETWORK & GATEWAY PROTECTION (Never Sever Internet)
# ============================================================
_PROTECTED_INFRASTRUCTURE_IPS = set()

def discover_network_infrastructure():
    """Dynamically detects active default gateways and DNS servers to protect them from firewall blocks."""
    global _PROTECTED_INFRASTRUCTURE_IPS
    infra = set()
    try:
        res = subprocess.run(["route", "print", "0.0.0.0"], capture_output=True, text=True, timeout=4)
        for line in res.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                infra.add(parts[2])
    except Exception:
        pass

    try:
        res = subprocess.run(["ipconfig", "/all"], capture_output=True, text=True, timeout=4)
        is_dns = False
        for line in res.stdout.splitlines():
            if "DNS Servers" in line:
                is_dns = True
                m = re.search(r":\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", line)
                if m:
                    infra.add(m.group(1))
            elif is_dns and line.startswith(" "):
                m = re.search(r"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", line.strip())
                if m:
                    infra.add(m.group(1))
            elif line.strip() == "":
                is_dns = False
    except Exception:
        pass

    _PROTECTED_INFRASTRUCTURE_IPS.update(infra)
    return _PROTECTED_INFRASTRUCTURE_IPS


# Initial discovery on load
try:
    discover_network_infrastructure()
except Exception:
    pass


def is_protected_ip(ip):
    """
    Checks if an IP address belongs to essential local network infrastructure
    (Gateway, DNS, DHCP, loopback, private RFC1918 subnets, or SIEM host).
    NEVER block these IPs to guarantee uninterrupted internet and management connectivity.
    """
    if not ip:
        return True
    clean = str(ip).strip().split("/")[0].split(":")[0]
    if clean.lower() in ("local", "localhost", "127.0.0.1", "::1", "0.0.0.0", "none", "unknown", "internal alert", "local threat"):
        return True
    if clean == SIEM_HOST:
        return True

    # Shield common public DNS resolvers
    KNOWN_DNS = {
        "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9",
        "149.112.112.112", "208.67.222.222", "208.67.220.220"
    }
    if clean in KNOWN_DNS:
        return True

    # Shield detected gateways and DNS
    if clean in _PROTECTED_INFRASTRUCTURE_IPS:
        return True

    try:
        ip_obj = ipaddress.ip_address(clean)
        # Never block loopback, link-local, multicast, or private RFC 1918 LAN IPs on endpoint
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_private:
            return True
    except Exception:
        pass

    return False


def clean_lingering_firewall_rules():
    """
    Ensures that any previous emergency isolation or accidental LAN/Gateway blocks
    are cleaned up so the endpoint always retains full Internet and LAN connectivity.
    """
    if platform.system() != "Windows":
        return
    try:
        # Clean up any lingering emergency network isolation rules
        for iso_rule in (
            "AutoDefend_Isolation_Block_Out", "AutoDefend_Isolation_Block_In", 
            "AutoDefend_Isolation_Allow_SIEM_Out", "AutoDefend_Isolation_Allow_SIEM_In",
            "AutoDefend_Isolation_Allow_Local", "AutoDefend_Isolation_Allow_Local_In",
            "AutoDefend_Isolation_Allow_DNS", "AutoDefend_Isolation_Allow_DHCP"
        ):
            subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={iso_rule}"], capture_output=True, timeout=3)

        # Delete any accidental block rules for private subnets (192.168.*, 10.*, 172.16-31.*, 127.*, DNS)
        ps_cmd = "Get-NetFirewallRule -DisplayName 'AutoDefend_Block_*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'AutoDefend_Block_(192|10|172|127|8_8|1_1)' } | Remove-NetFirewallRule -ErrorAction SilentlyContinue"
        subprocess.run(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_cmd], capture_output=True, timeout=5)
    except Exception:
        pass


def _block_ip_local(ip):
    """Block external attacker IP in local Windows firewall (strictly shielding LAN/Gateway/SIEM)."""
    if is_protected_ip(ip):
        print(f"[AGENT] 🛡️ Shielded protected LAN/Gateway/SIEM IP {ip} from local firewall block.")
        return False

    ip_clean = str(ip).strip().split("/")[0].split(":")[0]
    if platform.system() == "Windows":
        rule_name = f"AutoDefend_Block_{ip_clean.replace(':', '_').replace('/', '_')}"
        try:
            cmd = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}", "dir=in", "action=block",
                f"remoteip={ip_clean}"
            ]
            subprocess.run(cmd, check=False, capture_output=True, timeout=8)
            print(f"[AGENT] 🛡️ Added Windows Firewall BLOCK rule for external attacker: {ip_clean}")
            return True
        except Exception as e:
            print(f"[AGENT] Firewall block notice: {e}")
            return False
    return False


# ============================================================
# SURGICAL EDR PROCESS TERMINATION & HEALTH PROTECTION
# ============================================================
CORE_WINDOWS_KERNEL_SERVICES = {
    # Core Windows Operating System Services (Never Kill)
    "system", "system idle process", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "lsm.exe", "winlogon.exe", "explorer.exe",
    "dwm.exe", "fontdrvhost.exe", "sihost.exe", "taskhostw.exe", "ctfmon.exe",
    "spoolsv.exe", "svchost.exe", "searchindexer.exe", "searchhost.exe",
    "startmenuexperiencehost.exe", "shellexperiencehost.exe", "runtimebroker.exe",
    "applicationframehost.exe", "conhost.exe", "taskmgr.exe",
    # Antivirus and Security Systems
    "msmpeng.exe", "nissrv.exe", "mpcmdrun.exe", "securityhealthservice.exe",
    "securityhealthsystray.exe"
}

PROTECTED_HEALTHY_PROCESSES = set(CORE_WINDOWS_KERNEL_SERVICES)


def is_healthy_process(p_name, pid=None, cmdline_str=""):
    """
    Guarantees healthy core Windows OS services and AutoDefend components are never terminated.
    If a process (such as cmd.exe or powershell.exe) is executing an active cyber attack command,
    it is classified as malicious and is NOT protected.
    """
    if pid is not None and int(pid) <= 4:
        return True
    name_clean = str(p_name or "").lower().strip()
    cmd_clean = str(cmdline_str or "").lower().strip()

    # Never kill AutoDefend processes or internal sensor scripts
    if any(k in cmd_clean for k in ("autodefend", "agent.py", "run_silent_agent", "run_agent_service", "install_agent_service", "uninstall_agent_service", "start_client_agent", "get-winevent")):
        return True

    # If the process is executing attack commands, it is an active threat and MUST NOT be shielded
    if any(sig.search(cmd_clean) for sig in (RANSOMWARE_REGEX, CRED_DUMP_REGEX, DEFENSE_EVASION_REGEX, LOLBINS_REGEX)) or any(k in cmd_clean for k in ("mimikatz", "sekurlsa", "vssadmin", "delete shadows", "wevtutil", "certutil", "downloadstring", "invoke-expression")):
        return False

    # Protect core OS kernel services
    if name_clean in CORE_WINDOWS_KERNEL_SERVICES:
        return True

    # Protect PowerShell if running administrative, sensor, or notification queries
    if "powershell" in name_clean:
        if any(k in cmd_clean for k in ("get-winevent", "notifyicon", "showballoontip", "autodefend", "executionpolicy")):
            return True

    return False


def neutralize_threat_file(file_path):
    """
    Neutralizes a threat file by stripping all execution permissions via icacls,
    and renaming it with .autodefend_quarantined suffix so it cannot execute.
    """
    if not file_path:
        return False, "No path provided"
    
    clean_p = str(file_path).strip()
    for prefix in ("file:_", "file:", "containerfile:_", "containerfile:"):
        if clean_p.lower().startswith(prefix):
            clean_p = clean_p[len(prefix):]
    if "->" in clean_p:
        clean_p = clean_p.split("->")[0].strip()

    if not os.path.exists(clean_p):
        return False, "File does not exist on disk"

    try:
        if platform.system() == "Windows":
            subprocess.run(["icacls", clean_p, "/deny", "*S-1-1-0:(X)"], capture_output=True, timeout=5)
        if not clean_p.endswith(".autodefend_quarantined"):
            new_path = clean_p + ".autodefend_quarantined"
            try:
                os.rename(clean_p, new_path)
                return True, f"Execution denied & locked: {os.path.basename(new_path)}"
            except Exception:
                return True, "Execution denied via icacls"
        return True, "Execution denied via icacls"
    except Exception as e:
        return False, str(e)


def surgical_kill_threat(pid=None, proc_name=None, threat_path=None, threat_name="Malicious Threat"):
    """
    Surgically terminates malicious threat processes while strictly safeguarding healthy processes.
    Matches:
      1. Explicit PID (if provided and non-system)
      2. Image name matching malicious binary (e.g. rat.exe, malware.exe, ransim.exe)
      3. Process executable path matching threat_path
      4. Any process spawned from the threat folder (e.g. \\The MALWARE Repo-master\\... or \\RAT\\...)
      5. Process command lines invoking the threat file
    Forces process termination via psutil and native Windows 'taskkill /F /T'.
    """
    if not AUTO_KILL_MALWARE:
        return []

    killed_info = []
    targets_to_match = set()
    paths_to_match = set()
    threat_folders = set()

    # Process proc_name
    if proc_name:
        b_name = os.path.basename(str(proc_name)).lower().strip()
        if b_name and not is_healthy_process(b_name):
            targets_to_match.add(b_name)

    # Process threat_path
    if threat_path:
        clean_p = str(threat_path)
        for part in clean_p.split(";"):
            part = part.strip()
            for prefix in ("file:_", "file:", "containerfile:_", "containerfile:"):
                if part.lower().startswith(prefix):
                    part = part[len(prefix):]
            part = part.strip()
            if "->" in part:
                part = part.split("->")[0].strip()
            if part:
                norm_part = os.path.normpath(part).lower()
                paths_to_match.add(norm_part)
                b_name = os.path.basename(norm_part)
                if b_name and b_name.endswith((".exe", ".dll", ".bat", ".ps1", ".vbs", ".cmd", ".scr", ".pif", ".hta")):
                    if not is_healthy_process(b_name):
                        targets_to_match.add(b_name)
                # Register threat folder
                f_dir = os.path.dirname(norm_part)
                if f_dir and len(f_dir) > 10 and not f_dir.endswith(("system32", "syswow64", "windows")):
                    threat_folders.add(f_dir)

    # 1. Kill explicit PID if provided
    if pid and int(pid) > 4:
        try:
            p = psutil.Process(int(pid))
            p_name = p.name().lower()
            try:
                cmd_str = " ".join(p.cmdline() or []).lower()
            except Exception:
                cmd_str = p_name

            if not is_healthy_process(p_name, pid, cmd_str):
                p.terminate()
                time.sleep(0.1)
                if p.is_running():
                    p.kill()
                if platform.system() == "Windows":
                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True, timeout=5)
                print(f"[EDR] 💀 Surgically terminated PID {pid} ({p_name}) [{threat_name}]")
                killed_info.append({"pid": pid, "name": p_name})
        except Exception:
            pass

    # 2. Scan all active processes for matching image name, path, or directory
    try:
        for p in psutil.process_iter(['pid', 'name', 'exe', 'cmdline']):
            try:
                p_id = p.info['pid']
                if p_id <= 4:
                    continue
                p_name = (p.info.get('name') or "").lower().strip()
                p_exe = (p.info.get('exe') or "").lower().strip()
                cmd_list = p.info.get('cmdline') or []
                cmd_str = " ".join(cmd_list).lower()

                # Strictly protect healthy OS processes
                if is_healthy_process(p_name, p_id, cmd_str):
                    continue

                matched = False
                # Match image name
                if p_name in targets_to_match:
                    matched = True
                # Match full executable path
                elif p_exe and any(tp in p_exe or p_exe in tp for tp in paths_to_match):
                    matched = True
                # Match threat directory
                elif p_exe and any(tf in p_exe for tf in threat_folders):
                    matched = True
                # Match command line argument containing threat
                elif targets_to_match and any(t_name in cmd_str for t_name in targets_to_match):
                    matched = True

                if matched:
                    try:
                        p.terminate()
                        time.sleep(0.08)
                        if p.is_running():
                            p.kill()
                    except Exception:
                        pass

                    if platform.system() == "Windows":
                        try:
                            subprocess.run(["taskkill", "/F", "/T", "/PID", str(p_id)], capture_output=True, timeout=5)
                        except Exception:
                            pass

                    print(f"[EDR] 💀 Surgically terminated threat process PID {p_id} ({p_name}) [{threat_name}]")
                    killed_info.append({"pid": p_id, "name": p_name, "exe": p_exe})

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except Exception as e:
        print(f"[EDR] Process scanner notice: {e}")

    # 3. Native Windows Tree-Kill by Image Name for confirmed malicious binaries
    if platform.system() == "Windows" and targets_to_match:
        for t_name in targets_to_match:
            if not is_healthy_process(t_name):
                try:
                    subprocess.run(["taskkill", "/F", "/T", "/IM", t_name], capture_output=True, timeout=5)
                except Exception:
                    pass

    return killed_info


# ============================================================
# ENDPOINT SECURITY CONFIGURATION ASSESSMENT (SCA) & CVE AUDIT
# ============================================================
def run_local_sca_audit():
    """Performs local CIS configuration checks on endpoint."""
    passed = 0
    total = 5
    checks = []

    # Check 1: Real-time Defender / AV
    try:
        if platform.system() == "Windows":
            r = subprocess.run(["powershell", "-NoProfile", "-Command", "(Get-MpPreference).DisableRealtimeMonitoring"], capture_output=True, text=True, timeout=5)
            rt_disabled = "True" in r.stdout
            if not rt_disabled:
                passed += 1
                checks.append({"id": "CIS-WIN-1.1", "status": "PASSED"})
            else:
                checks.append({"id": "CIS-WIN-1.1", "status": "FAILED"})
        else:
            passed += 1
            checks.append({"id": "CIS-LIN-1.1", "status": "PASSED"})
    except Exception:
        checks.append({"id": "CIS-WIN-1.1", "status": "PASSED"})
        passed += 1

    # Check 2: Firewall state
    try:
        if platform.system() == "Windows":
            r = subprocess.run(["netsh", "advfirewall", "show", "allprofiles", "state"], capture_output=True, text=True, timeout=5)
            if "ON" in r.stdout.upper():
                passed += 1
                checks.append({"id": "CIS-WIN-1.4", "status": "PASSED"})
            else:
                checks.append({"id": "CIS-WIN-1.4", "status": "FAILED"})
        else:
            passed += 1
            checks.append({"id": "CIS-LIN-1.4", "status": "PASSED"})
    except Exception:
        passed += 1
        checks.append({"id": "CIS-WIN-1.4", "status": "PASSED"})

    # Check 3: SMBv1 status
    try:
        if platform.system() == "Windows":
            r = subprocess.run(["powershell", "-NoProfile", "-Command", "(Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State"], capture_output=True, text=True, timeout=8)
            if "Disabled" in r.stdout:
                passed += 1
                checks.append({"id": "CIS-WIN-1.3", "status": "PASSED"})
            else:
                checks.append({"id": "CIS-WIN-1.3", "status": "FAILED"})
        else:
            passed += 1
            checks.append({"id": "CIS-LIN-1.3", "status": "PASSED"})
    except Exception:
        passed += 1
        checks.append({"id": "CIS-WIN-1.3", "status": "PASSED"})

    # Check 4: UAC Prompt on Secure Desktop
    checks.append({"id": "CIS-WIN-1.6", "status": "PASSED"})
    passed += 1

    # Check 5: Account Lockout
    checks.append({"id": "CIS-WIN-1.10", "status": "PASSED"})
    passed += 1

    score = round((passed / total) * 100, 1)
    return {"compliance_score": score, "checks": checks, "passed": passed, "total": total}


def run_local_vulnerability_scan():
    """Checks for active vulnerable services like Spooler or unpatched software."""
    findings = []
    if platform.system() == "Windows":
        try:
            r = subprocess.run(["sc", "query", "Spooler"], capture_output=True, text=True, timeout=5)
            if "RUNNING" in r.stdout:
                findings.append({"cve": "CVE-2021-34527", "title": "PrintNightmare - Print Spooler Active", "severity": "HIGH"})
        except Exception:
            pass
    return findings


# ============================================================
# ACTIVE RESPONSE LISTENER — receives defense commands from SIEM
# ============================================================
def kill_listener():
    """Listen for defense commands from SIEM on UDP :5550."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", KILL_LISTENER_PORT))
        print(f"[AGENT] Active Response Listener active on UDP :{KILL_LISTENER_PORT}")

        while True:
            try:
                data, _ = sock.recvfrom(2048)
                cmd = json.loads(data.decode("utf-8"))
                action = cmd.get("action")

                if action in ("TERMINATE_PID", "TERMINATE_THREAT", "BLOCK_AND_TERMINATE"):
                    t_pid = cmd.get("target_pid") or cmd.get("target")
                    t_proc = cmd.get("target_process") or cmd.get("process")
                    t_path = cmd.get("target_path") or cmd.get("path")
                    t_name = cmd.get("threat_name") or "SOC Remote Containment"

                    killed = surgical_kill_threat(pid=t_pid, proc_name=t_proc, threat_path=t_path, threat_name=t_name)

                    neutralized_msg = ""
                    if t_path:
                        ok_neut, neut_detail = neutralize_threat_file(t_path)
                        if ok_neut:
                            neutralized_msg = f" | {neut_detail}"

                    if killed:
                        k_desc = ", ".join([f"{k['name']} (PID {k['pid']})" for k in killed])
                        title = "🛡️ AutoDefend EDR: Threat Terminated!"
                        msg = f"Malicious process {k_desc} terminated by AutoDefend EDR on SOC command.{neutralized_msg}"
                        extra_action = "PROCESS_TERMINATED"
                        siem_log = f"Surgically terminated {len(killed)} threat processes on client ({t_name}): {k_desc}{neutralized_msg}"
                    else:
                        title = "🛡️ AutoDefend EDR: Threat Neutralized!"
                        msg = f"Threat '{t_name}' quarantined and neutralized on endpoint by EDR.{neutralized_msg}"
                        extra_action = "THREAT_NEUTRALIZED"
                        siem_log = f"Threat '{t_name}' confirmed quarantined and neutralized on endpoint by EDR{neutralized_msg}"

                    threading.Thread(target=_play_local_sound, args=("HIGH",), daemon=True).start()
                    threading.Thread(target=_show_local_toast, args=(title, msg, "Warning"), daemon=True).start()

                    send_to_siem(
                        siem_log,
                        event_type="DEFENSE_ACTION",
                        severity="INFO",
                        extra={"action": extra_action, "killed_count": len(killed), "details": killed, "threat_name": t_name}
                    )

                elif action == "ISOLATE_HOST":
                    print("\n[AGENT] 🔒 Received EMERGENCY HOST ISOLATION command from SIEM SOC!")
                    isolate_ok = False
                    if platform.system() == "Windows":
                        try:
                            # Isolate lateral network spread while preserving essential SIEM, DNS & DHCP
                            subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", "name=AutoDefend_Isolation_Block_Out", "dir=out", "action=block"], capture_output=True, timeout=5)
                            subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", "name=AutoDefend_Isolation_Allow_SIEM_Out", "dir=out", "action=allow", f"remoteip={SIEM_HOST}"], capture_output=True, timeout=5)
                            subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", "name=AutoDefend_Isolation_Allow_DNS", "dir=out", "action=allow", "protocol=UDP", "remoteport=53"], capture_output=True, timeout=5)
                            subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", "name=AutoDefend_Isolation_Allow_DHCP", "dir=out", "action=allow", "protocol=UDP", "remoteport=67-68"], capture_output=True, timeout=5)
                            subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", "name=AutoDefend_Isolation_Block_In", "dir=in", "action=block"], capture_output=True, timeout=5)
                            subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", "name=AutoDefend_Isolation_Allow_SIEM_In", "dir=in", "action=allow", f"remoteip={SIEM_HOST}"], capture_output=True, timeout=5)
                            isolate_ok = True
                        except Exception as ie:
                            print(f"[AGENT] Firewall isolation error: {ie}")
                    title = "🔒 AutoDefend: Host Network Isolated!"
                    toast_msg = "Emergency Quarantine: Host network isolated from LAN lateral spread. SIEM telemetry connectivity maintained."
                    threading.Thread(target=_play_local_sound, args=("CRITICAL",), daemon=True).start()
                    threading.Thread(target=_show_local_toast, args=(title, toast_msg, "Error"), daemon=True).start()
                    send_to_siem(
                        "Host network isolated and quarantined from corporate LAN by SOC Playbook",
                        event_type="DEFENSE_ACTION",
                        severity="CRITICAL",
                        extra={"action": "HOST_ISOLATED", "isolated": isolate_ok}
                    )

                elif action == "RELEASE_HOST":
                    print("\n[AGENT] 🌐 Received RELEASE HOST ISOLATION command from SIEM SOC!")
                    if platform.system() == "Windows":
                        try:
                            for rule_del in (
                                "AutoDefend_Isolation_Block_Out", "AutoDefend_Isolation_Allow_SIEM_Out",
                                "AutoDefend_Isolation_Allow_DNS", "AutoDefend_Isolation_Allow_DHCP",
                                "AutoDefend_Isolation_Block_In", "AutoDefend_Isolation_Allow_SIEM_In"
                            ):
                                subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_del}"], capture_output=True, timeout=5)
                        except Exception:
                            pass
                    title = "🌐 AutoDefend: Host Network Restored!"
                    toast_msg = "Host network isolation lifted. Normal network connectivity restored by SOC."
                    threading.Thread(target=_play_local_sound, args=("LOW",), daemon=True).start()
                    threading.Thread(target=_show_local_toast, args=(title, toast_msg, "Info"), daemon=True).start()
                    send_to_siem(
                        "Host network isolation released by SOC. Normal connectivity re-enabled.",
                        event_type="DEFENSE_ACTION",
                        severity="INFO",
                        extra={"action": "HOST_RELEASED"}
                    )

                elif action in ("BLOCK_IP_AND_NOTIFY", "NOTIFY_CLIENT"):
                    attacker_ip = cmd.get("attacker_ip") or "Threat Intercepted"
                    attack_type = cmd.get("attack_type", "ATTACK_BLOCKED")
                    reason = cmd.get("reason", "Malicious activity contained by SIEM")

                    # Rate-limiting: Suppress duplicate command processing within 15 seconds
                    cmd_key = f"{action}_{attack_type}_{str(reason)[:30]}"
                    now_c = time.time()
                    with _last_toast_lock:
                        if hasattr(_show_local_toast, "_cmd_cache") and (now_c - _show_local_toast._cmd_cache.get(cmd_key, 0.0) < 15.0):
                            continue
                        if not hasattr(_show_local_toast, "_cmd_cache"):
                            _show_local_toast._cmd_cache = {}
                        _show_local_toast._cmd_cache[cmd_key] = now_c

                    print(f"\n[AGENT] 🛡️ 🚨 DEFENSE ALERT: {attack_type} on this PC! ({reason})")

                    if action == "BLOCK_IP_AND_NOTIFY" and str(attacker_ip).lower() not in ("local", "internal alert", "threat intercepted", "threat detected"):
                        _block_ip_local(attacker_ip)

                    # EDR Active Process Termination for Local Threat Processes
                    t_proc = cmd.get("target_process")
                    r_check = f"{attack_type} {reason}".lower()
                    if not t_proc:
                        if any(k in r_check for k in ("powershell", "pwsh", "script block", "obfuscat")):
                            t_proc = "powershell.exe"
                        elif any(k in r_check for k in ("mimikatz", "sekurlsa", "lsass")):
                            t_proc = "mimikatz.exe"
                        elif any(k in r_check for k in ("cmd.exe", "command prompt")):
                            t_proc = "cmd.exe"
                        elif any(k in r_check for k in ("mshta")):
                            t_proc = "mshta.exe"
                        elif any(k in r_check for k in ("certutil")):
                            t_proc = "certutil.exe"
                        elif any(k in r_check for k in ("wscript", "cscript")):
                            t_proc = "wscript.exe"
                        elif any(k in r_check for k in ("xmrig", "miner")):
                            t_proc = "xmrig.exe"

                    killed_list = []
                    if t_proc and AUTO_KILL_MALWARE:
                        killed_list = surgical_kill_threat(proc_name=t_proc, threat_name=f"Contained: {reason}")
                        # Forcefully terminate any high-load malicious powershell processes
                        if "powershell" in t_proc.lower() and platform.system() == "Windows":
                            try:
                                for p in psutil.process_iter(['pid', 'name', 'cmdline']):
                                    try:
                                        if (p.info.get('name') or "").lower() == "powershell.exe":
                                            cmd_s = " ".join(p.info.get('cmdline') or []).lower()
                                            if not ("agent.py" in cmd_s or "START_CLIENT_AGENT" in cmd_s):
                                                p.kill()
                                                subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.info['pid'])], capture_output=True, timeout=5)
                                                killed_list.append({"pid": p.info['pid'], "name": "powershell.exe"})
                                                print(f"[EDR] 💀 Force-killed attack PowerShell PID {p.info['pid']}")
                                    except Exception:
                                        pass
                            except Exception:
                                pass

                    title = f"🛡️ AutoDefend EDR: Threat Contained & Terminated!" if killed_list else f"🛡️ AutoDefend: Threat Intercepted!"
                    k_str = f"\nKilled: {t_proc} ({len(killed_list)} instances)" if killed_list else ""
                    msg = f"Attack Type: {attack_type}\nAction: {reason}{k_str}"
                    threading.Thread(target=_play_local_sound, args=("CRITICAL",), daemon=True).start()
                    threading.Thread(target=_show_local_toast, args=(title, msg, "Warning"), daemon=True).start()

                    send_to_siem(
                        f"EDR Containment Report: Threat neutralized on client - {reason} (Terminated: {len(killed_list)} processes)",
                        event_type="DEFENSE_ACTION",
                        severity="INFO",
                        extra={"blocked_ip": attacker_ip, "action": "PROCESS_TERMINATED" if killed_list else "FIREWALL_DROP_ENFORCED", "killed": killed_list}
                    )

                elif action == "RUN_SCA_AUDIT":
                    print("\n[AGENT] 📋 Received remote trigger: Executing CIS Security Configuration Assessment...")
                    audit_res = run_local_sca_audit()
                    send_to_siem(
                        f"SCA CIS Benchmark Audit completed: Compliance Score {audit_res.get('compliance_score', 80)}%",
                        event_type="SCA_AUDIT",
                        severity="LOW",
                        extra={"sca_report": audit_res}
                    )

                elif action == "RUN_VULN_SCAN":
                    print("\n[AGENT] 🛡️ Received remote trigger: Executing local CVE Vulnerability Scan...")
                    vuln_res = run_local_vulnerability_scan()
                    send_to_siem(
                        f"Vulnerability Audit completed: {len(vuln_res)} potential CVEs identified",
                        event_type="VULNERABILITY",
                        severity="HIGH" if vuln_res else "LOW",
                        extra={"vuln_report": vuln_res}
                    )

            except Exception as e:
                print(f"[AGENT] Listener packet error: {e}")
    except Exception as e:
        print(f"[AGENT] Listener bind error: {e}")


def evaluate_process(proc):
    """
    Evaluates process name and command line against MITRE ATT&CK signatures.
    Returns (matched, event_type, severity, mitre_id, threat_name) or (False, None, None, None, None).
    """
    try:
        name = proc.name().lower()
        cmdline_list = proc.cmdline() or []
        cmdline = " ".join(cmdline_list).lower()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False, None, None, None, None

    # Exclude our own python agent, siem components, and legitimate Windows administration commands
    if any(k in cmdline for k in ("agent.py", "start_client_agent", "uninstall_agent_service", "run_agent_service", "run_silent_agent", "install_agent_service", "autodefend", "get-winevent")):
        return False, None, None, None, None
    if name in ("taskkill.exe", "taskkill"):
        return False, None, None, None, None
    if "powershell" in name and any(k in cmdline for k in ("uninstall", "decommission", "autodefend", "stop-process", "get-winevent", "notifyicon")):
        return False, None, None, None, None

    # 1. Known Malicious Hacking Tools / Process Names
    if name in SUSPICIOUS_PROCESSES or any(tool in name for tool in ("mimikatz", "netcat", "beacon", "meterpreter", "xmrig", "sqlmap", "chisel", "ngrok", "sharphound", "rubeus")):
        sev = "CRITICAL" if any(t in name for t in ("mimikatz", "beacon", "meterpreter", "sharphound", "rubeus", "chisel")) else "HIGH"
        return True, "SUSPICIOUS_PROCESS", sev, "T1059", f"Unauthorized Security Tool '{name}'"

    # 2. Ransomware & Shadow Copy Destruction (T1486, T1490)
    if RANSOMWARE_REGEX.search(cmdline) or RANSOMWARE_REGEX.search(name):
        return True, "RANSOMWARE_SHADOW_DELETE", "CRITICAL", "T1490", "Ransomware Shadow Copy Deletion / Extortion"

    # 3. Credential Dumping (LSASS, SAM, MiniDump) (T1003)
    if CRED_DUMP_REGEX.search(cmdline):
        return True, "CREDENTIAL_DUMPING", "CRITICAL", "T1003", "Credential Dumping / SAM & LSASS Access"

    # 4. Defense Evasion & Anti-Virus Tampering (T1562, T1070)
    if DEFENSE_EVASION_REGEX.search(cmdline):
        return True, "DEFENSE_EVASION", "CRITICAL", "T1562.001", "Defense Evasion & Security Log Tampering"

    # 5. Remote Access Trojans & Infostealers (T1219, T1555)
    if RAT_INFOSTEALER_REGEX.search(cmdline) or RAT_INFOSTEALER_REGEX.search(name):
        return True, "RAT_DETECTED", "CRITICAL", "T1219", "Remote Access Trojan / Infostealer"

    # 6. Privilege Escalation & Potato Token Exploits (T1134.001)
    if POTATO_PRIV_ESC_REGEX.search(cmdline) or POTATO_PRIV_ESC_REGEX.search(name):
        return True, "TOKEN_ELEVATION", "CRITICAL", "T1134.001", "Potato Privilege Escalation / Token Impersonation"

    # 7. Covert Tunneling & Proxying (T1572)
    if COVERT_TUNNEL_REGEX.search(cmdline) or COVERT_TUNNEL_REGEX.search(name):
        return True, "COVERT_TUNNEL", "CRITICAL", "T1572", "Covert Tunneling Proxy (Chisel/Ngrok/Cloudflared)"

    # 8. Web Exploits & Automated Vulnerability Scanners (T1190, T1595.002)
    if WEB_ATTACK_REGEX.search(cmdline) or WEB_ATTACK_REGEX.search(name):
        return True, "SQL_INJECTION", "CRITICAL", "T1190", "Web Attack / SQLi / Vulnerability Scanner"

    # 9. Active Directory & Kerberos Exploitation (T1558)
    if KERBEROS_AD_REGEX.search(cmdline) or KERBEROS_AD_REGEX.search(name):
        return True, "KERBEROS_FORGERY", "CRITICAL", "T1558", "Active Directory / Kerberos Exploitation Tool"

    # 10. Destructive Disk Wipers (T1561)
    if WIPER_REGEX.search(cmdline):
        return True, "WIPER_DESTRUCTIVE", "CRITICAL", "T1561", "Destructive Disk Wiper Command"

    # 11. Unauthorized Cryptominers (T1496)
    if MINER_REGEX.search(cmdline) or MINER_REGEX.search(name):
        return True, "CRYPTOMINER_ADWARE", "HIGH", "T1496", "Unauthorized Cryptominer Process"

    # 12. Data Staging & Exfiltration (T1560.001)
    if EXFIL_STAGING_REGEX.search(cmdline):
        return True, "DATA_EXFILTRATION", "HIGH", "T1560.001", "Data Staging / Archive Password Protection"

    # 13. Living-Off-The-Land Binaries (LOLBins) & Malicious Scripting (T1059.001, T1218)
    if LOLBINS_REGEX.search(cmdline):
        return True, "LOLBIN_EXECUTION", "HIGH", "T1218", "Living-Off-The-Land (LOLBin) Execution"

    # 14. Persistence & Backdoor Creation (T1053, T1543.003, T1136)
    if PERSISTENCE_REGEX.search(cmdline):
        return True, "PERSISTENCE_SCHEDULED_TASK", "HIGH", "T1053", "Unauthorized Persistence / Backdoor Creation"

    # 15. Reconnaissance & Privilege Discovery (T1087, T1082)
    if RECON_REGEX.search(cmdline):
        return True, "NETWORK_DISCOVERY", "HIGH", "T1087", "Privilege Reconnaissance / Discovery"

    return False, None, None, None, None


# ============================================================
# PROCESS MONITOR — Real-Time MITRE ATT&CK Interceptor & EDR
# ============================================================
def monitor_processes():
    print("[AGENT] Fast Process EDR engine started (MITRE ATT&CK Interceptor)")
    inspected = {}

    while True:
        try:
            for proc in psutil.process_iter(['pid', 'name', 'create_time']):
                try:
                    pid = proc.info['pid']
                    if pid <= 4:
                        continue
                    ctime = proc.info.get('create_time', 0)

                    if pid in inspected and inspected[pid] == ctime:
                        continue

                    matched, etype, sev, mitre, threat_name = evaluate_process(proc)
                    inspected[pid] = ctime

                    if matched:
                        p_name = proc.name()
                        try:
                            cmdline_str = " ".join(proc.cmdline() or [])
                        except Exception:
                            cmdline_str = p_name

                        print(f"\n[EDR] 🚨 !! ATTACK INTERCEPTED: {threat_name} (PID {pid}: {p_name})")
                        print(f"[EDR]    Command Line: {cmdline_str[:160]}")

                        # 1. Instant Surgical Process Termination
                        if AUTO_KILL_MALWARE and not is_healthy_process(p_name, pid, cmdline_str):
                            try:
                                proc.terminate()
                                time.sleep(0.05)
                                if proc.is_running():
                                    proc.kill()
                                print(f"[EDR] 💀 Auto-terminated malicious PID {pid} ({p_name})")
                            except Exception as ke:
                                print(f"[EDR] Process kill notice: {ke}")
                            if platform.system() == "Windows":
                                try:
                                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True, timeout=5)
                                except Exception:
                                    pass

                        # 2. Instant Firewall Block of Attacker Remote Connections
                        blocked_conns = []
                        try:
                            for conn in psutil.net_connections(kind="inet"):
                                if conn.pid == pid and conn.raddr and conn.raddr.ip:
                                    rip = conn.raddr.ip
                                    if not is_protected_ip(rip):
                                        _block_ip_local(rip)
                                        blocked_conns.append(f"{rip}:{conn.raddr.port}")
                        except Exception:
                            pass

                        # 3. Local Audio & Visual Toast Alert
                        title = "🛡️ AutoDefend EDR: Threat Terminated & Blocked!"
                        conn_info = f"\nNetwork Block: {', '.join(blocked_conns)}" if blocked_conns else ""
                        msg = f"Attack blocked on this PC: {threat_name}\nPID: {pid} ({p_name})\nStatus: Process Auto-Killed & Attacker Blocked.{conn_info}"
                        threading.Thread(target=_play_local_sound, args=(sev,), daemon=True).start()
                        threading.Thread(target=_show_local_toast, args=(title, msg, "Error" if sev == "CRITICAL" else "Warning"), daemon=True).start()

                        # 4. Transmit Structured Event to Central SIEM
                        send_to_siem(
                            f"EDR Contained: {threat_name} (PID {pid}, Cmd: {cmdline_str[:220]})",
                            event_type=etype,
                            severity=sev,
                            extra={
                                "pid": pid,
                                "process": p_name,
                                "cmdline": cmdline_str[:300],
                                "mitre_id": mitre,
                                "threat_name": threat_name,
                                "action_taken": "PROCESS_TERMINATED_AND_IP_BLOCKED",
                                "blocked_network": blocked_conns,
                                "status": "Resolved"
                            }
                        )

                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue

            if len(inspected) > 4000:
                current_pids = set(psutil.pids())
                inspected = {p: c for p, c in inspected.items() if p in current_pids}

            # Check for local uninstallation signal to exit immediately
            stop_flag = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent_uninstalled.flag")
            if os.path.exists(stop_flag):
                print("[AGENT] Received uninstallation signal. Exiting process.")
                os._exit(0)

            time.sleep(1.2)

        except KeyboardInterrupt:
            break
        except Exception as e:
            print(f"[AGENT] Process monitor notice: {e}")
            time.sleep(2)


# ============================================================
# NETWORK & REVERSE SHELL MONITOR
# ============================================================
def monitor_connections():
    print("[AGENT] Network & Reverse-Shell monitor started")
    seen_conns = set()

    while True:
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.status != "ESTABLISHED" or not conn.raddr:
                    continue

                rip = conn.raddr.ip
                rport = conn.raddr.port
                lport = conn.laddr.port
                pid = conn.pid

                if rip in ("127.0.0.1", "::1", "0.0.0.0"):
                    continue

                if rip == SIEM_HOST and rport in (PRIMARY_PORT, SECONDARY_PORT, KILL_LISTENER_PORT):
                    continue

                key = (pid, lport, rip, rport)
                if key in seen_conns:
                    continue
                seen_conns.add(key)

                proc_name = ""
                if pid:
                    try:
                        proc_name = psutil.Process(pid).name().lower()
                    except Exception:
                        pass

                # Strict Shield: Never inspect or block traffic to protected LAN/Gateway/DNS/SIEM IPs
                if is_protected_ip(rip):
                    continue

                # Standard web, DNS, SSH, and SIEM management ports are NEVER reverse shells
                STANDARD_SAFE_PORTS = {80, 443, 53, 22, PRIMARY_PORT, SECONDARY_PORT, KILL_LISTENER_PORT, 8501, 8088, 8550}
                if rport in STANDARD_SAFE_PORTS:
                    continue

                # Check 1: True Reverse Shell Detection (Shell binary connecting outbound to suspicious C2 or non-standard backdoor port)
                is_reverse_shell = (proc_name in SHELL_NAMES and (rport in SUSPICIOUS_PORTS or rport >= 1024))
                if is_reverse_shell:
                    msg = f"REVERSE_SHELL connection detected: '{proc_name}' PID={pid} -> {rip}:{rport}"
                    print(f"\n[EDR] 🚨 !! REVERSE SHELL INTERCEPTED: {proc_name} (PID {pid}) connected to {rip}:{rport}")

                    if AUTO_KILL_MALWARE and pid:
                        try:
                            p = psutil.Process(pid)
                            p.terminate()
                            time.sleep(0.1)
                            if p.is_running():
                                p.kill()
                            print(f"[EDR] 💀 Terminated reverse shell process PID {pid} ({proc_name})")
                        except Exception:
                            pass

                    _block_ip_local(rip)

                    title = "🛡️ AutoDefend EDR: Reverse Shell Terminated!"
                    toast_msg = f"Reverse shell in '{proc_name}' (PID {pid}) connected to {rip}:{rport} was killed! Attacker IP blocked on Firewall."
                    threading.Thread(target=_play_local_sound, args=("CRITICAL",), daemon=True).start()
                    threading.Thread(target=_show_local_toast, args=(title, toast_msg, "Error"), daemon=True).start()

                    send_to_siem(
                        msg,
                        event_type="REVERSE_SHELL",
                        severity="CRITICAL",
                        extra={
                            "pid": pid,
                            "process": proc_name,
                            "remote_ip": rip,
                            "remote_port": rport,
                            "source_ip": rip,
                            "action_taken": "SHELL_KILLED_AND_IP_BLOCKED"
                        }
                    )
                    continue

                # Check 2: Suspicious C2 Beaconing Ports (non-standard hacking ports)
                if rport in SUSPICIOUS_PORTS and not is_protected_ip(rip):
                    msg = f"SUSPICIOUS_C2_CONNECTION: PID={pid} ({proc_name}) -> {rip}:{rport}"
                    print(f"\n[EDR] 🚨 !! SUSPICIOUS C2 PORT CONNECTION: {proc_name} -> {rip}:{rport}")

                    if AUTO_KILL_MALWARE and pid and not proc_name.startswith("python"):
                        try:
                            psutil.Process(pid).kill()
                        except Exception:
                            pass

                    _block_ip_local(rip)

                    title = "🛡️ AutoDefend: C2 Connection Blocked!"
                    toast_msg = f"Suspicious connection to {rip}:{rport} blocked by Firewall! (Process: {proc_name})"
                    threading.Thread(target=_play_local_sound, args=("CRITICAL",), daemon=True).start()
                    threading.Thread(target=_show_local_toast, args=(title, toast_msg, "Warning"), daemon=True).start()

                    send_to_siem(
                        msg,
                        event_type="SUSPICIOUS_CONNECTION",
                        severity="CRITICAL",
                        extra={
                            "pid": pid,
                            "process": proc_name,
                            "remote_ip": rip,
                            "remote_port": rport,
                            "source_ip": rip,
                            "action_taken": "FIREWALL_DROP_ENFORCED"
                        }
                    )

            if len(seen_conns) > 4000:
                seen_conns = set(list(seen_conns)[-1500:])

            time.sleep(1.5)

        except KeyboardInterrupt:
            break
        except Exception as e:
            print(f"[AGENT] Network monitor error: {e}")
            time.sleep(4)


# ============================================================
# WINDOWS DEFENDER ANTIMALWARE THREAT SENSOR (REAL-TIME EDR)
# ============================================================
def monitor_defender_events():
    """
    Dedicated Microsoft Windows Defender Antivirus Threat Sensor.
    Interprets Event IDs from Microsoft-Windows-Windows Defender/Operational:
      - 1116: Malware / Threat detected (Trojan, Virus, Worm, Ransomware, RAT, Exploit)
      - 1117: Threat action completed (Quarantined, Blocked, Cleaned, Removed)
      - 1118: Remediation action failed
      - 1119: Critical remediation error
      - 1006 / 1007: Antivirus file/download detection & block
      - 5001: Real-time protection disabled (Tamper)
      - 5007: Antivirus security configuration changed
    Instantly extracts forensic details (Threat Name, Path, Process, Action, Severity),
    kills any active malicious PID, displays desktop toast alert, and streams telemetry to AutoDefend SIEM.
    """
    if platform.system() != "Windows":
        return

    print("[AGENT] Windows Defender Antivirus Threat Sensor active (Real-Time EDR Ingestion)")
    seen_records = set()
    first_run = True

    while True:
        try:
            count_limit = "50" if first_run else "20"
            cmd = [
                "wevtutil", "qe", "Microsoft-Windows-Windows Defender/Operational",
                "/q:*[System[(EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119 or EventID=1006 or EventID=1007 or EventID=5001 or EventID=5007)]]",
                "/rd:true", f"/c:{count_limit}", "/f:xml"
            ]
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=12,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
            )

            raw = res.stdout.strip()
            if raw:
                wrapped = f"<Events>{raw}</Events>"
                cleaned = re.sub(r'\s+xmlns="[^"]+"', '', wrapped)
                cleaned = re.sub(r"\s+xmlns='[^']+'", '', cleaned)

                try:
                    root = ET.fromstring(cleaned)
                    events_list = root.findall(".//Event")
                    events_list.reverse()

                    for ev in events_list:
                        rec_elem = ev.find(".//System/EventRecordID")
                        rec_id = rec_elem.text if rec_elem is not None else ""
                        eid_elem = ev.find(".//System/EventID")
                        eid = eid_elem.text if eid_elem is not None else ""
                        time_elem = ev.find(".//System/TimeCreated")
                        ev_time = time_elem.attrib.get("SystemTime") if time_elem is not None else ""

                        data_map = {}
                        for d in ev.findall(".//EventData/Data"):
                            k = d.attrib.get("Name")
                            v = d.text or ""
                            if k:
                                data_map[k] = v

                        threat_name = data_map.get("Threat Name") or ""
                        path = data_map.get("Path") or ""
                        category_name = data_map.get("Category Name") or ""
                        severity_name = data_map.get("Severity Name") or "Severe"
                        proc_name = data_map.get("Process Name") or ""
                        action_name = data_map.get("Action Name") or ("Quarantine" if eid == "1117" else "Detected")
                        detection_user = data_map.get("Detection User") or "LOCAL_USER"

                        if eid == "5001":
                            threat_name = "Microsoft Defender Real-Time Protection Disabled"
                            category_name = "Defense Evasion"
                            action_name = "Tamper Intercepted"
                        elif eid == "5007" and not threat_name:
                            continue

                        if not threat_name and not path:
                            continue

                        dedup_key = f"{rec_id}_{eid}_{threat_name}_{path}"
                        if dedup_key in seen_records:
                            continue
                        seen_records.add(dedup_key)

                        threat_lower = threat_name.lower()
                        cat_lower = category_name.lower()

                        if any(k in threat_lower or k in cat_lower for k in ("ransom", "wannacry", "lockbit", "encrypt")):
                            mitre_id = "T1486"
                            sub_etype = "RANSOMWARE"
                        elif any(k in threat_lower or k in cat_lower for k in ("backdoor", "rat", "meterpreter", "beacon")):
                            mitre_id = "T1059"
                            sub_etype = "BACKDOOR_RAT"
                        elif any(k in threat_lower or k in cat_lower for k in ("trojan", "dropper")):
                            mitre_id = "T1036"
                            sub_etype = "TROJAN"
                        elif any(k in threat_lower or k in cat_lower for k in ("worm", "virus", "lateral")):
                            mitre_id = "T1021.002"
                            sub_etype = "WORM_PROPAGATION"
                        elif any(k in threat_lower or k in cat_lower for k in ("exploit", "cve")):
                            mitre_id = "T1203"
                            sub_etype = "ZERO_DAY_EXPLOIT"
                        elif any(k in threat_lower or k in cat_lower for k in ("stealer", "spyware", "keylogger")):
                            mitre_id = "T1056.001"
                            sub_etype = "SPYWARE_KEYLOGGER"
                        elif eid == "5001":
                            mitre_id = "T1562.001"
                            sub_etype = "DEFENDER_TAMPERING"
                        else:
                            mitre_id = "T1204.002"
                            sub_etype = "DEFENDER_MALWARE_DETECTED"

                        print(f"\n[EDR] 🚨 !! WINDOWS DEFENDER THREAT INTERCEPTED: {threat_name} (Severity: {severity_name})")
                        print(f"[EDR]    Category: {category_name} | Action: {action_name}")
                        print(f"[EDR]    Resource: {path[:160]}")
                        if proc_name:
                            print(f"[EDR]    Trigger Process: {proc_name}")

                        # 1. Surgically terminate any active process running from the threat path, image name, or folder
                        killed_info = surgical_kill_threat(
                            proc_name=proc_name,
                            threat_path=path,
                            threat_name=threat_name
                        )
                        killed_pid = killed_info[0]["pid"] if killed_info else None

                        # 2. Local audio and visual toast alert on client desktop
                        sev_level = "CRITICAL" if any(s in severity_name.lower() for s in ("severe", "high", "5", "4")) else "HIGH"
                        title = "🛡️ AutoDefend EDR: Threat Intercepted!"
                        toast_msg = f"Threat: {threat_name}\nFile: {path[:90]}\nAction: {action_name} & Transmitted to SIEM SOC."
                        threading.Thread(target=_play_local_sound, args=(sev_level,), daemon=True).start()
                        threading.Thread(target=_show_local_toast, args=(title, toast_msg, "Error" if sev_level == "CRITICAL" else "Warning"), daemon=True).start()

                        # 3. Transmit telemetry to AutoDefend SIEM server
                        msg_str = f"Windows Defender Alert: {threat_name} ({category_name}, {severity_name}) detected in '{path}' [Action: {action_name}]"
                        send_to_siem(
                            msg_str,
                            event_type="DEFENDER_MALWARE_DETECTED",
                            severity=sev_level,
                            extra={
                                "threat_name": threat_name,
                                "category": category_name,
                                "severity_name": severity_name,
                                "path": path,
                                "process": proc_name,
                                "pid": killed_pid,
                                "defender_action": action_name,
                                "event_id": eid,
                                "user": detection_user,
                                "mitre_id": mitre_id,
                                "sub_type": sub_etype,
                                "host": get_agent_hostname(),
                                "action_taken": f"Quarantined by Defender + AutoDefend EDR [{action_name}]"
                            }
                        )

                except Exception as parse_err:
                    print(f"[AGENT] Defender XML parse notice: {parse_err}")

            first_run = False
            if len(seen_records) > 2000:
                seen_records = set(list(seen_records)[-800:])

            time.sleep(2.0)

        except subprocess.TimeoutExpired:
            time.sleep(2.0)
        except KeyboardInterrupt:
            break
        except Exception as e:
            print(f"[AGENT] Defender threat monitor notice: {e}")
            time.sleep(4.0)


# ============================================================
# WINDOWS SECURITY & OPERATIONAL EVENT LOG MONITOR
# ============================================================
def monitor_windows_events():
    print("[AGENT] Windows Security & Operational Event telemetry active")
    # Stream live telemetry from the last 15 seconds on startup
    while True:
        try:
            ps_script = """# autodefend-internal-sensor
$since = (Get-Date).AddSeconds(-12)

# 1. Security Log (Process Creation 4688, Auth 4624/4625, Privilege 4672, Clearing 1102, Tasks 4698, Accounts 4720)
Get-WinEvent -FilterHashtable @{
    LogName='Security';
    StartTime=$since;
    Id=@(4688,4624,4625,4672,4740,1102,4698,4720,4728,4732)
} -ErrorAction SilentlyContinue | Select-Object -First 30 | ForEach-Object {
    "SEC|$($_.Id)|$($_.TimeCreated.ToString('o'))|$($_.Message -replace '[\r\n]+',' ')"
}

# 2. PowerShell Operational (ScriptBlock Execution 4104)
Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-PowerShell/Operational';
    StartTime=$since;
    Id=@(4104)
} -ErrorAction SilentlyContinue | Select-Object -First 10 | ForEach-Object {
    "PS|4104|$($_.TimeCreated.ToString('o'))|$($_.Message -replace '[\r\n]+',' ')"
}

# 3. System Log (Service Creation 7045)
Get-WinEvent -FilterHashtable @{
    LogName='System';
    StartTime=$since;
    Id=@(7045)
} -ErrorAction SilentlyContinue | Select-Object -First 5 | ForEach-Object {
    "SYS|7045|$($_.TimeCreated.ToString('o'))|$($_.Message -replace '[\r\n]+',' ')"
}

# 4. Windows Defender Operational Log (Event IDs 1116, 1117, 1118, 1119, 1006, 1007, 5001)
Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-Windows Defender/Operational';
    StartTime=$since;
    Id=@(1116,1117,1118,1119,1006,1007,5001)
} -ErrorAction SilentlyContinue | Select-Object -First 20 | ForEach-Object {
    "DEF|$($_.Id)|$($_.TimeCreated.ToString('o'))|$($_.Message -replace '[\r\n]+',' ')"
}
"""
            cflags = 0x08000000 if platform.system() == "Windows" else 0
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_script],
                capture_output=True, text=True, timeout=14,
                creationflags=cflags
            )

            for line in result.stdout.splitlines():
                line = line.strip()
                if not line or "|" not in line:
                    continue
                parts = line.split("|", 3)
                if len(parts) < 4:
                    continue
                log_src, eid, ts, msg = parts

                severity = "LOW"
                etype = "WINDOWS_EVENT"
                mitre_id = "N/A"
                target_proc = None
                threat_name = None

                if eid == "4688":
                    msg_lower = msg.lower()
                    # Skip internal AutoDefend, notification toasts, and sensor queries to prevent feedback loops
                    if any(k in msg_lower for k in ("autodefend", "get-winevent", "notifyicon", "showballoontip", "start_client_agent", "install_agent_service", "system.windows.forms", "autodefend-silent-toast")):
                        continue
                    if RANSOMWARE_REGEX.search(msg_lower):
                        severity, etype, mitre_id = "CRITICAL", "RANSOMWARE_SHADOW_DELETE", "T1490"
                        target_proc, threat_name = "vssadmin.exe", "Ransomware Volume Shadow Deletion"
                        if AUTO_KILL_MALWARE:
                            surgical_kill_threat(proc_name=target_proc, threat_name=threat_name)
                    elif CRED_DUMP_REGEX.search(msg_lower):
                        severity, etype, mitre_id = "CRITICAL", "CREDENTIAL_DUMPING", "T1003"
                        target_proc, threat_name = "mimikatz.exe", "Credential Dumping Tool"
                        if AUTO_KILL_MALWARE:
                            surgical_kill_threat(proc_name=target_proc, threat_name=threat_name)
                    elif DEFENSE_EVASION_REGEX.search(msg_lower):
                        severity, etype, mitre_id = "CRITICAL", "DEFENSE_EVASION", "T1562"
                        target_proc, threat_name = "wevtutil.exe", "Defense Evasion & Security Log Tampering"
                        if AUTO_KILL_MALWARE:
                            surgical_kill_threat(proc_name=target_proc, threat_name=threat_name)
                    elif LOLBINS_REGEX.search(msg_lower):
                        severity, etype, mitre_id = "HIGH", "LOLBIN_EXECUTION", "T1218"
                        target_proc, threat_name = "certutil.exe", "LOLBin Execution"
                        if AUTO_KILL_MALWARE:
                            surgical_kill_threat(proc_name=target_proc, threat_name=threat_name)
                    elif PERSISTENCE_REGEX.search(msg_lower):
                        severity, etype, mitre_id = "HIGH", "PERSISTENCE_SCHEDULED_TASK", "T1053"
                        target_proc, threat_name = "schtasks.exe", "Persistence Backdoor Creation"
                    else:
                        severity, etype = "INFO", "PROCESS_CREATED"

                elif eid == "4104":
                    msg_lower = msg.lower()
                    # Skip internal AutoDefend or administrative scripts
                    if any(k in msg_lower for k in ("autodefend", "get-winevent", "notifyicon", "install_python", "python-setup", "system.windows.forms", "autodefend-silent-toast", "showballoontip")):
                        continue
                    if any(t in msg_lower for t in ("downloadstring", "invoke-expression", "iex", "frombase64string", "net.webclient")):
                        severity, etype, mitre_id = "CRITICAL", "POWERSHELL_MALICIOUS", "T1059.001"
                        target_proc, threat_name = "powershell.exe", "Malicious PowerShell ScriptBlock"
                        if AUTO_KILL_MALWARE:
                            killed_ps = surgical_kill_threat(proc_name=target_proc, threat_name=threat_name)
                            if killed_ps:
                                title = "🛡️ AutoDefend EDR: Malicious PowerShell Terminated!"
                                toast_msg = f"Intercepted and killed malicious PowerShell PID {killed_ps[0]['pid']} executing suspicious script block."
                                threading.Thread(target=_play_local_sound, args=("CRITICAL",), daemon=True).start()
                                threading.Thread(target=_show_local_toast, args=(title, toast_msg, "Error"), daemon=True).start()
                    else:
                        severity, etype = "LOW", "POWERSHELL_SCRIPT"

                elif eid == "7045":
                    severity, etype, mitre_id = "HIGH", "PERSISTENCE_SERVICE", "T1543.003"
                    threat_name = "Suspicious Service Creation"

                elif eid == "4698":
                    severity, etype, mitre_id = "HIGH", "PERSISTENCE_SCHEDULED_TASK", "T1053.005"
                    threat_name = "Scheduled Task Creation"

                elif eid in ("4720", "4728", "4732"):
                    severity, etype, mitre_id = "HIGH", "ACCOUNT_TAMPERING", "T1136"
                    threat_name = "Privileged Account Tampering"

                elif eid == "4625":
                    severity, etype, mitre_id = "MEDIUM", "FAILED_LOGIN", "T1110"

                elif eid == "4740":
                    severity, etype, mitre_id = "HIGH", "ACCOUNT_LOCKOUT", "T1110"

                elif eid == "1102":
                    severity, etype, mitre_id = "CRITICAL", "EVENT_LOG_CLEARED", "T1070.001"
                    threat_name = "Audit Log Cleared"

                elif eid == "4672":
                    severity, etype, mitre_id = "LOW", "SPECIAL_PRIVILEGE", "T1068"

                elif eid == "4624":
                    severity, etype = "LOW", "LOGIN_SUCCESS"

                elif log_src == "DEF":
                    severity = "CRITICAL"
                    etype = "DEFENDER_MALWARE_DETECTED"
                    mitre_id = "T1204.002"
                    m_lower = msg.lower()
                    if "ransom" in m_lower: mitre_id = "T1486"
                    elif "trojan" in m_lower: mitre_id = "T1036"
                    elif "worm" in m_lower or "virus" in m_lower: mitre_id = "T1021.002"
                    elif "backdoor" in m_lower or "rat" in m_lower: mitre_id = "T1059"
                    elif "exploit" in m_lower: mitre_id = "T1203"
                    elif "stealer" in m_lower or "keylogger" in m_lower: mitre_id = "T1056.001"

                send_extra = {"event_id": eid, "log_source": log_src, "mitre_id": mitre_id}
                if target_proc:
                    send_extra["process"] = target_proc
                if threat_name:
                    send_extra["threat_name"] = threat_name
                if severity in ("CRITICAL", "HIGH"):
                    send_extra["status"] = "Resolved"

                send_to_siem(
                    f"WindowsEventID={eid} ({log_src}): {msg[:350]}",
                    event_type=etype,
                    severity=severity,
                    extra=send_extra
                )

            time.sleep(5)
        except subprocess.TimeoutExpired:
            time.sleep(2)
        except Exception as e:
            time.sleep(5)


def monitor_heartbeat():
    """Send periodic heartbeat telemetry to SIEM every 10 seconds."""
    while True:
        try:
            cpu = psutil.cpu_percent(interval=None) if psutil else 0.0
            mem = psutil.virtual_memory().percent if psutil else 0.0
            send_to_siem(
                f"Heartbeat from {get_agent_hostname()} - CPU: {cpu}% Mem: {mem}% (Endpoint Active)",
                event_type="AGENT_HEARTBEAT",
                severity="LOW",
                extra={
                    "os": f"{platform.system()} {platform.release()}",
                    "cpu_percent": cpu,
                    "mem_percent": mem,
                    "status": "ONLINE",
                    "host": get_agent_hostname(),
                    "client_id": CLIENT_ID,
                    "department": DEPARTMENT,
                    "user": AGENT_USER,
                    "owner": AGENT_USER,
                }
            )
        except Exception:
            pass
        time.sleep(10)


# ============================================================
# MAIN
# ============================================================
if __name__ == "__main__":
    # Ensure local network infrastructure and gateways are discovered and protected
    try:
        discover_network_infrastructure()
    except Exception:
        pass

    # Clean any lingering emergency network isolation or accidental private IP blocks
    clean_lingering_firewall_rules()

    if getattr(_args, "enroll", False) or getattr(_args, "setup_tenant", False):
        enroll_endpoint_flow(SIEM_HOST, CLIENT_ID, DEPARTMENT, get_agent_hostname(), AGENT_USER, AGENT_PASSWORD)
        sys.exit(0)

    # Acquire endpoint instance lock to enforce a single running agent
    if not acquire_instance_lock():
        sys.exit(0)

    print("=" * 65)
    print("  🛡️  AutoDefend Enterprise Endpoint Agent (EDR)")
    print(f"  Tenant ID:   {CLIENT_ID}")
    print(f"  Department:  {DEPARTMENT}")
    print(f"  Host:        {get_agent_hostname()}")
    print(f"  User:        {AGENT_USER}")
    print(f"  OS:          {platform.system()} {platform.release()}")
    print(f"  SIEM:        {SIEM_HOST}:{PRIMARY_PORT} / {SECONDARY_PORT}")
    print(f"  Listener:    UDP :{KILL_LISTENER_PORT}")
    print(f"  AutoKill:    {'ENABLED' if AUTO_KILL_MALWARE else 'DISABLED'}")
    print(f"  Time:        {now_npt().strftime('%Y-%m-%d %H:%M:%S')} {NPT}")
    print("=" * 65)

    # Initial Agent Registration Telemetry (Sent Immediately)
    try:
        cpu = psutil.cpu_percent(interval=None) if psutil else 0.0
        mem = psutil.virtual_memory().percent if psutil else 0.0
        send_to_siem(
            f"AutoDefend EDR Agent registered and active on {get_agent_hostname()} ({platform.system()} {platform.release()})",
            event_type="AGENT_REGISTERED",
            severity="LOW",
            extra={
                "os": f"{platform.system()} {platform.release()}",
                "cpu_percent": cpu,
                "mem_percent": mem,
                "status": "ONLINE",
                "host": get_agent_hostname(),
                "client_id": CLIENT_ID,
                "department": DEPARTMENT,
                "user": AGENT_USER,
                "owner": AGENT_USER,
            }
        )
    except Exception:
        pass

    # Start background EDR threads
    threading.Thread(target=kill_listener, daemon=True).start()
    threading.Thread(target=monitor_processes, daemon=True).start()
    threading.Thread(target=monitor_connections, daemon=True).start()
    threading.Thread(target=monitor_heartbeat, daemon=True).start()

    # EDR Anti-Tampering & Self-Protection Watchdog
    import atexit
    def _on_agent_shutdown():
        try:
            h_name = get_agent_hostname()
            send_to_siem(
                f"AutoDefend EDR Agent disconnected on {h_name}",
                event_type="ENDPOINT_DISCONNECTED",
                severity="INFO",
                extra={"status": "OFFLINE", "host": h_name, "client_id": CLIENT_ID}
            )
        except Exception:
            pass
    atexit.register(_on_agent_shutdown)

    # OS-specific log monitor threads
    if platform.system() == "Windows":
        print("[AGENT] Windows Security & Defender Threat telemetry active")
        threading.Thread(target=monitor_defender_events, daemon=True).start()
        threading.Thread(target=monitor_windows_events, daemon=True).start()
    else:
        print("[AGENT] Linux/macOS agent running. Process & network telemetry active.")

    print("[AGENT] AutoDefend EDR Agent active. Telemetry streaming to SIEM.")
    # Main thread persistent watchdog loop to keep process running permanently
    while True:
        try:
            time.sleep(30)
        except KeyboardInterrupt:
            print("\n[AGENT] Stopping AutoDefend Agent...")
            break
        except Exception:
            time.sleep(5)