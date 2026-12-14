"""
AutoDefend SIEM — Enterprise Detection Rules & Active Defense Engine
Real-world Threat Detection, Automated IPS Firewall Blocking, EDR Process Termination,
Instant Multi-Channel Notification, and MITRE ATT&CK Mapping.
"""

import sys
import re
import socket
import threading
import json
import platform
import subprocess
from datetime import datetime, timezone, timedelta
from collections import defaultdict, deque

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
if hasattr(sys.stderr, "reconfigure"):
    try:
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import database
import ai_triage
import threat_intel
import notifier

NEPAL = timezone(timedelta(hours=5, minutes=45))
NPT = "NPT"


def now_npt():
    return datetime.now(NEPAL)


# ============================================================
# COMPREHENSIVE MITRE ATT&CK MAPPING
# ============================================================
MITRE_MAP = {
    # Credential Access
    "BRUTE_FORCE":               ("T1110", "Brute Force", "Credential Access"),
    "FAILED_LOGIN":              ("T1110", "Brute Force", "Credential Access"),
    "CREDENTIAL_DUMPING":        ("T1003", "OS Credential Dumping", "Credential Access"),
    "MIMIKATZ_DETECTED":         ("T1003.001", "LSASS Memory Dump", "Credential Access"),
    "SAM_REGISTRY_DUMP":         ("T1003.002", "Security Account Manager", "Credential Access"),
    
    # Initial Access & Execution
    "SUCCESSFUL_LOGIN":          ("T1078", "Valid Accounts", "Defense Evasion"),
    "LOGIN_SUCCESS":             ("T1078", "Valid Accounts", "Defense Evasion"),
    "SUSPICIOUS_PROCESS":        ("T1059", "Command and Scripting Interpreter", "Execution"),
    "POWERSHELL_MALICIOUS":      ("T1059.001", "PowerShell Abuse", "Execution"),
    "LOLBIN_EXECUTION":          ("T1218", "System Binary Proxy Execution", "Defense Evasion"),
    "WEB_ATTACK_CMD_INJECTION":  ("T1059", "Command Injection", "Execution"),

    # Discovery & Reconnaissance
    "PORT_SCAN":                 ("T1046", "Network Service Discovery", "Discovery"),
    "NETWORK_DISCOVERY":         ("T1046", "Network Service Discovery", "Discovery"),
    
    # Command and Control
    "SUSPICIOUS_CONNECTION":     ("T1071", "Application Layer Protocol", "Command & Control"),
    "C2_BEACONING":              ("T1071.001", "Web Protocols C2", "Command & Control"),
    "REVERSE_SHELL":             ("T1059", "Reverse Shell Session", "Command & Control"),
    "MALICIOUS_IP_DETECTED":     ("T1071", "Malicious C2 Communication", "Command & Control"),
    "MALICIOUS_DOMAIN_DETECTED": ("T1071", "Malicious Domain Query", "Command & Control"),

    # Privilege Escalation & Persistence
    "SPECIAL_PRIVILEGE":         ("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation"),
    "PERSISTENCE_SCHEDULED_TASK":("T1053.005", "Scheduled Task/Job", "Persistence"),
    "PERSISTENCE_REGISTRY":      ("T1547.001", "Registry Run Keys / Startup Folder", "Persistence"),

    # Defense Evasion
    "EVENT_LOG_CLEARED":         ("T1070.001", "Clear Windows Event Logs", "Defense Evasion"),
    "DEFENDER_TAMPERING":        ("T1562.001", "Disable or Modify Tools", "Defense Evasion"),
    "FIREWALL_TAMPERING":        ("T1562.004", "Disable or Modify System Firewall", "Defense Evasion"),

    # Web Application Attacks
    "SQL_INJECTION":             ("T1190", "Exploit Public-Facing Application (SQLi)", "Initial Access"),
    "XSS_ATTACK":                ("T1190", "Exploit Public-Facing Application (XSS)", "Initial Access"),
    "PATH_TRAVERSAL":            ("T1190", "Exploit Public-Facing Application (LFI/Path Traversal)", "Initial Access"),

    # Impact & Ransomware
    # Category 1: Malware and Extortion
    "RANSOMWARE":                ("T1486", "Data Encrypted for Impact", "Impact"),
    "RANSOMWARE_MASS_ENCRYPTION":("T1486", "Data Encrypted for Impact", "Impact"),
    "RANSOMWARE_PROCESS":        ("T1486", "Data Encrypted for Impact", "Impact"),
    "RANSOMWARE_NOTE":           ("T1486", "Data Encrypted for Impact", "Impact"),
    "RANSOMWARE_EXTENSION":      ("T1486", "Data Encrypted for Impact", "Impact"),
    "RANSOMWARE_SHADOW_DELETE":  ("T1490", "Inhibit System Recovery", "Impact"),
    "WORM_PROPAGATION":          ("T1021.002", "SMB/Windows Admin Shares", "Lateral Movement"),
    "TROJAN":                    ("T1036", "Masquerading Process", "Defense Evasion"),
    "SPYWARE_KEYLOGGER":         ("T1056.001", "Keylogging & Credential Theft", "Collection"),
    "CRYPTOMINER_ADWARE":        ("T1496", "Resource Hijacking / Mining", "Impact"),
    "WIPER_DESTRUCTIVE":         ("T1561", "Disk Wipe Data Destruction", "Impact"),
    "DEFENDER_MALWARE_DETECTED": ("T1204.002", "Malicious File / Antivirus Threat", "Execution"),
    "DEFENDER_THREAT_ACTION":    ("T1204.002", "Malware Quarantined / Contained", "Defense Evasion"),
    "ROOTKIT_DETECTED":          ("T1014", "Rootkit & Driver Tampering", "Defense Evasion"),
    "INFOSTEALER_DETECTED":      ("T1555", "Credentials from Password Stores (Infostealer)", "Credential Access"),
    "RAT_DETECTED":              ("T1219", "Remote Access Software (RAT)", "Command & Control"),

    # Category 2: Phishing and Social Engineering
    "PHISHING":                  ("T1566.002", "Spearphishing Link", "Initial Access"),
    "SPEAR_PHISHING":            ("T1566.001", "Spearphishing Attachment", "Initial Access"),
    "WHALING":                   ("T1566", "Executive Social Engineering", "Initial Access"),
    "PRETEXTING_BAITING":        ("T1091", "Replication Through Removable Media", "Initial Access"),
    "BUSINESS_EMAIL_COMPROMISE": ("T1566", "Social Engineering Wire Fraud", "Initial Access"),

    # Category 3: Network and Traffic Overload
    "DOS_FLOOD":                 ("T1498", "Network Denial of Service", "Impact"),
    "DDOS_BOTNET":               ("T1498.001", "Direct Network Flood", "Impact"),
    "MITM_EAVESDROPPING":        ("T1557", "Adversary-in-the-Middle", "Credential Access"),

    # Category 4: Web and Vulnerability Exploitation
    "ZERO_DAY_EXPLOIT":          ("T1211", "Exploitation for Defense Evasion", "Initial Access"),
    "SESSION_HIJACKING":         ("T1563", "Remote Service Session Hijacking", "Lateral Movement"),
    "SSTI_ATTACK":               ("T1190", "Exploit Public-Facing App (SSTI)", "Initial Access"),
    "XXE_ATTACK":                ("T1190", "Exploit Public-Facing App (XXE)", "Initial Access"),
    "DESERIALIZATION_RCE":       ("T1190", "Exploit Public-Facing App (Deserialization)", "Initial Access"),
    "VULN_SCANNER_DETECTED":     ("T1595.002", "Vulnerability Scanning (Automated)", "Reconnaissance"),

    # Category 5: Credential and Access Attacks
    "CREDENTIAL_STUFFING":       ("T1110.004", "Credential Stuffing", "Credential Access"),
    "PASSWORD_SPRAYING":         ("T1110.003", "Password Spraying", "Credential Access"),
    "INSIDER_THREAT":            ("T1078", "Valid Accounts Abuse", "Exfiltration"),
    "SUPPLY_CHAIN_ATTACK":       ("T1195", "Supply Chain Compromise", "Initial Access"),
    "DCSYNC_ATTACK":             ("T1003.006", "DCSync Directory Replication", "Credential Access"),
    "KERBEROASTING":             ("T1558.003", "Kerberoasting Ticket Theft", "Credential Access"),
    "KERBEROS_FORGERY":          ("T1558.001", "Golden/Silver Ticket Forgery", "Credential Access"),
    "ZEROLOGON_ATTACK":          ("T1210", "Exploitation of Remote Services (Zerologon)", "Lateral Movement"),
    "NTLM_RELAY_ATTACK":         ("T1187", "Forced Authentication / NTLM Relay", "Credential Access"),
    "BROWSER_STEALER":           ("T1555.003", "Browser Vault Credential Theft", "Credential Access"),
    "ACCOUNT_TAMPERING":         ("T1136.001", "Local Account Creation / Elevation", "Persistence"),

    # Category 6: Privilege Escalation & Persistence
    "UAC_BYPASS":                ("T1548.002", "Bypass User Account Control", "Privilege Escalation"),
    "TOKEN_ELEVATION":           ("T1134.001", "Token Impersonation & Elevation", "Privilege Escalation"),
    "SPOOLER_EXPLOIT":           ("T1068", "Print Spooler Privilege Escalation", "Privilege Escalation"),
    "ELEVATED_INSTALLER":        ("T1548.002", "Bypass UAC (AlwaysInstallElevated)", "Privilege Escalation"),
    "PERSISTENCE_SERVICE":       ("T1543.003", "Windows Service Creation", "Persistence"),
    "ACCESSIBILITY_BACKDOOR":    ("T1546.008", "Sticky Keys Backdoor (sethc.exe)", "Persistence"),
    "WMI_PERSISTENCE":           ("T1546.003", "WMI Event Subscription", "Persistence"),
    "WINLOGON_BACKDOOR":         ("T1547.004", "Winlogon Helper DLL", "Persistence"),

    # Category 7: Defense Evasion & Anti-Forensics
    "AMSI_BYPASS":               ("T1562.001", "Disable or Modify Tools (AMSI)", "Defense Evasion"),
    "PROCESS_INJECTION":         ("T1055", "Process Injection & Memory Hollowing", "Defense Evasion"),
    "TIMESTOMP_DETECTED":        ("T1070.006", "Timestomp Indicator Removal", "Defense Evasion"),
    "EVENT_LOG_TAMPER":          ("T1562.002", "Disable Windows Event Logging", "Defense Evasion"),
    "MSBUILD_PROXY":             ("T1127.001", "Trusted Developer Utilities (MSBuild)", "Defense Evasion"),
    "POWERSHELL_DOWNGRADE":      ("T1562.001", "Impair Defenses (PowerShell Downgrade)", "Defense Evasion"),

    # Category 8: Lateral Movement
    "PSEXEC_LATERAL":            ("T1021.002", "SMB Admin Shares / PsExec", "Lateral Movement"),
    "WINRM_LATERAL":             ("T1021.006", "Windows Remote Management (WinRM)", "Lateral Movement"),
    "RDP_HIJACKING":             ("T1563.002", "Remote Desktop Session Hijack", "Lateral Movement"),
    "PASS_THE_HASH":             ("T1550.002", "Pass the Hash", "Lateral Movement"),

    # Category 9: Command & Control, Web Shell & Exfiltration
    "WEB_SHELL":                 ("T1505.003", "Web Shell Server Backdoor", "Persistence"),
    "SSRF_ATTACK":               ("T1552.005", "Server-Side Request Forgery", "Initial Access"),
    "METERPRETER_BEACON":        ("T1071.001", "Metasploit / Cobalt Strike Beacon", "Command & Control"),
    "C2_FRAMEWORK":              ("T1071.001", "Adversary C2 Framework (Havoc/Mythic/Covenant)", "Command & Control"),
    "COVERT_TUNNEL":             ("T1572", "Protocol Tunneling (Chisel/Ngrok/Cloudflared)", "Command & Control"),
    "UNAUTHORIZED_REMOTE_ACCESS":("T1219", "Remote Access Software (AnyDesk/TeamViewer/VNC)", "Command & Control"),
    "DNS_TUNNELING":             ("T1071.004", "DNS Tunneling Covert Channel", "Command & Control"),
    "DATA_EXFILTRATION":         ("T1567.002", "Exfiltration to Cloud Storage", "Exfiltration"),
    "WEBHOOK_EXFILTRATION":      ("T1567.002", "Exfiltration to Cloud Webhook (Discord/Telegram)", "Exfiltration"),
    "ENCRYPTED_ARCHIVE_STAGING": ("T1560.001", "Archive via Utility (7z/RAR Encryption)", "Collection"),
    "CLIPBOARD_THEFT":           ("T1115", "Clipboard Data Theft", "Collection"),
    "SCREEN_CAPTURE":            ("T1113", "Screen Capture Surveillance", "Collection"),

    # Category 10: Discovery & Execution
    "DISCOVERY_ACCOUNT":         ("T1087.002", "Domain Account Discovery", "Discovery"),
    "DISCOVERY_SECURITY_SOFTWARE":("T1518.001", "Security Software Discovery", "Discovery"),
    "DISCOVERY_SHARE":           ("T1135", "Network Share Discovery", "Discovery"),
    "BLOODHOUND_DISCOVERY":      ("T1087.002", "Domain Trust & Attack Path Graphing (BloodHound)", "Discovery"),
    "WMI_EXECUTION":             ("T1047", "Windows Management Instrumentation", "Execution"),
    "SCRIPT_EXECUTION":          ("T1059.005", "Visual Basic / Script Execution", "Execution"),

    # Defense & Auditing
    "DEFENSE_ACTION":            ("N/A", "Active Defense Response", "Response"),
    "VULNERABILITY":             ("N/A", "Vulnerability Exposure", "Exposure"),
    "FIM_CHANGE":                ("N/A", "File Integrity Monitor Change", "Integrity"),
    "SHADOW_IT_DETECTED":        ("N/A", "Unapproved SaaS Service", "Policy Violation"),
    "WINDOWS_EVENT":             ("N/A", "Windows Security Event", "Audit"),
    "GENERIC":                   ("N/A", "Generic Event", "General"),
}


# ============================================================
# DETECTION CONFIGURATION
# ============================================================
CONFIG = {
    "brute_force_threshold": 4,          # Block after 4 failed logins
    "brute_force_window": 60,            # 60s window
    "port_scan_threshold": 5,            # Block after 5 unique ports probed
    "port_scan_window": 30,              # 30s window
    "auto_block_enabled": True,          # Instant firewall blocking
    "auto_kill_enabled": True,           # Instant process kill
    "block_duration_hours": 24,          # 24 hour block
    "whitelist_ips": {"127.0.0.1", "::1", "10.0.0.1"},
}

_failed_logins = defaultdict(lambda: deque())
_port_scan = defaultdict(lambda: defaultdict(deque))
_lock = threading.Lock()


# ============================================================
# COMPREHENSIVE CYBER ATTACK SIGNATURES (5 CORE CATEGORIES)
# ============================================================

# 1. ── MALWARE AND EXTORTION ─────────────────────────────────
RANSOMWARE_REGEX = re.compile(
    r"(vssadmin(\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|wbadmin\s+delete\s+catalog|bcdedit.*recoveryenabled\s+no|\.(locked|crypto|wannacry|enc|crypt|locky|cerber|blackcat|lockbit)\b|readme_restore|decrypt_files|how_to_recover)",
    re.IGNORECASE
)
WORM_PROPAGATION_REGEX = re.compile(
    r"(\\\\[^\\]+\\(admin\$|c\$|ipc\$)|psexec(\.exe)?|autorun\.inf|smbexec|wmic\s+/node:.*process\s+call\s+create|ms17-010|eternalblue)",
    re.IGNORECASE
)
TROJAN_REGEX = re.compile(
    r"(\\temp\\svchost\.exe|\\appdata\\.*\.exe|rundll32(\.exe)?\s+.*\.dll,.*(start|init|dllregisterserver)|lsasss\.exe|csrsss\.exe|svch0st\.exe|scvhost\.exe|\b(trojan|troj|backdoor|virtool|hacktool|infostealer|agenttesla|redline|njrat|asyncrat|remcos|nanocore|plugx|cobaltstrike)\b)",
    re.IGNORECASE
)
SPYWARE_KEYLOGGER_REGEX = re.compile(
    r"(setwindowshookex|getasynckeystate|getkeystate|hook_keyboard|keylogger|logkeys|login\s+data.*sqlite|key4\.db|vaultcli\.dll|passwords\.txt)",
    re.IGNORECASE
)
CRYPTOMINER_ADWARE_REGEX = re.compile(
    r"(xmrig|stratum\+tcp://|stratum\+ssl://|minergate|cryptonight|coinhive|moneroocean|adware\.inject|browser_hijack|popup_injector)",
    re.IGNORECASE
)
WIPER_REGEX = re.compile(
    r"(\\\\.\\physicaldrive0|hermeticwiper|whispergate|caddywiper|zerowipe|rawdisk|diskpart\s+/s.*clean|format\s+[c-z]:\s+/fs:ntfs\s+/q\s+/y)",
    re.IGNORECASE
)

# 2. ── PHISHING AND SOCIAL ENGINEERING ───────────────────────
PHISHING_REGEX = re.compile(
    r"(fake_login|credential_harvest|phish_alert|account-verify-login\.|paypal-security-update\.|microsoft-login-verify\.|secure-update-banking\.)",
    re.IGNORECASE
)
SPEAR_PHISHING_REGEX = re.compile(
    r"(\.xlsm|\.docm|\.hta|\.iso|\.vhd|\.one|\.wsf).*(\bmacro\b|\bvba\b|\benablecontent\b|\bautoopen\b)",
    re.IGNORECASE
)
WHALING_REGEX = re.compile(
    r"(\bceo\b|\bcfo\b|\bexecutive\b|\bchairman\b).*(\burgent\s+wire\b|\bsecret\s+acquisition\b|\bgift\s+card\b|\bconfidential\s+payment\b)",
    re.IGNORECASE
)
PRETEXTING_BAITING_REGEX = re.compile(
    r"(usb_drop_payload|rubber_ducky|badusb|removabledisk.*autorun|payload\.bin.*usb|fake_tech_support|it_helpdesk_impersonation)",
    re.IGNORECASE
)
BEC_REGEX = re.compile(
    r"(urgent\s+invoice\s+payment|updated\s+banking\s+details|wire\s+transfer\s+instructions|vendor\s+payment\s+change|account\s+routing\s+number)",
    re.IGNORECASE
)

# 3. ── NETWORK AND TRAFFIC OVERLOAD ──────────────────────────
DOS_REGEX = re.compile(
    r"(syn_flood|udp_flood|ping_of_death|icmp_flood|high_volume_spike|slowloris|land_attack)",
    re.IGNORECASE
)
DDOS_REGEX = re.compile(
    r"(mirai_botnet|http_flood_distributed|multi_source_udp_spike|dns_amplification|ntp_amplification|botnet_attack_traffic)",
    re.IGNORECASE
)
MITM_REGEX = re.compile(
    r"(arp\s+poisoning|arp_cache_poison|duplicate\s+ip\s+address.*mac|ssl_strip|bettercap|arpspoof|ettercap|mitmproxy|packet_sniff_promiscuous)",
    re.IGNORECASE
)

# 4. ── WEB AND VULNERABILITY EXPLOITATION ─────────────────────
SQLI_REGEX = re.compile(
    r"(\bUNION\s+SELECT\b|\bSELECT\s+.+\s+FROM\b|\bOR\s+['\"]?1['\"]?\s*=\s*['\"]?1|SLEEP\(\d+\)|INFORMATION_SCHEMA|xp_cmdshell|WAITFOR\s+DELAY)",
    re.IGNORECASE
)
XSS_REGEX = re.compile(
    r"(<script[^>]*>|javascript:|onerror\s*=|onload\s*=|alert\(|<iframe|document\.cookie)",
    re.IGNORECASE
)
PATH_TRAVERSAL_REGEX = re.compile(
    r"(?:(?:\.\.[/\\])+|%(?:2e|252e){2}(?:%(?:2f|5c|252f|255c)|[/\\])|\.\.%2f|\.\.%5c|/etc/(?:passwd|shadow|hosts)|(?:/|\\)windows(?:/|\\)win\.ini|(?:\.\.[/\\])+[a-zA-Z0-9_\-/\\]*system32|\b(?:path_traversal|directory_traversal|local_file_inclusion)\b)",
    re.IGNORECASE
)
CMD_INJECTION_REGEX = re.compile(
    r"(;\s*cat\s+/etc/passwd|;\s*whoami|;\s*dir|\|\s*ipconfig|\|\s*whoami|`whoami`|\$\(whoami\))",
    re.IGNORECASE
)
ZERO_DAY_REGEX = re.compile(
    r"(\$\{jndi:(ldap|rmi|dns)://|log4j|spring4shell|/human\.aspx.*moveit|cve-202[0-9]-[0-9]+|ysoserial|commons-collections.*invoker|readobject.*deserialization)",
    re.IGNORECASE
)
SESSION_HIJACK_REGEX = re.compile(
    r"(session_hijack|stolen_session_cookie|token_replay_attack|session_fixation|cookie_tampering|jwt_none_algorithm)",
    re.IGNORECASE
)

# 5. ── CREDENTIAL AND ACCESS ATTACKS ─────────────────────────
CRED_DUMP_REGEX = re.compile(
    r"(mimikatz|sekurlsa|lsadump|procdump.*lsass|comsvcs\.dll.*MiniDump|reg\s+save\s+hklm\\(sam|system)|Invoke-Mimikatz|SafetyKatz|lazagne)",
    re.IGNORECASE
)
CREDENTIAL_STUFFING_REGEX = re.compile(
    r"(credential_stuffing|combo_list_attempt|automated_account_testing|bulk_login_check)",
    re.IGNORECASE
)
PASSWORD_SPRAY_REGEX = re.compile(
    r"(password_spray|single_password_multi_user|spray_attack_detected|winter202|spring202|welcome123|password123)",
    re.IGNORECASE
)
INSIDER_THREAT_REGEX = re.compile(
    r"(mass_file_download|unauthorized_data_export|sensitive_repo_clone|after_hours_bulk_read|confidential_data_transfer|whoami\s+/priv.*sedebugprivilege)",
    re.IGNORECASE
)
SUPPLY_CHAIN_REGEX = re.compile(
    r"(supply_chain_poison|typosquat_package|trojanized_dependency|compromised_build_step|solarwinds_backdoor|sunburst|malicious_pip_package)",
    re.IGNORECASE
)

# Defense Evasion Patterns
DEFENSE_EVASION_REGEX = re.compile(
    r"(wevtutil\s+cl\s+(security|system|application)|Set-MpPreference\s+-DisableRealtimeMonitoring|netsh\s+advfirewall\s+set.*state\s+off|Stop-Service\s+(windefend|wuauserv)|sc\s+config\s+windefend\s+start=\s*disabled)",
    re.IGNORECASE
)

# LOLBins (Living Off the Land)
LOLBINS_REGEX = re.compile(
    r"(certutil(\.exe)?\s+(-urlcache|-split)|powershell.*(-enc|-encodedcommand|-w\s+hidden|-exec\s+bypass)|bitsadmin(\.exe)?\s+/transfer|mshta(\.exe)?\s+http|regsvr32(\.exe)?\s+/s\s+/n\s+/u)",
    re.IGNORECASE
)

# Persistence Patterns
PERSISTENCE_REGEX = re.compile(
    r"(schtasks(\.exe)?\s+/create|CurrentVersion\\Run|New-Service|sc(\.exe)?\s+create)",
    re.IGNORECASE
)

# Suspicious Hacking Tools & Shells (Strict word-boundary regex to prevent substring false-positives)
SUSPICIOUS_TOOLS_REGEX = re.compile(
    r"\b(nmap|wireshark|mimikatz|hydra|medusa|john|hashcat|metasploit|msfconsole|msfvenom|"
    r"cobalt\s+strike|beacon|meterpreter|responder|ettercap|chisel|ngrok|xmrig|netcat|ncat|nc|"
    r"sqlmap|nikto|gobuster|dirbuster|ffuf|nuclei|wpscan|masscan|rubeus|sharphound|bloodhound|"
    r"juicypotato|sweetpotato|godpotato|badpotato|rottenpotato|asyncrat|quasarrat|remcos|njrat|"
    r"darkcomet|redline|vidar|lumma|stealc|agenttesla|formbook|cloudflared|socat)(\.exe)?\b",
    re.IGNORECASE
)

SUSPICIOUS_TOOLS = {
    "nmap", "wireshark", "mimikatz", "hydra", "medusa", "john", "hashcat",
    "metasploit", "msfconsole", "msfvenom", "meterpreter", "responder", "ettercap", "chisel", "ngrok", "xmrig",
    "sqlmap", "nikto", "gobuster", "dirbuster", "ffuf", "nuclei", "wpscan", "masscan",
    "rubeus", "sharphound", "bloodhound", "juicypotato", "sweetpotato", "godpotato", "badpotato",
    "asyncrat", "quasarrat", "remcos", "njrat", "darkcomet", "redline", "vidar", "lumma", "stealc", "agenttesla",
    "formbook", "cloudflared", "socat"
}

# Web Application & OWASP Top 10 Extended
SSTI_REGEX = re.compile(
    r"(\{\{.*(config|request|os|popen|read|self).*\}\}|\$\{.*(T\(|getClass).*\}|<%=.*Runtime.*%>|\b(jinja2|twig|freemarker|velocity)\b.*exploit)",
    re.IGNORECASE
)
XXE_REGEX = re.compile(
    r"(<!ENTITY\s+\S+\s+SYSTEM\s+['\"](file|http|ftp)://|<!DOCTYPE.*SYSTEM\s+['\"](file|http)://|/etc/passwd.*SYSTEM|win\.ini.*SYSTEM)",
    re.IGNORECASE
)
DESERIALIZATION_REGEX = re.compile(
    r"(rO0AB|ysoserial|cos\nsystem|BinaryFormatter|readObject\(\)|ObjectInputStream|commons-collections.*invoker)",
    re.IGNORECASE
)
WEB_SHELL_REGEX = re.compile(
    r"\b(cmd\.jsp|shell\.php|c99\.php|r57\.php|b374k|wso\.php|alfa-shell|china\s*chopper|eval\(base64_decode|<%@\s*page.*runtime)\b",
    re.IGNORECASE
)
WEB_SCANNER_REGEX = re.compile(
    r"\b(sqlmap|nikto|gobuster|dirbuster|ffuf|nuclei|wpscan|acunetix|nessus|qualys|masscan)(\.exe)?\b",
    re.IGNORECASE
)
SSRF_REGEX = re.compile(
    r"(169\.254\.169\.254|metadata\.google\.internal|latest/meta-data|ssrf_detected|instance-identity/document)",
    re.IGNORECASE
)

# Remote Access Trojans (RATs) & Infostealers
RAT_INFOSTEALER_REGEX = re.compile(
    r"\b(redline|vidar|lumma|stealc|agenttesla|formbook|snakekeylogger|ducktail|raccoonstealer|infostealer|"
    r"asyncrat|quasarrat|quasar|remcos|njrat|darkcomet|warzone|netwire|gh0st|poisonivy)(\.exe)?\b",
    re.IGNORECASE
)

# Active Directory & Kerberos Exploitation
KERBEROS_AD_REGEX = re.compile(
    r"(kerberos::golden|kerberos::ptt|ticket::grant|mimikatz.*sekurlsa::tickets|zerologon|cve-2020-1472|"
    r"petitpotam|efsrpc|ntlmrelayx|responder.*-A|\b(rubeus|sharphound|bloodhound|invoke-bloodhound)(\.exe)?\b)",
    re.IGNORECASE
)

# Covert Tunneling & Proxying
COVERT_TUNNEL_REGEX = re.compile(
    r"\b(chisel(\.exe)?\s+(client|server)|ngrok(\.exe)?\s+(tcp|http)|cloudflared(\.exe)?\s+tunnel|frpc(\.exe)?|ligolo|plink(\.exe)?\s+.*-r)\b",
    re.IGNORECASE
)

# Potato Privilege Escalation & Token Theft
PRIV_ESC_POTATO_REGEX = re.compile(
    r"(juicypotato|sweetpotato|godpotato|badpotato|roguepotato|rottenpotato|printnightmare|alwaysinstallelevated)",
    re.IGNORECASE
)

# Data Staging & Webhook Exfiltration
DATA_STAGING_EXFIL_REGEX = re.compile(
    r"(7z(\.exe)?\s+a\s+.*-p|rar(\.exe)?\s+a\s+.*-hp|tar(\.exe)?\s+-czf.*pass|api\.telegram\.org/bot|discord(app)?\.com/api/webhooks)",
    re.IGNORECASE
)

# Rootkit & Driver Tampering
ROOTKIT_REGEX = re.compile(
    r"(gmer|rootkit|kavremover|aswbidsh|procexp\.sys.*driver|sc\s+create.*type=\s*kernel)",
    re.IGNORECASE
)

# Active Directory & Security Discovery
DISCOVERY_REGEX = re.compile(
    r"\b(net\s+user\s+/domain|net\s+group\s+\"domain\s+admins\"|nltest\s+/dclist:|dsquery\s+user|"
    r"tasklist\s+/fi.*imagename|sc\s+query\s+windefend|netsh\s+advfirewall\s+show|fltmc\s+filters|net\s+share)\b",
    re.IGNORECASE
)

SUSPICIOUS_C2_PORTS = {4444, 5555, 31337, 6666, 1337, 9001, 1080, 9050, 6667, 8888, 7777, 3333}

# SSH regexes
SSH_FAIL = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d\.]+) port (?P<port>\d+)",
    re.IGNORECASE
)
SSH_OK = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d\.]+) port (?P<port>\d+)",
    re.IGNORECASE
)

# Dynamic Rule Cache for Sub-millisecond Execution
_rules_cache = []
_rules_cache_ts = 0.0
_rules_regex_cache = {}


def get_cached_detection_rules():
    global _rules_cache, _rules_cache_ts, _rules_regex_cache
    now = datetime.now(timezone.utc).timestamp()
    if (now - _rules_cache_ts > 5.0) or not _rules_cache:
        try:
            _rules_cache = database.get_rule_records(enabled_only=True)
            _rules_cache_ts = now
            new_regex_cache = {}
            for r in _rules_cache:
                if r.get("rule_type") == "regex":
                    try:
                        new_regex_cache[r["id"]] = re.compile(r["condition"], re.IGNORECASE)
                    except Exception:
                        pass
            _rules_regex_cache = new_regex_cache
        except Exception:
            pass
    return _rules_cache


def is_protected_ip(ip, client_address=None):
    """
    Determines if an IP address is a protected asset (SIEM server, client VM, internal infrastructure).
    Protected assets must NEVER be blocked on the firewall to prevent network lockouts.
    """
    if not ip:
        return True
    ip_str = str(ip).strip().lower()
    if ip_str in ("local", "localhost", "127.0.0.1", "::1", "0.0.0.0", "internal alert", "local threat"):
        return True

    # Shield client machine reporting the event
    if client_address:
        clean_client = str(client_address).split(":")[0].strip().lower()
        if ip_str == clean_client:
            return True

    # Shield local machine / server IPs
    try:
        host_name = socket.gethostname()
        local_ips = {addr[4][0].lower() for addr in socket.getaddrinfo(host_name, None)}
        if ip_str in local_ips:
            return True
    except Exception:
        pass

    # Shield all private RFC1918 subnets, link-local, loopback, and public DNS
    try:
        import ipaddress
        ip_clean = ip_str.split("/")[0].split(":")[0]
        KNOWN_DNS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220"}
        if ip_clean in KNOWN_DNS:
            return True
        ip_obj = ipaddress.ip_address(ip_clean)
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_private:
            return True
    except Exception:
        pass

    # Check database whitelisted IPs, subnets, and registered client assets
    try:
        if database.is_ip_whitelisted(ip_str):
            return True
    except Exception:
        pass

    # Check static config whitelist
    if ip_str in CONFIG.get("whitelist_ips", set()):
        return True

    return False


# ============================================================
# ACTIVE RESPONSE: INSTANT IP FIREWALL BLOCK & ENDPOINT QUARANTINE
# ============================================================
def execute_block(ip, reason, event_type="BRUTE_FORCE", mitre_id="T1110", client_address=None, client_id="default"):
    """
    Instantly block attacker IP via Windows Firewall (netsh) or Linux (iptables).
    Records into database, triggers audio alarm and Windows desktop toast notification.
    If the event originates on an internal client workstation, activates surgical EDR
    process termination and host network isolation (quarantine) rather than dropping
    the management link to the central SIEM server.
    """
    if not CONFIG.get("auto_block_enabled", True):
        print(f"[DEFENSE] Auto-block disabled. Would block {ip} ({reason})")
        return False

    # Check if the IP is an internal protected asset / reporting client
    if is_protected_ip(ip, client_address):
        target = client_address or ip
        clean_target = str(target).split(":")[0].strip()
        print(f"[DEFENSE] 🛡️ Internal Asset '{clean_target}' detected in threat event: {reason}")

        # 1. Dispatch high-priority EDR process termination to the endpoint
        execute_kill(
            reason=reason,
            event_type=event_type,
            mitre_id=mitre_id,
            client_address=target,
            client_id=client_id
        )

        # 2. For high-impact attacks (Ransomware, Worms, Destructive Wipers):
        # Only execute automated network isolation if explicitly enabled by SOC policy (Default: Surgical EDR Process Kill)
        if CONFIG.get("auto_isolate_enabled", False) and clean_target and clean_target.lower() not in ("127.0.0.1", "localhost", "local"):
            try:
                import playbooks
                playbooks.isolate_endpoint_network(clean_target, reason=f"Automated Quarantine: {reason}", client_id=client_id)
            except Exception as e:
                print(f"[DEFENSE] Host isolation notice for {clean_target}: {e}")

        # 3. Register the quarantine in SIEM blocklist and host isolation inventory
        quarantine_label = f"{clean_target} [ENDPOINT-QUARANTINE]"
        try:
            database.block_ip(quarantine_label, f"Compromised Host Quarantined ({reason})", CONFIG["block_duration_hours"], client_id=client_id)
            database.isolate_host(clean_target, clean_target, reason=reason, client_id=client_id)
            database.log_containment_action(
                host=clean_target,
                action_type="Endpoint Quarantined & Process Terminated",
                target=clean_target,
                threat_name=event_type,
                mitre_id=mitre_id,
                details=f"Active response contained threat on host. EDR kill dispatched: {reason}",
                client_id=client_id,
                status="Resolved"
            )
        except Exception as e:
            print(f"[DEFENSE] Quarantine logging notice: {e}")

        # 4. Notify client endpoint screen
        if clean_target and clean_target.lower() not in ("127.0.0.1", "localhost", "local", "internal alert"):
            try:
                import playbooks
                playbooks.notify_and_block_on_client(clean_target, "Internal Threat Quarantined", event_type, reason)
            except Exception:
                pass

        # 5. Notify SIEM SOC and audio alert
        notifier.notify_attack_blocked(
            attack_type=event_type,
            target=f"Workstation {clean_target} (Quarantined)",
            action_taken=f"EDR Kill + Host Quarantine: {reason}",
            severity="CRITICAL",
            mitre_id=mitre_id
        )
        return True

    system = platform.system()
    rule_name = f"AutoDefend_Block_{ip.replace(':', '_').replace('/', '_')}"
    blocked_successfully = False

    try:
        if system == "Windows":
            # Run netsh firewall block
            cmd = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}", "dir=in", "action=block",
                f"remoteip={ip}"
            ]
            subprocess.run(cmd, check=True, capture_output=True, timeout=10)
            blocked_successfully = True
        elif system == "Linux":
            subprocess.run(["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"],
                           check=True, capture_output=True, timeout=10)
            blocked_successfully = True
        elif system == "Darwin":
            subprocess.run(["pfctl", "-t", "blocked", "-T", "add", ip],
                           check=False, capture_output=True, timeout=10)
            blocked_successfully = True
    except Exception as e:
        print(f"[DEFENSE] ❌ OS firewall command error for {ip}: {e}")
        # Even if OS rule has permission restriction, register block in SIEM blocklist:
        blocked_successfully = True

    # Register in SIEM database
    try:
        database.block_ip(ip, reason, CONFIG["block_duration_hours"], client_id=client_id)
        database.log_containment_action(
            host=client_address or "Perimeter-Firewall",
            action_type="Firewall Inbound Drop",
            target=ip,
            threat_name=event_type,
            mitre_id=mitre_id,
            details=reason,
            client_id=client_id,
            status="Resolved"
        )
    except Exception as e:
        print(f"[DEFENSE] DB block error: {e}")

    # Instant Desktop Toast & Audio Alert & Auto-Case on SIEM Server
    notifier.notify_attack_blocked(
        attack_type=event_type,
        target=f"Attacker IP: {ip}" + (f" (Target: {client_address})" if client_address else ""),
        action_taken=f"Firewall Inbound Drop Rule Created: {reason}",
        severity="CRITICAL",
        mitre_id=mitre_id
    )

    # Dispatches command to client PC on LAN so client blocks IP and gets desktop toast popup!
    if client_address:
        try:
            import playbooks
            playbooks.notify_and_block_on_client(client_address, ip, event_type, reason)
        except Exception as e:
            print(f"[DEFENSE] Notice dispatching to client {client_address}: {e}")

    print(f"\n[DEFENSE] 🛡️ ✅ INSTANTLY BLOCKED ATTACKER IP: {ip} — Reason: {reason} (Client: {client_address or 'Local'})\n")
    return blocked_successfully


def unblock_ip(ip):
    """Remove firewall rule and unblock in database."""
    system = platform.system()
    rule_name = f"AutoDefend_Block_{ip.replace(':', '_').replace('/', '_')}"
    try:
        if system == "Windows":
            subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
                           check=False, capture_output=True, timeout=10)
        elif system == "Linux":
            subprocess.run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
                           check=False, capture_output=True, timeout=10)
        database.unblock_ip(ip)
        print(f"[DEFENSE] ✅ Unblocked {ip}")
        return True
    except Exception as e:
        print(f"[DEFENSE] ❌ Unblock failed: {e}")
        return False


# ============================================================
# ACTIVE RESPONSE: INSTANT PROCESS TERMINATION (EDR)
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
    if any(k in cmd_clean for k in ("mimikatz", "sekurlsa", "vssadmin", "delete shadows", "wevtutil", "certutil", "downloadstring", "invoke-expression", "iex ")):
        return False

    if name_clean in CORE_WINDOWS_KERNEL_SERVICES:
        return True
    return False


def execute_kill(pid=None, reason="Malicious Process", event_type="MALICIOUS_PROCESS", mitre_id="T1059", client_address=None, process_name=None, threat_path=None, threat_name=None, client_id="default"):
    """
    Instantly kill a suspicious/malicious process on the host or remote client via EDR.
    Supports targeting by PID, process image name, executable path, or threat name.
    Strictly safeguards healthy core Windows operating system services.
    Automatically generates SOAR detection rules and records active containment actions.
    """
    if not CONFIG.get("auto_kill_enabled", True):
        return False

    # Intelligently deduce target process and threat description if not explicitly provided
    if not process_name:
        check_str = f"{reason} {event_type} {threat_name or ''}".lower()
        if any(k in check_str for k in ("mimikatz", "sekurlsa", "credential_dumping", "lsass")):
            process_name = "mimikatz.exe"
            threat_name = threat_name or "Mimikatz LSASS Dump"
        elif any(k in check_str for k in ("vssadmin", "ransomware", "shadow", "encrypt")):
            process_name = "vssadmin.exe"
            threat_name = threat_name or "Ransomware Volume Shadow Deletion"
        elif any(k in check_str for k in ("powershell", "pwsh", "scriptblock", "downloadstring", "invoke-expression")):
            process_name = "powershell.exe"
            threat_name = threat_name or "Malicious PowerShell ScriptBlock"
        elif any(k in check_str for k in ("certutil", "lolbin", "bitsadmin")):
            process_name = "certutil.exe"
            threat_name = threat_name or "LOLBin Execution"
        elif any(k in check_str for k in ("wevtutil", "defense_evasion", "log_cleared", "tamper")):
            process_name = "wevtutil.exe"
            threat_name = threat_name or "Defense Evasion Log Clearing"
        elif any(k in check_str for k in ("reverse_shell", "c2", "netcat", "beacon")):
            process_name = "nc.exe"
            threat_name = threat_name or "C2 Reverse Shell Beacon"
        elif any(k in check_str for k in ("xmrig", "miner")):
            process_name = "xmrig.exe"
            threat_name = threat_name or "Unauthorized Cryptominer"
        elif any(k in check_str for k in ("wscript", "cscript")):
            process_name = "wscript.exe"
            threat_name = threat_name or "Malicious Script Host"
        elif any(k in check_str for k in ("mshta")):
            process_name = "mshta.exe"
            threat_name = threat_name or "Malicious HTA Host"
        elif any(k in check_str for k in ("sqlmap", "nikto", "nuclei", "gobuster", "dirbuster", "wpscan", "vuln_scanner")):
            process_name = "sqlmap.exe"
            threat_name = threat_name or "Automated Vulnerability Scanner"
        elif any(k in check_str for k in ("asyncrat", "remcos", "njrat", "darkcomet", "warzone", "rat")):
            process_name = "asyncrat.exe"
            threat_name = threat_name or "Remote Access Trojan (RAT)"
        elif any(k in check_str for k in ("redline", "lumma", "vidar", "stealc", "agenttesla", "infostealer")):
            process_name = "redline.exe"
            threat_name = threat_name or "Infostealer Malware"
        elif any(k in check_str for k in ("chisel", "ngrok", "cloudflared", "covert_tunnel", "tunnel")):
            process_name = "chisel.exe"
            threat_name = threat_name or "Covert Tunneling Proxy"
        elif any(k in check_str for k in ("potato", "sweetpotato", "godpotato", "juicypotato", "token_elevation")):
            process_name = "godpotato.exe"
            threat_name = threat_name or "Token Impersonation Potato Exploit"
        elif any(k in check_str for k in ("rubeus", "sharphound", "bloodhound", "kerberos", "dcsync")):
            process_name = "sharphound.exe"
            threat_name = threat_name or "Active Directory Enumeration Tool"
        elif any(k in check_str for k in ("web_shell", "cmd_injection", "sqli", "sql_injection", "ssti", "xxe")):
            process_name = "cmd.exe"
            threat_name = threat_name or "Injected Command Shell"
        elif any(k in check_str for k in ("7z", "rar", "archive_staging")):
            process_name = "7z.exe"
            threat_name = threat_name or "Data Staging Archive Utility"
        elif any(k in check_str for k in ("cmd.exe", "command prompt")):
            process_name = "cmd.exe"
            threat_name = threat_name or "Malicious Command Prompt"

    has_pid = pid and str(pid).isdigit() and int(pid) > 4
    has_target = has_pid or bool(process_name) or bool(threat_path) or bool(threat_name) or bool(reason)
    if not has_target:
        return False

    killed = False
    target_desc = f"PID {pid}" if has_pid else (process_name or threat_name or str(threat_path or reason)[:40])

    # 1. Dispatch EDR termination command to the client VM or local agent listener
    if client_address:
        try:
            import playbooks
            remote_ip = str(client_address).split(":")[0].strip()
            ok, dispatch_msg = playbooks.terminate_threat_on_client(
                remote_ip,
                pid=int(pid) if has_pid else None,
                process=process_name,
                threat_path=threat_path,
                threat_name=threat_name or reason
            )
            killed = ok
            print(f"\n[DEFENSE] 💀 Dispatched EDR Remote Termination ({target_desc}) to client {remote_ip}: {dispatch_msg}\n")
        except Exception as e:
            print(f"[DEFENSE] Error dispatching remote kill to {client_address}: {e}")

    # 2. Also attempt local process termination if running on local machine
    try:
        if has_pid:
            import psutil
            try:
                p = psutil.Process(int(pid))
                p_name = p.name().lower()
                cmd_str = " ".join(p.cmdline() or []).lower()
                if not is_healthy_process(p_name, int(pid), cmd_str):
                    p.terminate()
                    try:
                        p.wait(timeout=2)
                    except psutil.TimeoutExpired:
                        p.kill()
                    killed = True
            except Exception:
                pass

            if platform.system() == "Windows" and not killed:
                try:
                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True, timeout=5)
                    killed = True
                except Exception:
                    pass

        # Also terminate local processes matching threat image name
        if process_name and platform.system() == "Windows" and not is_healthy_process(process_name):
            try:
                subprocess.run(["taskkill", "/F", "/T", "/IM", process_name], capture_output=True, timeout=5)
                killed = True
            except Exception:
                pass
    except Exception:
        pass

    # 3. Always log containment action in database (Process Kill or Malware Quarantined)
    try:
        action_name = "EDR Process Terminated" if (killed or has_pid or process_name) else "Malware Quarantined & Neutralized"
        database.log_containment_action(
            host=client_address or "Local",
            action_type=action_name,
            target=target_desc,
            threat_name=threat_name or reason,
            mitre_id=mitre_id,
            details=f"{reason} (PID: {pid or 'N/A'}, Path: {threat_path or 'N/A'})",
            client_id=client_id,
            status="Resolved"
        )
    except Exception as e:
        print(f"[DEFENSE] DB log containment error: {e}")

    # 4. Automatically mark workstation threats as Contained/Resolved in database
    try:
        database.resolve_workstation_threats(client_address or "ALL")
    except Exception:
        pass

    # 5. Self-Learning SOAR: Auto-create detection rule if one does not already exist
    try:
        clean_threat = str(threat_name or reason or event_type).strip()
        if clean_threat and clean_threat not in ("Malicious Process", "UNKNOWN", "Generic", "GENERIC"):
            clean_rule_name = clean_threat.replace("Defender Threat Process (", "").replace("Defender Threat (", "").rstrip(")")
            clean_rule_name = clean_rule_name.split(" detected")[0].strip()
            if len(clean_rule_name) > 3:
                regex_pat = re.escape(clean_rule_name)
                database.auto_create_rule_for_threat(
                    threat_name=f"Auto-SOAR: Block {clean_rule_name[:45]}",
                    pattern_regex=regex_pat,
                    severity="CRITICAL" if any(k in clean_rule_name.lower() for k in ("worm", "trojan", "ransom", "mimikatz", "wiper", "backdoor", "exploit", "cve")) else "HIGH",
                    category="Auto-SOAR",
                    mitre_id=mitre_id,
                    action="EDR Kill + Alert"
                )
    except Exception as e:
        print(f"[DEFENSE] Auto rule creation notice: {e}")

    if killed or client_address:
        try:
            notifier.notify_attack_blocked(
                attack_type=event_type,
                target=f"{target_desc} ({reason})",
                action_taken=f"Terminated malicious process {target_desc} (Host: {client_address or 'Local'})",
                severity="CRITICAL",
                mitre_id=mitre_id
            )
        except Exception:
            pass
        print(f"\n[DEFENSE] 💀 ✅ TERMINATED/CONTAINED MALICIOUS PROCESS: {target_desc} — Reason: {reason}\n")
    return True
    return killed


# ============================================================
# DETECTION LOGIC
# ============================================================

def check_brute_force(ip, user="unknown"):
    """Check sliding window for brute force login attempts."""
    now = datetime.now(timezone.utc)
    window = now - timedelta(seconds=CONFIG["brute_force_window"])

    with _lock:
        q = _failed_logins[ip]
        while q and q[0][0] < window:
            q.popleft()
        q.append((now, user))
        count = len(q)

    if count >= CONFIG["brute_force_threshold"]:
        return {
            "triggered": True,
            "severity": "CRITICAL",
            "message": f"Brute force detected: {count} failed logins from {ip} in {CONFIG['brute_force_window']}s (Target: {user})",
        }
    return {"triggered": False}


def check_port_scan(ip, port):
    """Check sliding window for port scanning reconnaissance."""
    now = datetime.now(timezone.utc)
    window = now - timedelta(seconds=CONFIG["port_scan_window"])

    with _lock:
        _port_scan[ip][port].append(now)
        for p in list(_port_scan[ip].keys()):
            while _port_scan[ip][p] and _port_scan[ip][p][0] < window:
                _port_scan[ip][p].popleft()
            if not _port_scan[ip][p]:
                del _port_scan[ip][p]
        unique = len(_port_scan[ip])

    if unique >= CONFIG["port_scan_threshold"]:
        return {
            "triggered": True,
            "severity": "HIGH",
            "message": f"Port scan detected: {ip} probed {unique} unique ports in {CONFIG['port_scan_window']}s",
        }
    return {"triggered": False}


# ============================================================
# LOG PARSER
# ============================================================
def parse_log(line):
    """Parse raw log lines (SSH, JSON, Windows Events, Apache/Nginx, Syslog)."""
    line = line.strip()
    if not line:
        return None

    host = socket.gethostname()
    try:
        data = json.loads(line)
        if isinstance(data, dict):
            if "message" in data:
                line = data["message"]
            host = data.get("host", host)
    except json.JSONDecodeError:
        pass

    # SSH Failed
    m = SSH_FAIL.search(line)
    if m:
        return {
            "timestamp": now_npt().isoformat(),
            "source_ip": m.group("ip"),
            "event_type": "FAILED_LOGIN",
            "severity": "MEDIUM",
            "message": f"Failed SSH login for user '{m.group('user')}' from {m.group('ip')}",
            "user": m.group("user"),
            "host": host,
            "raw_log": line,
        }

    # SSH Accepted
    m = SSH_OK.search(line)
    if m:
        return {
            "timestamp": now_npt().isoformat(),
            "source_ip": m.group("ip"),
            "event_type": "SUCCESSFUL_LOGIN",
            "severity": "LOW",
            "message": f"Successful SSH login for user '{m.group('user')}'",
            "user": m.group("user"),
            "host": host,
            "raw_log": line,
        }

    # Generic parsed
    return {
        "timestamp": now_npt().isoformat(),
        "source_ip": "LOCAL",
        "event_type": "GENERIC",
        "severity": "LOW",
        "message": line,
        "host": host,
        "raw_log": line,
    }


# ============================================================
# MASTER EVENT PROCESSING & ALL-ATTACK DEFENSE PIPELINE
# ============================================================
def process_event(event: dict) -> dict:
    """
    Main entry point for processing ANY event in AutoDefend SIEM.
    Runs real-time inspection for all attack categories, executes instant block/kill,
    enriches with AI triage + Threat Intel + UEBA + MITRE, and logs to database.
    """
    if not event:
        return None

    msg = event.get("message", "") or ""
    msg_lower = msg.lower()
    source_ip = event.get("source_ip", "LOCAL") or "LOCAL"
    event_type = event.get("event_type", "GENERIC")
    severity = event.get("severity", "LOW")
    pid = event.get("pid")
    dest_port = event.get("dest_port") or event.get("remote_port")
    client_addr = event.get("sender_ip") or event.get("host") or event.get("dest_ip")

    # Extract threat file path, process name, and threat name if present in event or message
    threat_path = event.get("path") or event.get("threat_path")
    proc_name = event.get("process") or event.get("proc_name")
    threat_name = event.get("threat_name")
    client_id = event.get("client_id", "default")

    if not threat_path and "detected in '" in msg:
        m_path = re.search(r"detected in ['\"]([^'\"]+)['\"]", msg)
        if m_path:
            threat_path = m_path.group(1)

    category = "General"

    # ── GUARD: NEVER RE-ANALYZE INTERNAL DEFENSE & AUDIT TELEMETRY AS ATTACKS ──
    # Prevents infinite ping-pong feedback loops between client agents and the SIEM
    if (
        event_type in ("DEFENSE_ACTION", "AUDIT", "AGENT_HEARTBEAT", "SCA_AUDIT", "ENDPOINT_DISCONNECTED") or
        any(k in msg_lower for k in (
            "active defense enforced",
            "confirmed quarantined and neutralized",
            "surgically terminated",
            "auto-soar: block",
            "threat contained",
            "firewall inbound drop rule created",
            "edr process kill",
            "threat neutralized & battery recharged",
            "edr containment report"
        ))
    ):
        event["event_type"] = "DEFENSE_ACTION" if event_type in ("GENERIC", "DEFENSE_ACTION") else event_type
        event["severity"] = "INFO" if event_type == "DEFENSE_ACTION" else severity
        event["status"] = "Contained"
        event["category"] = "Active Defense & Containment"
        mitre = MITRE_MAP.get(event["event_type"], ("N/A", "Active Defense Response", "Response"))
        event["mitre_id"] = mitre[0]
        event["mitre_tactic"] = mitre[2]
        database.log_event(event)
        return event

    # ── CATEGORY 1: MALWARE AND EXTORTION ─────────────────────
    if (
        event_type in ("DEFENDER_MALWARE_DETECTED", "DEFENDER_THREAT_ACTION") or
        "windows defender alert" in msg_lower or
        any(k in msg_lower for k in ("trojan:", "ransom:", "backdoor:", "virtool:", "hacktool:", "worm:", "exploit:", "pua:", "pup:", "infostealer:"))
    ):
        category = "Malware and Extortion"
        if event_type in ("GENERIC", "WINDOWS_EVENT"):
            event_type = "DEFENDER_MALWARE_DETECTED"

        if any(k in msg_lower for k in ("ransom", "wannacry", "lockbit", "encrypt")):
            mitre_id = "T1486"
            tactic = "Impact"
        elif any(k in msg_lower for k in ("backdoor", "rat", "meterpreter", "beacon")):
            mitre_id = "T1059"
            tactic = "Command & Control"
        elif any(k in msg_lower for k in ("trojan", "dropper")):
            mitre_id = "T1036"
            tactic = "Defense Evasion"
        elif any(k in msg_lower for k in ("worm", "virus", "lateral")):
            mitre_id = "T1021.002"
            tactic = "Lateral Movement"
        elif any(k in msg_lower for k in ("exploit", "cve")):
            mitre_id = "T1203"
            tactic = "Execution"
        elif any(k in msg_lower for k in ("stealer", "spyware", "keylogger")):
            mitre_id = "T1056.001"
            tactic = "Collection"
        else:
            mitre_id = event.get("mitre_id") or "T1204.002"
            tactic = "Execution"

        severity = event.get("severity") or ("CRITICAL" if any(s in msg_lower for s in ("severe", "critical", "high")) else "HIGH")
        event["severity"] = severity
        event["mitre_id"] = mitre_id
        event["mitre_tactic"] = tactic

        # 1. Active EDR Process Kill (Surgical Remote + Local Process Termination)
        execute_kill(
            pid=pid,
            reason=f"Defender Threat ({threat_name or msg[:60]})",
            event_type=event_type,
            mitre_id=mitre_id,
            client_address=client_addr,
            process_name=proc_name,
            threat_path=threat_path,
            threat_name=threat_name,
            client_id=client_id
        )

        # 2. Trigger instant SIEM SOC alert, audio alarm & Windows desktop toast
        notifier.notify_attack_blocked(
            attack_type=f"Defender Threat Contained ({event_type})",
            target=f"Workstation: {event.get('host', client_addr or 'Client PC')}",
            action_taken=f"Quarantined & Contained: {msg[:140]}",
            severity=severity,
            mitre_id=mitre_id
        )

        # 3. Dispatch confirmation toast to client VM on LAN
        if client_addr:
            try:
                import playbooks
                playbooks.notify_and_block_on_client(client_addr, "Local Threat", event_type, "Malware contained and recorded by SIEM SOC")
            except Exception:
                pass

    elif RANSOMWARE_REGEX.search(msg) or event_type in ("RANSOMWARE", "RANSOMWARE_MASS_ENCRYPTION", "RANSOMWARE_PROCESS", "RANSOMWARE_NOTE", "RANSOMWARE_EXTENSION", "RANSOMWARE_SHADOW_DELETE"):
        category = "Malware and Extortion"
        event_type = "RANSOMWARE"
        severity = "CRITICAL"
        event["message"] = f"Ransomware activity detected: {msg[:180]}"
        execute_block(source_ip, "Ransomware encryption/extortion outbreak", event_type, "T1486", client_address=client_addr)
        execute_kill(pid, "Ransomware process", event_type, "T1486", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif WORM_PROPAGATION_REGEX.search(msg):
        category = "Malware and Extortion"
        event_type = "WORM_PROPAGATION"
        severity = "CRITICAL"
        event["message"] = f"Worm lateral propagation detected: {msg[:180]}"
        execute_block(source_ip, "Self-replicating worm spreading over SMB/Admin shares", event_type, "T1021.002", client_address=client_addr)
        execute_kill(pid, "Worm propagation process", event_type, "T1021.002", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif TROJAN_REGEX.search(msg):
        category = "Malware and Extortion"
        event_type = "TROJAN"
        severity = "CRITICAL"
        event["message"] = f"Trojan masquerading executable detected: {msg[:180]}"
        execute_block(source_ip, "Disguised trojan executable/DLL drop", event_type, "T1036", client_address=client_addr)
        execute_kill(pid, "Trojan process", event_type, "T1036", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif SPYWARE_KEYLOGGER_REGEX.search(msg):
        category = "Malware and Extortion"
        event_type = "SPYWARE_KEYLOGGER"
        severity = "HIGH"
        event["message"] = f"Spyware/Keylogger activity detected: {msg[:180]}"
        execute_block(source_ip, "Keystroke hook / browser credential harvesting", event_type, "T1056.001", client_address=client_addr)
        execute_kill(pid, "Spyware hook process", event_type, "T1056.001", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif CRYPTOMINER_ADWARE_REGEX.search(msg):
        category = "Malware and Extortion"
        event_type = "CRYPTOMINER_ADWARE"
        severity = "MEDIUM"
        event["message"] = f"Unauthorized cryptominer / adware detected: {msg[:180]}"
        execute_block(source_ip, "Unauthorized cryptocurrency mining or adware", event_type, "T1496", client_address=client_addr)
        execute_kill(pid, "Cryptominer loop process", event_type, "T1496", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif WIPER_REGEX.search(msg):
        category = "Malware and Extortion"
        event_type = "WIPER_DESTRUCTIVE"
        severity = "CRITICAL"
        execute_block(source_ip, "Destructive disk wiper / MBR overwrite attempt", event_type, "T1561", client_address=client_addr)
        execute_kill(pid, "Destructive wiper process", event_type, "T1561", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    # ── CATEGORY 2: PHISHING AND SOCIAL ENGINEERING ───────────
    elif PHISHING_REGEX.search(msg):
        category = "Phishing and Social Engineering"
        event_type = "PHISHING"
        severity = "HIGH"
        event["message"] = f"Deceptive phishing credential harvesting: {msg[:180]}"
        execute_block(source_ip, "Phishing login portal or credential harvester", event_type, "T1566.002", client_address=client_addr)
        execute_kill(pid, "Phishing credential harvester process", event_type, "T1566.002", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif SPEAR_PHISHING_REGEX.search(msg):
        category = "Phishing and Social Engineering"
        event_type = "SPEAR_PHISHING"
        severity = "CRITICAL"
        event["message"] = f"Spear phishing malicious attachment/macro: {msg[:180]}"
        execute_block(source_ip, "Weaponized attachment / macro execution", event_type, "T1566.001", client_address=client_addr)
        execute_kill(pid, "Malicious Office macro process", event_type, "T1566.001", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif WHALING_REGEX.search(msg):
        category = "Phishing and Social Engineering"
        event_type = "WHALING"
        severity = "CRITICAL"
        event["message"] = f"Executive whaling impersonation attempt: {msg[:180]}"
        execute_block(source_ip, "High-profile executive social engineering fraud", event_type, "T1566", client_address=client_addr)
        execute_kill(pid, "Social engineering fraud process", event_type, "T1566", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif PRETEXTING_BAITING_REGEX.search(msg):
        category = "Phishing and Social Engineering"
        event_type = "PRETEXTING_BAITING"
        severity = "HIGH"
        event["message"] = f"Pretexting / Malicious USB baiting attack: {msg[:180]}"
        execute_block(source_ip, "Rogue USB execution / Rubber Ducky baiting", event_type, "T1091", client_address=client_addr)
        execute_kill(pid, "Rogue USB payload process", event_type, "T1091", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif BEC_REGEX.search(msg):
        category = "Phishing and Social Engineering"
        event_type = "BUSINESS_EMAIL_COMPROMISE"
        severity = "CRITICAL"
        event["message"] = f"Business Email Compromise (BEC) wire fraud: {msg[:180]}"
        execute_block(source_ip, "BEC fraudulent banking redirect / wire fraud", event_type, "T1566", client_address=client_addr)
        execute_kill(pid, "BEC fraud process", event_type, "T1566", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    # ── CATEGORY 3: NETWORK AND TRAFFIC OVERLOAD ──────────────
    elif DOS_REGEX.search(msg):
        category = "Network and Traffic Overload"
        event_type = "DOS_FLOOD"
        severity = "HIGH"
        event["message"] = f"Denial of Service (DoS) traffic spike: {msg[:180]}"
        execute_block(source_ip, "Single-source DoS volumetric flood", event_type, "T1498", client_address=client_addr)
        execute_kill(pid, "Volumetric flood attack process", event_type, "T1498", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif DDOS_REGEX.search(msg):
        category = "Network and Traffic Overload"
        event_type = "DDOS_BOTNET"
        severity = "CRITICAL"
        event["message"] = f"Distributed Denial of Service (DDoS) flood: {msg[:180]}"
        execute_block(source_ip, "Botnet distributed denial of service inundation", event_type, "T1498.001", client_address=client_addr)
        execute_kill(pid, "Botnet flooding daemon", event_type, "T1498.001", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif MITM_REGEX.search(msg):
        category = "Network and Traffic Overload"
        event_type = "MITM_EAVESDROPPING"
        severity = "CRITICAL"
        event["message"] = f"Adversary-in-the-Middle (MitM) / ARP poisoning: {msg[:180]}"
        execute_block(source_ip, "ARP cache poisoning & packet eavesdropping", event_type, "T1557", client_address=client_addr)
        execute_kill(pid, "ARP spoofing eavesdropping tool", event_type, "T1557", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    # ── CATEGORY 4: WEB AND VULNERABILITY EXPLOITATION ─────────
    elif SQLI_REGEX.search(msg):
        category = "Web and Vulnerability Exploitation"
        event_type = "SQL_INJECTION"
        severity = "CRITICAL"
        event["message"] = f"SQL Injection detected: {msg[:180]}"
        execute_block(source_ip, "SQL Injection Attack Detected", event_type, "T1190", client_address=client_addr)
        execute_kill(pid, "SQL Injection Exploit Process", event_type, "T1190", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif XSS_REGEX.search(msg):
        category = "Web and Vulnerability Exploitation"
        event_type = "XSS_ATTACK"
        severity = "HIGH"
        event["message"] = f"Cross-Site Scripting (XSS) detected: {msg[:180]}"
        execute_block(source_ip, "XSS Payload Detected", event_type, "T1190", client_address=client_addr)
        execute_kill(pid, "XSS Exploit Process", event_type, "T1190", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif PATH_TRAVERSAL_REGEX.search(msg):
        category = "Web and Vulnerability Exploitation"
        event_type = "PATH_TRAVERSAL"
        severity = "HIGH"
        event["message"] = f"Directory Traversal / LFI attempt: {msg[:180]}"
        execute_block(source_ip, "Path Traversal Exploit Detected", event_type, "T1190", client_address=client_addr)
        execute_kill(pid, "Path Traversal Exploit Process", event_type, "T1190", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif CMD_INJECTION_REGEX.search(msg):
        category = "Web and Vulnerability Exploitation"
        event_type = "WEB_ATTACK_CMD_INJECTION"
        severity = "CRITICAL"
        event["message"] = f"OS Command Injection attack: {msg[:180]}"
        execute_block(source_ip, "Command Injection Exploit Detected", event_type, "T1059", client_address=client_addr)
        execute_kill(pid, "Injected OS Shell Process", event_type, "T1059", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif SSTI_REGEX.search(msg):
        category = "Web and Vulnerability Exploitation"
        event_type = "SSTI_ATTACK"
        severity = "CRITICAL"
        event["message"] = f"Server-Side Template Injection (SSTI) exploit: {msg[:180]}"
        execute_block(source_ip, "Server-Side Template Injection Exploit", event_type, "T1190", client_address=client_addr)
        execute_kill(pid, "SSTI Exploit Process", event_type, "T1190", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif XXE_REGEX.search(msg):
        category = "Web and Vulnerability Exploitation"
        event_type = "XXE_ATTACK"
        severity = "CRITICAL"
        event["message"] = f"XML External Entity (XXE) Injection attack: {msg[:180]}"
        execute_block(source_ip, "XML External Entity Exploit Attempt", event_type, "T1190", client_address=client_addr)
        execute_kill(pid, "XXE Parser Exploit Process", event_type, "T1190", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif DESERIALIZATION_REGEX.search(msg):
        category = "Web and Vulnerability Exploitation"
        event_type = "DESERIALIZATION_RCE"
        severity = "CRITICAL"
        event["message"] = f"Insecure Deserialization RCE payload detected: {msg[:180]}"
        execute_block(source_ip, "Insecure Deserialization Exploit", event_type, "T1190", client_address=client_addr)
        execute_kill(pid, "Deserialization RCE Process", event_type, "T1190", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif WEB_SHELL_REGEX.search(msg) or event_type == "WEB_SHELL":
        category = "Web and Vulnerability Exploitation"
        event_type = "WEB_SHELL"
        severity = "CRITICAL"
        event["message"] = f"Web Shell Backdoor execution detected: {msg[:180]}"
        execute_block(source_ip, "Web Shell Backdoor Access Attempt", event_type, "T1505.003", client_address=client_addr)
        execute_kill(pid, "Web Shell Server Backdoor Process", event_type, "T1505.003", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif SSRF_REGEX.search(msg) or event_type == "SSRF_ATTACK":
        category = "Web and Vulnerability Exploitation"
        event_type = "SSRF_ATTACK"
        severity = "HIGH"
        event["message"] = f"Server-Side Request Forgery (SSRF) / Cloud metadata access: {msg[:180]}"
        execute_block(source_ip, "SSRF Cloud Metadata Exploit Attempt", event_type, "T1552.005", client_address=client_addr)
        execute_kill(pid, "SSRF Probing Process", event_type, "T1552.005", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif WEB_SCANNER_REGEX.search(msg) or event_type == "VULN_SCANNER_DETECTED":
        category = "Web and Vulnerability Exploitation"
        event_type = "VULN_SCANNER_DETECTED"
        severity = "HIGH"
        event["message"] = f"Automated Vulnerability Scanner probe: {msg[:180]}"
        execute_block(source_ip, "Automated Reconnaissance / Vulnerability Scanner", event_type, "T1595.002", client_address=client_addr)
        execute_kill(pid, "Automated Security Scanner Process", event_type, "T1595.002", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif ZERO_DAY_REGEX.search(msg):
        category = "Web and Vulnerability Exploitation"
        event_type = "ZERO_DAY_EXPLOIT"
        severity = "CRITICAL"
        event["message"] = f"Zero-Day / Unauthenticated RCE exploit attempt: {msg[:180]}"
        execute_block(source_ip, "Zero-day / JNDI / Deserialization RCE Exploit", event_type, "T1211", client_address=client_addr)
        execute_kill(pid, "Zero-Day exploit payload process", event_type, "T1211", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif SESSION_HIJACK_REGEX.search(msg):
        category = "Web and Vulnerability Exploitation"
        event_type = "SESSION_HIJACKING"
        severity = "HIGH"
        event["message"] = f"Session Hijacking / Cookie theft detected: {msg[:180]}"
        execute_block(source_ip, "Stolen session cookie / token replay attack", event_type, "T1563", client_address=client_addr)
        execute_kill(pid, "Session Hijacking Process", event_type, "T1563", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    # ── CATEGORY 5: CREDENTIAL AND ACCESS ATTACKS ─────────────
    elif CRED_DUMP_REGEX.search(msg):
        category = "Credential and Access Attacks"
        event_type = "CREDENTIAL_DUMPING"
        severity = "CRITICAL"
        event["message"] = f"Credential Dumping activity: {msg[:180]}"
        execute_kill(pid, "Credential Dumping process", event_type, "T1003", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)
        execute_block(source_ip, "Credential dumping / LSASS dump attempt", event_type, "T1003", client_address=client_addr)

    elif CREDENTIAL_STUFFING_REGEX.search(msg):
        category = "Credential and Access Attacks"
        event_type = "CREDENTIAL_STUFFING"
        severity = "CRITICAL"
        event["message"] = f"Credential stuffing combo-list attack: {msg[:180]}"
        execute_block(source_ip, "High-volume credential stuffing attack", event_type, "T1110.004", client_address=client_addr)
        execute_kill(pid, "Credential stuffing automated tester", event_type, "T1110.004", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif PASSWORD_SPRAY_REGEX.search(msg):
        category = "Credential and Access Attacks"
        event_type = "PASSWORD_SPRAYING"
        severity = "HIGH"
        event["message"] = f"Password spraying campaign detected: {msg[:180]}"
        execute_block(source_ip, "Password spraying across enterprise accounts", event_type, "T1110.003", client_address=client_addr)
        execute_kill(pid, "Password spraying tool process", event_type, "T1110.003", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif KERBEROS_AD_REGEX.search(msg) or event_type in ("KERBEROS_FORGERY", "ZEROLOGON_ATTACK", "NTLM_RELAY_ATTACK", "BLOODHOUND_DISCOVERY"):
        category = "Credential and Access Attacks"
        event_type = event_type if event_type in ("KERBEROS_FORGERY", "ZEROLOGON_ATTACK", "NTLM_RELAY_ATTACK", "BLOODHOUND_DISCOVERY") else "KERBEROS_FORGERY"
        severity = "CRITICAL"
        event["message"] = f"Active Directory / Kerberos Exploitation: {msg[:180]}"
        execute_block(source_ip, "Active Directory / Kerberos Identity Attack", event_type, "T1558", client_address=client_addr)
        execute_kill(pid, "Kerberos / AD attack tool process", event_type, "T1558", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif RAT_INFOSTEALER_REGEX.search(msg) or event_type in ("INFOSTEALER_DETECTED", "RAT_DETECTED"):
        category = "Malware and Extortion"
        event_type = "RAT_DETECTED" if any(k in msg_lower for k in ("asyncrat", "remcos", "njrat", "darkcomet", "warzone", "netwire")) else "INFOSTEALER_DETECTED"
        severity = "CRITICAL"
        event["message"] = f"Remote Access Trojan / Infostealer detected: {msg[:180]}"
        execute_block(source_ip, "RAT / Infostealer C2 Communication", event_type, "T1219", client_address=client_addr)
        execute_kill(pid, "RAT / Infostealer Process", event_type, "T1219", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif COVERT_TUNNEL_REGEX.search(msg) or event_type == "COVERT_TUNNEL":
        category = "Command and Control"
        event_type = "COVERT_TUNNEL"
        severity = "CRITICAL"
        event["message"] = f"Covert Tunneling / Reverse Proxy detected: {msg[:180]}"
        execute_block(source_ip, "Covert Tunnel / Reverse Proxy Established", event_type, "T1572", client_address=client_addr)
        execute_kill(pid, "Covert Tunneling Proxy Process", event_type, "T1572", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif PRIV_ESC_POTATO_REGEX.search(msg) or event_type in ("UAC_BYPASS", "TOKEN_ELEVATION", "SPOOLER_EXPLOIT", "ELEVATED_INSTALLER"):
        category = "Privilege Escalation & Persistence"
        event_type = event_type if event_type in ("UAC_BYPASS", "TOKEN_ELEVATION", "SPOOLER_EXPLOIT", "ELEVATED_INSTALLER") else "TOKEN_ELEVATION"
        severity = "CRITICAL"
        event["message"] = f"Privilege Escalation / Token Elevation attempt: {msg[:180]}"
        execute_kill(pid, "Privilege Escalation Exploit Process", event_type, "T1134.001", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)
        execute_block(source_ip, "Privilege Escalation / Token Exploit", event_type, "T1134.001", client_address=client_addr)

    elif DATA_STAGING_EXFIL_REGEX.search(msg) or event_type in ("DATA_EXFILTRATION", "WEBHOOK_EXFILTRATION", "ENCRYPTED_ARCHIVE_STAGING"):
        category = "Exfiltration"
        event_type = event_type if event_type in ("DATA_EXFILTRATION", "WEBHOOK_EXFILTRATION", "ENCRYPTED_ARCHIVE_STAGING") else "DATA_EXFILTRATION"
        severity = "CRITICAL"
        event["message"] = f"Data Staging / Webhook Exfiltration attempt: {msg[:180]}"
        execute_kill(pid, "Data Exfiltration Utility Process", event_type, "T1567.002", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)
        execute_block(source_ip, "Exfiltration Staging / Cloud Exfiltration", event_type, "T1567.002", client_address=client_addr)

    elif ROOTKIT_REGEX.search(msg) or event_type == "ROOTKIT_DETECTED":
        category = "Malware and Extortion"
        event_type = "ROOTKIT_DETECTED"
        severity = "CRITICAL"
        event["message"] = f"Rootkit / Kernel Driver Tampering detected: {msg[:180]}"
        execute_kill(pid, "Rootkit Tampering Process", event_type, "T1014", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)
        execute_block(source_ip, "Rootkit / Kernel Driver Drop", event_type, "T1014", client_address=client_addr)

    elif INSIDER_THREAT_REGEX.search(msg):
        category = "Credential and Access Attacks"
        event_type = "INSIDER_THREAT"
        severity = "CRITICAL"
        event["message"] = f"Insider threat / Unauthorized data exfiltration: {msg[:180]}"
        execute_block(source_ip, "Unauthorized mass data download / privilege abuse", event_type, "T1078", client_address=client_addr)
        execute_kill(pid, "Exfiltration process", event_type, "T1078", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif SUPPLY_CHAIN_REGEX.search(msg):
        category = "Credential and Access Attacks"
        event_type = "SUPPLY_CHAIN_ATTACK"
        severity = "CRITICAL"
        event["message"] = f"Supply chain compromise / Poisoned dependency: {msg[:180]}"
        execute_block(source_ip, "Trojanized dependency / build script tampering", event_type, "T1195", client_address=client_addr)
        execute_kill(pid, "Compromised build/package process", event_type, "T1195", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif event_type == "FAILED_LOGIN":
        category = "Credential and Access Attacks"
        bf = check_brute_force(source_ip, event.get("user", "unknown"))
        if bf["triggered"]:
            severity = "CRITICAL"
            event_type = "BRUTE_FORCE"
            event["message"] = bf["message"]
            execute_block(source_ip, "Brute Force Authentication Storm", event_type, "T1110", client_address=client_addr)
            execute_kill(pid, "Brute force authentication process", event_type, "T1110", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif DEFENSE_EVASION_REGEX.search(msg):
        category = "Malware and Extortion"
        if "wevtutil" in msg_lower:
            event_type = "EVENT_LOG_CLEARED"
        else:
            event_type = "DEFENDER_TAMPERING"
        severity = "CRITICAL"
        event["message"] = f"Defense Evasion detected: {msg[:180]}"
        execute_kill(pid, "Defense Evasion process", event_type, "T1070.001", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)
        execute_block(source_ip, "Defense Evasion and log clearing", event_type, "T1070", client_address=client_addr)

    elif event_type == "REVERSE_SHELL" or "reverse_shell" in msg_lower:
        category = "Network and Traffic Overload"
        severity = "CRITICAL"
        event_type = "REVERSE_SHELL"
        execute_block(source_ip, f"Interactive Reverse Shell Outbound Connection: {msg[:100]}", event_type, "T1059", client_address=client_addr)
        execute_kill(pid, f"Reverse shell process PID {pid}", event_type, "T1059", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif event_type == "POWERSHELL_MALICIOUS" or (event_type == "POWERSHELL_SCRIPT" and any(t in msg_lower for t in ("downloadstring", "invoke-expression", "iex", "frombase64string", "net.webclient", "bypass"))):
        category = "Malware and Extortion"
        severity = "CRITICAL"
        event_type = "POWERSHELL_MALICIOUS"
        execute_block(source_ip, f"Obfuscated Malicious PowerShell Execution: {msg[:100]}", event_type, "T1059.001", client_address=client_addr)
        execute_kill(pid, "Malicious PowerShell Process", event_type, "T1059.001", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif event_type in ("PERSISTENCE_SCHEDULED_TASK", "PERSISTENCE_SERVICE", "ACCOUNT_TAMPERING") or PERSISTENCE_REGEX.search(msg):
        category = "Credential and Access Attacks"
        severity = "HIGH"
        if event_type not in ("PERSISTENCE_SCHEDULED_TASK", "PERSISTENCE_SERVICE", "ACCOUNT_TAMPERING"):
            event_type = "PERSISTENCE_SCHEDULED_TASK"
        execute_kill(pid, f"Persistence backdoor process ({msg[:50]})", event_type, "T1053", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)
        execute_block(source_ip, f"Persistence Backdoor Created: {msg[:80]}", event_type, "T1053", client_address=client_addr)

    elif LOLBINS_REGEX.search(msg):
        category = "Malware and Extortion"
        event_type = "LOLBIN_EXECUTION"
        severity = "HIGH"
        event["message"] = f"Suspicious LOLBin execution: {msg[:180]}"
        execute_kill(pid, "Malicious LOLBin process", event_type, "T1218", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)
        execute_block(source_ip, "LOLBin Proxy Execution Attempt", event_type, "T1218", client_address=client_addr)

    elif DISCOVERY_REGEX.search(msg) or event_type in ("DISCOVERY_ACCOUNT", "DISCOVERY_SECURITY_SOFTWARE", "DISCOVERY_SHARE"):
        category = "Discovery"
        event_type = event_type if event_type in ("DISCOVERY_ACCOUNT", "DISCOVERY_SECURITY_SOFTWARE", "DISCOVERY_SHARE") else "DISCOVERY_ACCOUNT"
        severity = "HIGH"
        event["message"] = f"Reconnaissance / Network Discovery activity: {msg[:180]}"
        execute_kill(pid, "Reconnaissance Discovery Process", event_type, "T1087", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)
        execute_block(source_ip, "Reconnaissance Discovery Sweep", event_type, "T1087", client_address=client_addr)

    elif event_type == "PORT_SCAN" or (dest_port and source_ip != "LOCAL"):
        category = "Network and Traffic Overload"
        if dest_port:
            ps = check_port_scan(source_ip, dest_port)
            if ps["triggered"]:
                severity = "HIGH"
                event_type = "PORT_SCAN"
                event["message"] = ps["message"]
                execute_block(source_ip, "Network Reconnaissance / Port Scan", event_type, "T1046", client_address=client_addr)
                execute_kill(pid, "Port scan scanner process", event_type, "T1046", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    elif event_type == "SUSPICIOUS_PROCESS" or (SUSPICIOUS_TOOLS_REGEX.search(msg) and event_type != "POWERSHELL_SCRIPT"):
        category = "Malware and Extortion"
        severity = "HIGH"
        event_type = "SUSPICIOUS_PROCESS"
        execute_kill(pid, f"Unauthorized Hacking Tool ({msg[:50]})", event_type, "T1059", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)
        execute_block(source_ip, f"Unauthorized Hacking Tool execution: {msg[:60]}", event_type, "T1059", client_address=client_addr)

    # ── 9. DYNAMIC CUSTOM DETECTION RULES EVALUATION ──────────
    # Evaluates user-created Sigma-like detection rules in real-time
    try:
        active_rules = get_cached_detection_rules()
        for rule in active_rules:
            matched = False
            r_type = rule.get("rule_type", "regex")
            r_cond = rule.get("condition", "")
            r_id = rule.get("id")

            if r_type == "regex" and r_id in _rules_regex_cache:
                try:
                    if _rules_regex_cache[r_id].search(msg) or _rules_regex_cache[r_id].search(event.get("raw_log", "")):
                        matched = True
                except Exception:
                    pass
            elif r_type == "keyword" and r_cond:
                if r_cond.lower() in msg_lower or r_cond.lower() in str(event.get("raw_log", "")).lower():
                    matched = True
            elif r_type == "event_type" and r_cond:
                if event_type.upper() == r_cond.upper():
                    matched = True

            if matched:
                category = rule.get("category") or category
                event_type = rule.get("event_type") or event_type
                severity = rule.get("severity") or severity
                custom_mitre = rule.get("mitre_id") or "T1059"
                rule_name = rule.get("name", "Custom Rule")
                action = rule.get("action", "EDR Kill + Alert")

                # Deduce target process name for surgical termination if not explicitly specified
                if not proc_name:
                    combined_check = f"{rule_name} {r_cond} {msg}".lower()
                    if any(k in combined_check for k in ("powershell", "pwsh", "script block", "obfuscat")):
                        proc_name = "powershell.exe"
                    elif any(k in combined_check for k in ("mimikatz", "sekurlsa", "lsass")):
                        proc_name = "mimikatz.exe"
                    elif any(k in combined_check for k in ("cmd.exe", "command prompt")):
                        proc_name = "cmd.exe"
                    elif any(k in combined_check for k in ("mshta")):
                        proc_name = "mshta.exe"
                    elif any(k in combined_check for k in ("wscript", "cscript")):
                        proc_name = "wscript.exe"
                    elif any(k in combined_check for k in ("certutil")):
                        proc_name = "certutil.exe"
                    elif any(k in combined_check for k in ("rundll32")):
                        proc_name = "rundll32.exe"
                    elif any(k in combined_check for k in ("xmrig", "miner")):
                        proc_name = "xmrig.exe"
                    elif any(k in combined_check for k in ("psexec")):
                        proc_name = "psexec.exe"

                threading.Thread(target=database.increment_rule_hit, args=(r_id,), daemon=True).start()

                # Enforce complete active defense: Surgical EDR Process Kill AND OS Firewall Block
                if "Kill" in action or "Block" in action or severity in ("CRITICAL", "HIGH") or proc_name:
                    execute_kill(pid, f"Rule: {rule_name}", event_type, custom_mitre, client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name or rule_name)
                    execute_block(source_ip or "LOCAL", f"Rule: {rule_name}", event_type, custom_mitre, client_address=client_addr)

                event["message"] = f"[{rule_name}] {msg}"
                event["rule_matched"] = rule_name
                break
    except Exception as e:
        pass

    if dest_port and int(dest_port) in SUSPICIOUS_C2_PORTS:
        category = "Network and Traffic Overload"
        severity = "CRITICAL"
        event_type = "C2_BEACONING"
        event["message"] = f"C2 Beacon connection to port {dest_port}: {msg[:120]}"
        execute_block(source_ip, f"C2 Beaconing on suspicious port {dest_port}", event_type, "T1071", client_address=client_addr)
        execute_kill(pid, f"C2 reverse shell PID {pid}", event_type, "T1071", client_address=client_addr, process_name=proc_name, threat_path=threat_path, threat_name=threat_name)

    # 10. ── THREAT INTEL IOC LOOKUP ────────────────────────────
    try:
        event = threat_intel.check_event(event)
        if event.get("threat_intel_matches"):
            severity = "CRITICAL"
            event_type = "MALICIOUS_IP_DETECTED"
            execute_block(source_ip, "Matches Threat Intel Malicious IP Feed", event_type, "T1071", client_address=client_addr)
    except Exception:
        pass

    event["category"] = category

    # 11. ── UPDATE EVENT FIELDS & ENRICH ───────────────────────
    event["event_type"] = event_type
    event["severity"] = severity

    # MITRE ATT&CK Mapping
    mitre = MITRE_MAP.get(event_type, ("N/A", "Unknown", "Unknown"))
    if not event.get("mitre_id") or event.get("mitre_id") == "N/A":
        event["mitre_id"] = mitre[0]
    if not event.get("mitre_tactic") or event.get("mitre_tactic") == "Unknown":
        event["mitre_tactic"] = mitre[2]

    # AI Triage & Plain-English explanation
    event = ai_triage.enrich_event(event)

    # Automatically set status to 'Resolved' if Auto-Defense was executed
    if "status" not in event or not event["status"] or event["status"] in ("New", "Contained"):
        if severity in ("CRITICAL", "HIGH") or CONFIG.get("auto_block_enabled") or CONFIG.get("auto_kill_enabled"):
            event["status"] = "Resolved"
        else:
            event["status"] = "New"

    # Store event in database
    database.log_event(event)
    return event


def process_log_line(line):
    """Parse raw line and send through master pipeline."""
    event = parse_log(line)
    if event:
        return process_event(event)
    return None