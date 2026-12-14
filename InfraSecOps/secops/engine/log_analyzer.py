"""
Centralized Security Log Analytics & SIEM Anomaly Detection Engine.
Parses, normalizes, and correlates multi-vendor security logs (Fortinet FortiOS,
Palo Alto PAN-OS, Cisco IOS/ASA, Juniper Junos, Check Point, etc.).
Detects brute-force authentication attacks, perimeter port scans, policy drops,
and synthesizes automated CLI mitigation playbooks.
"""

import re
import uuid
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from pydantic import BaseModel, Field


class NormalizedLogEntry(BaseModel):
    log_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:8])
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"))
    host: str = "192.168.236.99"
    vendor: str = "fortinet_fortios"
    severity: str = "INFO"  # CRITICAL, ALERT, WARNING, NOTICE, INFO
    subsystem: str = "SYSTEM"  # AUTH, PERIMETER, FIREWALL_POLICY, SYSTEM, VPN, SSL, INTERFACE
    action: str = "PERMIT"  # DENIED, PERMITTED, FAILED, DROPPED, LOGIN_SUCCESS
    src_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    message: str = ""
    raw: str = ""


class SecurityLogAnomaly(BaseModel):
    anomaly_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:8])
    title: str
    description: str
    severity: str  # CRITICAL, ALERT, WARNING
    source_ip: Optional[str] = None
    target_host: Optional[str] = None
    event_count: int = 1
    first_seen: str
    last_seen: str
    mitigation_command: str


class CentralLogAnalysisResult(BaseModel):
    logs: List[NormalizedLogEntry] = Field(default_factory=list)
    anomalies: List[SecurityLogAnomaly] = Field(default_factory=list)
    total_logs_count: int = 0
    critical_count: int = 0
    blocked_threats_count: int = 0
    auth_failures_count: int = 0
    active_sources_count: int = 0
    last_updated: str = Field(default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"))


class CentralLogAnalyzer:
    """
    Normalizes multi-vendor log streams and runs rule-based SIEM analytics.
    """

    @classmethod
    def parse_raw_logs(cls, raw_text: str, host: str = "192.168.236.99", vendor: str = "fortinet_fortios") -> List[NormalizedLogEntry]:
        if not raw_text or not raw_text.strip():
            return []

        entries: List[NormalizedLogEntry] = []
        lines = [line.strip() for line in raw_text.splitlines() if line.strip()]

        for line in lines:
            # Skip interactive headers, banners, or prompts
            if line.startswith("#") or line.startswith("---") or line.endswith("#") or line.endswith(">"):
                continue

            entry = cls._parse_single_line(line, host, vendor)
            if entry:
                entries.append(entry)

        return entries

    @classmethod
    def _parse_single_line(cls, line: str, host: str, vendor: str) -> Optional[NormalizedLogEntry]:
        now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

        # 1. Fortinet FortiOS key=value format (e.g. date=2026-11-07 time=16:40:02 logid=0100032001 type=event subtype=system level=alert...)
        if "logid=" in line or "type=traffic" in line or "type=event" in line or "subtype=" in line or "srcip=" in line:
            raw_matches = re.findall(r'(\w+)=(?:"([^"]*)"|(\S+))', line)
            clean_kv = {k: (v1 if v1 != '' else v2) for k, v1, v2 in raw_matches}

            log_date = clean_kv.get("date", "")
            log_time = clean_kv.get("time", "")
            timestamp = f"{log_date} {log_time}".strip() if (log_date and log_time) else now_ts

            level = (clean_kv.get("level") or clean_kv.get("priority") or "information").upper()
            severity_map = {
                "EMERGENCY": "CRITICAL",
                "ALERT": "CRITICAL",
                "CRITICAL": "CRITICAL",
                "ERROR": "ALERT",
                "WARNING": "WARNING",
                "NOTICE": "NOTICE",
                "INFORMATION": "INFO",
                "DEBUG": "INFO"
            }
            severity = severity_map.get(level, "INFO")

            subtype = (clean_kv.get("subtype") or clean_kv.get("type") or "SYSTEM").upper()
            action = (clean_kv.get("action") or clean_kv.get("status") or "LOG").upper()
            src_ip = clean_kv.get("srcip") or clean_kv.get("remip")
            src_port = int(clean_kv.get("srcport")) if clean_kv.get("srcport", "").isdigit() else None
            dst_ip = clean_kv.get("dstip") or clean_kv.get("locip")
            dst_port = int(clean_kv.get("dstport")) if clean_kv.get("dstport", "").isdigit() else None
            msg = clean_kv.get("msg") or clean_kv.get("logdesc") or clean_kv.get("reason") or line

            return NormalizedLogEntry(
                timestamp=timestamp,
                host=host,
                vendor="fortinet_fortios",
                severity=severity,
                subsystem=subtype,
                action=action,
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                message=msg,
                raw=line
            )

        # 2. Cisco IOS / ASA syslog (%SYS-5-CONFIG_I, %SEC_LOGIN-4-LOGIN_FAILED, %ASA-6-302013, etc.)
        cisco_match = re.search(r'%([A-Z0-9_\-]+)-([0-7])-([A-Z0-9_]+):\s*(.*)', line)
        if cisco_match:
            facility, level_digit, mnem, msg = cisco_match.groups()
            severity_table = {
                "0": "CRITICAL", "1": "CRITICAL", "2": "CRITICAL",
                "3": "ALERT", "4": "WARNING", "5": "NOTICE",
                "6": "INFO", "7": "INFO"
            }
            severity = severity_table.get(level_digit, "INFO")

            ip_matches = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', msg)
            src_ip = ip_matches[0] if ip_matches else None
            dst_ip = ip_matches[1] if len(ip_matches) > 1 else None

            action = "ALERT" if "FAILED" in mnem or "DENY" in mnem else "INFO"
            if "DENY" in mnem or "DROP" in mnem:
                action = "DENIED"
            elif "PERMIT" in mnem:
                action = "PERMITTED"
            elif "FAILED" in mnem:
                action = "AUTH_FAILED"

            return NormalizedLogEntry(
                timestamp=now_ts,
                host=host,
                vendor="cisco_ios",
                severity=severity,
                subsystem=facility,
                action=action,
                src_ip=src_ip,
                dst_ip=dst_ip,
                message=f"%{facility}-{level_digit}-{mnem}: {msg}",
                raw=line
            )

        # 3. Palo Alto PAN-OS CSV / Syslog pattern
        if "TRAFFIC" in line or "SYSTEM" in line or "THREAT" in line:
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 10:
                # Typical PAN-OS syslog CSV: FUTURE_USE, ReceiveTime, Serial, Type, Subtype, ...
                subsystem = parts[3].upper() if len(parts) > 3 else "TRAFFIC"
                action = parts[7].upper() if len(parts) > 7 else "ALLOW"
                src_ip = parts[4] if len(parts) > 4 and re.match(r'^\d+\.\d+\.\d+\.\d+$', parts[4]) else None
                dst_ip = parts[5] if len(parts) > 5 and re.match(r'^\d+\.\d+\.\d+\.\d+$', parts[5]) else None

                return NormalizedLogEntry(
                    timestamp=now_ts,
                    host=host,
                    vendor="paloalto_panos",
                    severity="WARNING" if "THREAT" in subsystem or "deny" in action.lower() else "INFO",
                    subsystem=subsystem,
                    action=action,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    message=f"Palo Alto {subsystem} event: action={action}",
                    raw=line
                )

        # 4. Juniper Junos syslog (e.g. Nov 7 16:22:10 router-01 sshd[123]: Failed password for root from 192.168.1.5)
        ip_matches = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', line)
        src_ip = ip_matches[0] if ip_matches else None
        dst_ip = ip_matches[1] if len(ip_matches) > 1 else None

        low = line.lower()
        if "fail" in low or "invalid" in low or "unauthorized" in low or "drop" in low or "deny" in low:
            severity = "ALERT" if "root" in low or "admin" in low else "WARNING"
            action = "DENIED" if ("drop" in low or "deny" in low) else "AUTH_FAILED"
            subsystem = "AUTH" if ("ssh" in low or "login" in low or "user" in low) else "PERIMETER"
        elif "accept" in low or "permit" in low or "success" in low:
            severity = "NOTICE"
            action = "PERMITTED"
            subsystem = "FIREWALL_POLICY"
        else:
            severity = "INFO"
            action = "INFO"
            subsystem = "SYSTEM"

        return NormalizedLogEntry(
            timestamp=now_ts,
            host=host,
            vendor=vendor,
            severity=severity,
            subsystem=subsystem,
            action=action,
            src_ip=src_ip,
            dst_ip=dst_ip,
            message=line[:250],
            raw=line
        )

    @classmethod
    def analyze_logs(cls, logs: List[NormalizedLogEntry]) -> CentralLogAnalysisResult:
        if not logs:
            return CentralLogAnalysisResult()

        crit_count = sum(1 for l in logs if l.severity in ["CRITICAL", "ALERT"])
        blocked_threats = sum(1 for l in logs if l.action in ["DENIED", "DROPPED", "BLOCK", "REJECT", "CLOSE"])
        auth_failures = sum(1 for l in logs if "FAIL" in l.action or "FAIL" in l.message.upper() or "INVALID" in l.message.upper())

        active_sources = len({l.src_ip for l in logs if l.src_ip})

        anomalies: List[SecurityLogAnomaly] = []

        # 1. Detect SSH / Web Admin Brute Force Attacks
        failed_by_ip: Dict[str, List[NormalizedLogEntry]] = {}
        for l in logs:
            if ("FAIL" in l.action or "FAIL" in l.message.upper() or "INVALID" in l.message.upper()) and l.src_ip:
                failed_by_ip.setdefault(l.src_ip, []).append(l)

        for src, flist in failed_by_ip.items():
            if len(flist) >= 3:
                target_host = flist[0].host
                vendor = flist[0].vendor
                mitigation = cls._generate_ip_block_command(src, vendor)

                anomalies.append(SecurityLogAnomaly(
                    title=f"SSH / Administrative Login Brute-Force Detected from {src}",
                    description=f"{len(flist)} consecutive failed credential attempts detected targeting administrative plane on {target_host}.",
                    severity="CRITICAL",
                    source_ip=src,
                    target_host=target_host,
                    event_count=len(flist),
                    first_seen=flist[0].timestamp,
                    last_seen=flist[-1].timestamp,
                    mitigation_command=mitigation
                ))

        # 2. Detect Port Scanning / Perimeter Probing
        drops_by_ip: Dict[str, List[NormalizedLogEntry]] = {}
        for l in logs:
            if l.action in ["DENIED", "DROPPED", "BLOCK"] and l.src_ip:
                drops_by_ip.setdefault(l.src_ip, []).append(l)

        for src, dlist in drops_by_ip.items():
            if len(dlist) >= 4 and src not in failed_by_ip:
                target_host = dlist[0].host
                vendor = dlist[0].vendor
                mitigation = cls._generate_ip_block_command(src, vendor)

                anomalies.append(SecurityLogAnomaly(
                    title=f"Perimeter Port Scan / Policy Drop Burst from {src}",
                    description=f"Rapid ingress packet drop burst ({len(dlist)} rejected connection attempts) recorded at external perimeter interface.",
                    severity="ALERT",
                    source_ip=src,
                    target_host=target_host,
                    event_count=len(dlist),
                    first_seen=dlist[0].timestamp,
                    last_seen=dlist[-1].timestamp,
                    mitigation_command=mitigation
                ))

        return CentralLogAnalysisResult(
            logs=logs,
            anomalies=anomalies,
            total_logs_count=len(logs),
            critical_count=crit_count,
            blocked_threats_count=blocked_threats,
            auth_failures_count=auth_failures,
            active_sources_count=active_sources
        )

    @classmethod
    def _generate_ip_block_command(cls, ip: str, vendor: str) -> str:
        v = (vendor or "").lower()
        if "fortinet" in v:
            return (
                f'config firewall address\n'
                f'    edit "BLACKLIST_{ip}"\n'
                f'        set subnet {ip}/32\n'
                f'        set comment "Automated Threat Mitigation by InfraSecOps SIEM"\n'
                f'    next\n'
                f'end\n'
                f'config firewall policy\n'
                f'    edit 999\n'
                f'        set name "DROP_MALICIOUS_{ip}"\n'
                f'        set srcintf "any"\n'
                f'        set dstintf "any"\n'
                f'        set srcaddr "BLACKLIST_{ip}"\n'
                f'        set dstaddr "all"\n'
                f'        set action drop\n'
                f'        set schedule "always"\n'
                f'        set service "ALL"\n'
                f'    next\n'
                f'end'
            )
        elif "paloalto" in v:
            return (
                f'configure\n'
                f'set address BLOCKED_{ip} ip-netmask {ip}/32\n'
                f'set rulebase security rules "DROP_ATTACKER_{ip}" from any to any source BLOCKED_{ip} destination any service any application any action drop\n'
                f'commit\n'
                f'exit'
            )
        elif "juniper" in v:
            return (
                f'configure\n'
                f'set firewall family inet filter EDGE_INSPECT term DROP_HOST from source-address {ip}/32\n'
                f'set firewall family inet filter EDGE_INSPECT term DROP_HOST then discard\n'
                f'commit and-quit'
            )
        else:
            # Cisco IOS / ASA
            return (
                f'configure terminal\n'
                f'ip access-list extended PERIMETER_DEFENSE\n'
                f' 10 deny ip host {ip} any log\n'
                f'end\n'
                f'write memory'
            )

    @classmethod
    def get_sample_telemetry(cls, scenario: str = "enterprise_fortinet") -> List[NormalizedLogEntry]:
        """
        Returns rich realistic simulated log events across real security incidents.
        """
        now = datetime.now(timezone.utc)
        def _ts(offset_sec: int) -> str:
            from datetime import timedelta
            return (now - timedelta(seconds=offset_sec)).strftime("%Y-%m-%d %H:%M:%S")

        raw_sample = [
            # FortiGate SSH brute-force attack
            NormalizedLogEntry(
                timestamp=_ts(180),
                host="192.168.236.99",
                vendor="fortinet_fortios",
                severity="CRITICAL",
                subsystem="AUTH",
                action="AUTH_FAILED",
                src_ip="203.0.113.88",
                src_port=51420,
                dst_ip="192.168.236.99",
                dst_port=22,
                message="SSH login failed for user 'root' from 203.0.113.88 (password authentication failure)",
                raw='date=2026-11-07 time=16:30:10 devname="FGT-VM64" level="alert" type="event" subtype="system" logdesc="Admin login failed" status="failed" srcip="203.0.113.88" srcport=51420 method="ssh" user="root"'
            ),
            NormalizedLogEntry(
                timestamp=_ts(175),
                host="192.168.236.99",
                vendor="fortinet_fortios",
                severity="CRITICAL",
                subsystem="AUTH",
                action="AUTH_FAILED",
                src_ip="203.0.113.88",
                src_port=51422,
                dst_ip="192.168.236.99",
                dst_port=22,
                message="SSH login failed for user 'admin' from 203.0.113.88 (bad password attempt 2)",
                raw='date=2026-11-07 time=16:30:15 devname="FGT-VM64" level="alert" type="event" subtype="system" logdesc="Admin login failed" status="failed" srcip="203.0.113.88" srcport=51422 method="ssh" user="admin"'
            ),
            NormalizedLogEntry(
                timestamp=_ts(170),
                host="192.168.236.99",
                vendor="fortinet_fortios",
                severity="CRITICAL",
                subsystem="AUTH",
                action="AUTH_FAILED",
                src_ip="203.0.113.88",
                src_port=51426,
                dst_ip="192.168.236.99",
                dst_port=22,
                message="SSH login failed for user 'support' from 203.0.113.88 (IP locked after repeated failures)",
                raw='date=2026-11-07 time=16:30:20 devname="FGT-VM64" level="alert" type="event" subtype="system" logdesc="Admin login failed" status="failed" srcip="203.0.113.88" srcport=51426 method="ssh" user="support"'
            ),
            # Perimeter probe / unauthorized scans
            NormalizedLogEntry(
                timestamp=_ts(140),
                host="192.168.236.99",
                vendor="fortinet_fortios",
                severity="WARNING",
                subsystem="PERIMETER",
                action="DROPPED",
                src_ip="198.51.100.45",
                src_port=44301,
                dst_ip="192.168.236.99",
                dst_port=23,
                message="Firewall policy #0 default deny: Ingress TCP packet dropped on port 23 (Telnet)",
                raw='date=2026-11-07 time=16:30:50 devname="FGT-VM64" level="warning" type="traffic" subtype="forward" action="deny" srcip="198.51.100.45" dstip="192.168.236.99" dstport=23 proto=6 policyid=0'
            ),
            NormalizedLogEntry(
                timestamp=_ts(135),
                host="192.168.236.99",
                vendor="fortinet_fortios",
                severity="WARNING",
                subsystem="PERIMETER",
                action="DROPPED",
                src_ip="198.51.100.45",
                src_port=44302,
                dst_ip="192.168.236.99",
                dst_port=80,
                message="Firewall policy #0 default deny: Ingress TCP packet dropped on unencrypted HTTP port 80",
                raw='date=2026-11-07 time=16:30:55 devname="FGT-VM64" level="warning" type="traffic" subtype="forward" action="deny" srcip="198.51.100.45" dstip="192.168.236.99" dstport=80 proto=6 policyid=0'
            ),
            NormalizedLogEntry(
                timestamp=_ts(130),
                host="192.168.236.99",
                vendor="fortinet_fortios",
                severity="WARNING",
                subsystem="PERIMETER",
                action="DROPPED",
                src_ip="198.51.100.45",
                src_port=44305,
                dst_ip="192.168.236.99",
                dst_port=161,
                message="Firewall policy #0 default deny: Ingress UDP packet dropped on SNMP port 161",
                raw='date=2026-11-07 time=16:31:00 devname="FGT-VM64" level="warning" type="traffic" subtype="forward" action="deny" srcip="198.51.100.45" dstip="192.168.236.99" dstport=161 proto=17 policyid=0'
            ),
            NormalizedLogEntry(
                timestamp=_ts(125),
                host="192.168.236.99",
                vendor="fortinet_fortios",
                severity="WARNING",
                subsystem="PERIMETER",
                action="DROPPED",
                src_ip="198.51.100.45",
                src_port=44310,
                dst_ip="192.168.236.99",
                dst_port=5060,
                message="Firewall policy #0 default deny: Ingress SIP scanner probe dropped",
                raw='date=2026-11-07 time=16:31:05 devname="FGT-VM64" level="warning" type="traffic" subtype="forward" action="deny" srcip="198.51.100.45" dstip="192.168.236.99" dstport=5060 proto=17 policyid=0'
            ),
            # Valid secure admin management
            NormalizedLogEntry(
                timestamp=_ts(60),
                host="192.168.236.99",
                vendor="fortinet_fortios",
                severity="NOTICE",
                subsystem="AUTH",
                action="LOGIN_SUCCESS",
                src_ip="192.168.236.1",
                src_port=58914,
                dst_ip="192.168.236.99",
                dst_port=4444,
                message="Administrator 'admin' authenticated successfully over HTTPS Web GUI (TLS 1.3)",
                raw='date=2026-11-07 time=16:32:10 devname="FGT-VM64" level="notice" type="event" subtype="system" logdesc="Admin login successful" status="success" srcip="192.168.236.1" srcport=58914 method="https" user="admin"'
            ),
            NormalizedLogEntry(
                timestamp=_ts(20),
                host="192.168.236.99",
                vendor="fortinet_fortios",
                severity="INFO",
                subsystem="SYSTEM",
                action="PERMITTED",
                src_ip="192.168.236.1",
                src_port=59021,
                dst_ip="192.168.236.99",
                dst_port=22,
                message="InfraSecOps automated SSH compliance audit session initiated",
                raw='date=2026-11-07 time=16:32:50 devname="FGT-VM64" level="information" type="event" subtype="system" logdesc="SSH session opened" srcip="192.168.236.1" user="admin"'
            )
        ]
        return raw_sample
