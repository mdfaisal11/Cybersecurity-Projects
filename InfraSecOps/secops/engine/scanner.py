"""
Module 1 (Part B): Remote / Uncredentialed Perimeter Validation Engine.
Performs safe asynchronous network scanning, banner grabbing, and exposure auditing
to discover open ports, exposed management planes, and zero-trust perimeter gaps.
"""

import socket
import ssl
import subprocess
import shutil
import asyncio
from typing import Dict, List, Any, Optional
from datetime import datetime, timezone
from pydantic import BaseModel, Field

from secops.config import settings, Severity


class PortFinding(BaseModel):
    port: int
    protocol: str = "tcp"
    service_guess: str
    is_open: bool
    banner: Optional[str] = None
    ssl_info: Optional[Dict[str, Any]] = None
    is_management_plane: bool = False
    is_plaintext_insecure: bool = False
    security_flag: Optional[str] = None


class PerimeterScanResult(BaseModel):
    target: str
    target_ip: str
    scan_timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    open_ports: List[PortFinding] = Field(default_factory=list)
    total_ports_probed: int = 0
    exposed_management_services: List[str] = Field(default_factory=list)
    perimeter_risk_score: str = "LOW"  # LOW, MEDIUM, HIGH, CRITICAL
    findings_count: int = 0


class RemotePerimeterScanner:
    """
    Zero-Trust Remote Perimeter Scanner.
    Capable of using native multi-threaded / async Python socket probes
    and banner grabbing, with optional Nmap integration when present.
    """

    SERVICE_PORT_MAP = {
        21: ("FTP", True, True, "CRITICAL: Plaintext File Transfer Protocol exposed"),
        22: ("SSH", True, False, "SSH Management Port exposed to network"),
        23: ("Telnet", True, True, "CRITICAL: Plaintext Telnet daemon exposed! High exploit risk"),
        25: ("SMTP", False, False, "Mail transfer agent open"),
        53: ("DNS", False, False, "DNS resolution service open"),
        69: ("TFTP", True, True, "CRITICAL: Unauthenticated Plaintext TFTP exposed"),
        80: ("HTTP", True, True, "Insecure HTTP management plane exposed without TLS"),
        161: ("SNMP", True, True, "SNMP daemon exposed - potential community string enumeration"),
        162: ("SNMP-Trap", True, False, "SNMP Trap receiver open"),
        179: ("BGP", False, False, "BGP Routing Daemon open to perimeter"),
        389: ("LDAP", True, True, "Unencrypted LDAP directory access exposed"),
        443: ("HTTPS", True, False, "Encrypted HTTPS Web Management/API"),
        514: ("Syslog", False, False, "Syslog listener"),
        636: ("LDAPS", True, False, "Encrypted LDAPS directory access"),
        830: ("Netconf", True, False, "Netconf management port exposed"),
        2222: ("SSH-Alt", True, False, "Alternate SSH management port"),
        7547: ("CWMP-TR069", True, False, "TR-069 CWMP management protocol exposed"),
        8080: ("HTTP-Alt", True, True, "Alternate Plaintext HTTP management open"),
        8443: ("HTTPS-Alt", True, False, "Alternate HTTPS Web Management open"),
    }

    def __init__(self, timeout: float = 1.5):
        self.timeout = timeout
        self.has_nmap = shutil.which("nmap") is not None

    def probe_port_sync(self, host: str, port: int) -> Optional[PortFinding]:
        """
        Synchronously probe a single TCP port and safely grab service banner.
        """
        service_info = self.SERVICE_PORT_MAP.get(port, ("Unknown", False, False, None))
        service_name, is_mgmt, is_plaintext, sec_flag = service_info

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(self.timeout)

        banner = None
        ssl_data = None

        try:
            res = s.connect_ex((host, port))
            if res != 0:
                s.close()
                return None

            # Port is open, attempt banner grab
            try:
                # If HTTPS / SSL port, attempt TLS handshake
                if port in [443, 8443, 636]:
                    context = ssl.create_default_context()
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                    with context.wrap_socket(s, server_hostname=host) as ssock:
                        cert = ssock.getpeercert()
                        cipher = ssock.cipher()
                        ssl_data = {
                            "cipher": cipher,
                            "version": ssock.version()
                        }
                        banner = f"TLS Protocol: {ssock.version()} Cipher: {cipher[0] if cipher else 'N/A'}"
                else:
                    # Generic banner grab
                    s.settimeout(1.0)
                    if port == 80 or port == 8080:
                        s.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
                    raw = s.recv(1024)
                    if raw:
                        banner = raw.decode("utf-8", errors="ignore").strip().splitlines()[0][:120]
            except Exception:
                pass
            finally:
                s.close()

            return PortFinding(
                port=port,
                protocol="tcp",
                service_guess=service_name,
                is_open=True,
                banner=banner,
                ssl_info=ssl_data,
                is_management_plane=is_mgmt,
                is_plaintext_insecure=is_plaintext,
                security_flag=sec_flag
            )
        except Exception:
            return None

    def scan_host(self, host: str, ports: Optional[List[int]] = None) -> PerimeterScanResult:
        """
        Executes perimeter scan against target host.
        """
        ports_to_scan = ports or settings.default_ports

        # Resolve IP
        try:
            ip = socket.gethostbyname(host)
        except socket.gaierror:
            ip = host

        open_findings: List[PortFinding] = []
        exposed_mgmt: List[str] = []

        for p in ports_to_scan:
            finding = self.probe_port_sync(ip, p)
            if finding and finding.is_open:
                open_findings.append(finding)
                if finding.is_management_plane:
                    exposed_mgmt.append(f"{finding.service_guess} (Port {finding.port})")

        # Determine perimeter risk score
        risk = "LOW"
        has_critical = any(f.is_plaintext_insecure for f in open_findings)
        if has_critical:
            risk = "CRITICAL"
        elif len(exposed_mgmt) > 0:
            risk = "HIGH"
        elif len(open_findings) > 0:
            risk = "MEDIUM"

        return PerimeterScanResult(
            target=host,
            target_ip=ip,
            open_ports=open_findings,
            total_ports_probed=len(ports_to_scan),
            exposed_management_services=exposed_mgmt,
            perimeter_risk_score=risk,
            findings_count=len(open_findings)
        )
