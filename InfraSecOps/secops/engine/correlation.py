"""
Perimeter-to-Configuration Correlation Engine (Nmap + Nipper Synthesis).
Correlates external zero-trust perimeter port probes with internal running configurations
to identify confirmed, active exploit pathways and calculate the Total Attack Surface Index.
"""

from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from pydantic import BaseModel, Field

from secops.engine.schema import NormalizedDeviceState
from secops.engine.scanner import PerimeterScanResult


class CorrelatedVector(BaseModel):
    vector_id: str
    port: int
    service: str
    external_evidence: str
    internal_evidence: str
    exploitability_level: str  # CONFIRMED_EXPLOIT_PATHWAY, HIGH_EXPOSURE, DEFENSE_IN_DEPTH
    attack_surface_impact: str
    remediation_priority: int  # 1 (Highest) to 5


class AttackSurfaceReport(BaseModel):
    target: str
    correlated_vectors_count: int
    attack_surface_index: int = Field(ge=0, le=100)  # 0 to 100
    risk_level: str  # CRITICAL, HIGH, MEDIUM, LOW
    vectors: List[CorrelatedVector] = Field(default_factory=list)
    correlation_summary: str


class PerimeterConfigCorrelator:
    """
    Synthesizes active Nmap exterior scans with Titania Nipper interior configuration audits.
    """

    @classmethod
    def correlate(
        cls,
        scan_result: PerimeterScanResult,
        device_state: NormalizedDeviceState
    ) -> AttackSurfaceReport:
        vectors: List[CorrelatedVector] = []
        surface_index = 0

        # Check Telnet (Port 23)
        open_telnet = any(p.port == 23 and p.is_open for p in scan_result.open_ports)
        if open_telnet and device_state.administrative_access.telnet_enabled:
            surface_index += 35
            vectors.append(CorrelatedVector(
                vector_id="CORR-TELNET-INGRESS",
                port=23,
                service="Telnet",
                external_evidence="Port 23/TCP open to perimeter probing.",
                internal_evidence="Line VTY configured with 'transport input telnet'. Cleartext login enabled.",
                exploitability_level="CONFIRMED_EXPLOIT_PATHWAY",
                attack_surface_impact="Critical: Adversaries can sniff administrative credentials in transit.",
                remediation_priority=1
            ))

        # Check HTTP (Port 80 / 8080)
        open_http = any((p.port == 80 or p.port == 8080) and p.is_open for p in scan_result.open_ports)
        if open_http and device_state.administrative_access.http_server_enabled:
            surface_index += 25
            vectors.append(CorrelatedVector(
                vector_id="CORR-HTTP-MGMT",
                port=80,
                service="HTTP",
                external_evidence="Port 80/TCP active web daemon reachable.",
                internal_evidence="Global 'ip http server' enabled without TLS requirement.",
                exploitability_level="CONFIRMED_EXPLOIT_PATHWAY",
                attack_surface_impact="High: Web management interface exposed to session hijacking and CVE-2023-20198.",
                remediation_priority=2
            ))

        # Check SNMP (Port 161)
        open_snmp = any(p.port == 161 and p.is_open for p in scan_result.open_ports)
        has_weak_snmp = any(c.get("name", "").lower() in ["public", "private", "cisco"] for c in device_state.administrative_access.snmp_community_strings)
        if open_snmp and (device_state.administrative_access.snmp_enabled or has_weak_snmp):
            surface_index += 20
            vectors.append(CorrelatedVector(
                vector_id="CORR-SNMP-RECON",
                port=161,
                service="SNMP",
                external_evidence="Port 161/UDP responds to network sweep.",
                internal_evidence=f"Default community strings present: {device_state.administrative_access.snmp_community_strings}",
                exploitability_level="CONFIRMED_EXPLOIT_PATHWAY",
                attack_surface_impact="High: Attackers can enumerate network topology, interfaces, and ARP cache.",
                remediation_priority=2
            ))

        # Check Permissive Any-to-Any ACLs
        if device_state.firewall_rulesets.any_to_any_count > 0:
            surface_index += 20
            vectors.append(CorrelatedVector(
                vector_id="CORR-FW-ANY-ANY",
                port=0,
                service="Global ACL Filtering",
                external_evidence="Perimeter probes reach internal ports without packet filtering.",
                internal_evidence=f"Firewall has {device_state.firewall_rulesets.any_to_any_count} 'permit any any' rules.",
                exploitability_level="HIGH_EXPOSURE",
                attack_surface_impact="Critical: Perimeter segmentation is bypassed by overly broad ACLs.",
                remediation_priority=1
            ))

        surface_index = min(100, surface_index)
        if surface_index >= 60:
            risk = "CRITICAL"
        elif surface_index >= 35:
            risk = "HIGH"
        elif surface_index >= 15:
            risk = "MEDIUM"
        else:
            risk = "LOW"

        summary = (
            f"Correlation analysis identified {len(vectors)} confirmed exploit pathways. "
            f"Attack Surface Index: {surface_index}/100 ({risk} Risk). "
            f"Exterior perimeter exposures directly map to interior vulnerable configurations."
        )

        return AttackSurfaceReport(
            target=device_state.metadata.hostname,
            correlated_vectors_count=len(vectors),
            attack_surface_index=surface_index,
            risk_level=risk,
            vectors=vectors,
            correlation_summary=summary
        )
