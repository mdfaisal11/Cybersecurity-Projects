"""
Unified Abstract Data Models & Schema for Multi-Vendor Network Infrastructure.
Provides normalized JSON representations across Cisco, Juniper, Fortinet, Palo Alto, and Arista.
"""

from datetime import datetime, timezone
from typing import Dict, List, Optional, Any, Union
from pydantic import BaseModel, Field
from secops.config import Vendor, Severity, ComplianceStandard


class DeviceMetadata(BaseModel):
    hostname: str = "unknown-device"
    vendor: Vendor = Vendor.GENERIC
    os_family: str = "unknown"
    os_version: str = "unknown"
    model: str = "unknown"
    serial_number: Optional[str] = None
    ip_address: Optional[str] = None
    audit_timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    config_hash_sha256: Optional[str] = None


class AdministrativeAccess(BaseModel):
    ssh_enabled: bool = False
    ssh_version: Optional[str] = None
    telnet_enabled: bool = False
    http_server_enabled: bool = False
    https_server_enabled: bool = False
    snmp_enabled: bool = False
    snmp_versions: List[str] = Field(default_factory=list)
    snmp_community_strings: List[Dict[str, str]] = Field(default_factory=list)  # e.g. [{"name": "public", "access": "ro"}]
    weak_password_algorithms: List[str] = Field(default_factory=list)  # e.g. "type 7", "md5"
    exec_timeout_configured: bool = False
    exec_timeout_minutes: Optional[int] = None
    aaa_new_model: bool = False
    aaa_authentication_login: Optional[str] = None
    banner_login_present: bool = False
    banner_motd_present: bool = False
    local_users: List[Dict[str, Any]] = Field(default_factory=list)
    vty_access_class_applied: bool = False


class CryptographicPolicies(BaseModel):
    weak_ciphers_permitted: List[str] = Field(default_factory=list)
    ssl_tls_min_version: Optional[str] = None
    rsa_key_size_bits: Optional[int] = None
    ipsec_proposals: List[Dict[str, Any]] = Field(default_factory=list)
    ike_proposals: List[Dict[str, Any]] = Field(default_factory=list)
    weak_hashes_detected: List[str] = Field(default_factory=list)  # DES, 3DES, MD5, SHA1


class FirewallRule(BaseModel):
    rule_id: str
    name: Optional[str] = None
    action: str  # permit / deny
    source_zones: List[str] = Field(default_factory=list)
    destination_zones: List[str] = Field(default_factory=list)
    source_networks: List[str] = Field(default_factory=list)
    destination_networks: List[str] = Field(default_factory=list)
    services: List[str] = Field(default_factory=list)
    is_any_to_any: bool = False
    is_shadowed: bool = False
    shadowed_by_rule_id: Optional[str] = None
    logging_enabled: bool = False
    description: Optional[str] = None


class FirewallRuleSets(BaseModel):
    acls: List[Dict[str, Any]] = Field(default_factory=list)
    rules: List[FirewallRule] = Field(default_factory=list)
    any_to_any_count: int = 0
    shadowed_rules_count: int = 0
    unlogged_permit_rules_count: int = 0


class InterfaceSecurity(BaseModel):
    total_interfaces: int = 0
    unassigned_shutdown_count: int = 0
    switchport_interfaces: int = 0
    port_security_enabled_count: int = 0
    bpdu_guard_enabled: bool = False
    root_guard_enabled: bool = False
    storm_control_enabled_count: int = 0
    dhcp_snooping_enabled: bool = False
    arp_inspection_enabled: bool = False
    interfaces: List[Dict[str, Any]] = Field(default_factory=list)


class SystemLogging(BaseModel):
    syslog_servers: List[str] = Field(default_factory=list)
    logging_buffered_enabled: bool = False
    logging_buffered_size: Optional[int] = None
    logging_trap_level: Optional[str] = None
    ntp_servers: List[str] = Field(default_factory=list)
    ntp_authenticated: bool = False
    timezone_configured: bool = False
    audit_trail_enabled: bool = False


class RoutingResilience(BaseModel):
    management_vrf_present: bool = False
    default_route_present: bool = False
    default_route_next_hop: Optional[str] = None
    bgp_neighbors: List[Dict[str, Any]] = Field(default_factory=list)
    bgp_auth_configured: bool = False
    urpf_enabled_count: int = 0
    static_routes: List[Dict[str, Any]] = Field(default_factory=list)


class NormalizedDeviceState(BaseModel):
    """
    Standardized abstract data model across all vendor configurations.
    """
    metadata: DeviceMetadata
    administrative_access: AdministrativeAccess = Field(default_factory=AdministrativeAccess)
    cryptographic_policies: CryptographicPolicies = Field(default_factory=CryptographicPolicies)
    firewall_rulesets: FirewallRuleSets = Field(default_factory=FirewallRuleSets)
    interface_security: InterfaceSecurity = Field(default_factory=InterfaceSecurity)
    system_logging: SystemLogging = Field(default_factory=SystemLogging)
    routing_resilience: RoutingResilience = Field(default_factory=RoutingResilience)
    raw_config_lines: int = 0


class VulnerabilityFinding(BaseModel):
    id: str
    title: str
    category: str
    severity: Severity
    description: str
    remediation_rationale: str
    cis_benchmark_ref: Optional[str] = None
    nist_control_ref: Optional[str] = None
    pci_dss_ref: Optional[str] = None
    cve_ref: Optional[str] = None
    evidence: str
    vendor: Vendor


class TripartitePlaybook(BaseModel):
    """
    Every remediation MUST produce 3 distinct components:
    1. Audit/Verification Task
    2. Remediation Fix Task
    3. Deterministic Rollback Task
    """
    vulnerability_id: str
    audit_task_yaml: str
    remediation_task_yaml: str
    rollback_task_yaml: str


class BlastRadiusReport(BaseModel):
    score: str  # LOW, MEDIUM, HIGH, CRITICAL
    numerical_risk: int = Field(ge=0, le=100)
    risks: List[str] = Field(default_factory=list)
    safe_to_execute: bool = True
    mitigation_recommendations: List[str] = Field(default_factory=list)


class RemediationPlan(BaseModel):
    plan_id: str
    device_id: str
    findings: List[VulnerabilityFinding]
    playbook_components: List[TripartitePlaybook]
    full_remediation_playbook: str
    full_rollback_playbook: str
    full_audit_playbook: str
    blast_radius: BlastRadiusReport
    approval_status: str = "PENDING_REVIEW"  # PENDING_REVIEW, APPROVED, REJECTED
    approved_by: Optional[str] = None
    approval_timestamp: Optional[datetime] = None
    integrity_sha256: str
    git_diff_preview: str
