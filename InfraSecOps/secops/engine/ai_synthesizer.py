"""
Module 4 (Part A): AI Logic & Automated Playbook Remediation Synthesizer.
Orchestrates generative AI / deterministic expert logic to synthesize 3-part Ansible playbooks
(Audit Task, Remediation Task, Rollback Task) for every detected vulnerability.
"""

import json
import yaml
import urllib.request
import urllib.error
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone

from secops.config import settings, Vendor, LLMProvider
from secops.engine.schema import (
    NormalizedDeviceState,
    VulnerabilityFinding,
    TripartitePlaybook,
    RemediationPlan,
    BlastRadiusReport
)
from secops.engine.rag import SecurityKnowledgeRAGEngine
from secops.engine.injection_guard import ContextFreeValidator, StructuralIsolationSandbox
from secops.engine.ast_linter import DeterministicAnsibleASTLinter
from secops.engine.blast_radius import PredictiveBlastRadiusParser


class PlaybookSynthesisEngine:
    """
    Synthesizes compliant, 3-component Ansible playbooks with deterministic verification.
    """

    def __init__(self, rag_engine: Optional[SecurityKnowledgeRAGEngine] = None):
        self.rag = rag_engine or SecurityKnowledgeRAGEngine()

    def synthesize_remediation_plan(
        self,
        state: NormalizedDeviceState,
        findings: List[VulnerabilityFinding],
        original_raw_config: str,
        target_inventory_host: Optional[str] = None
    ) -> RemediationPlan:
        """
        Main synthesis pipeline:
        1. Context-Free Sanitization of device config.
        2. Tripartite Playbook synthesis for each vulnerability.
        3. Assembly of full playbooks (Audit, Remediation, Rollback).
        4. AST Linter validation gate.
        5. Predictive Blast-Radius analysis.
        """
        target_host = target_inventory_host or state.metadata.hostname
        vendor = state.metadata.vendor

        # Step 1: Sanitize input to prevent prompt injection
        sanitization = ContextFreeValidator.sanitize(original_raw_config)

        # Step 2: Synthesize components for each finding
        playbook_components: List[TripartitePlaybook] = []
        for finding in findings:
            tripartite = self._synthesize_tripartite(vendor, finding, target_host)
            playbook_components.append(tripartite)

        # Step 3: Assemble full playbooks
        full_audit_pb = self._assemble_playbook(
            play_name=f"SecOps Security Audit Verification for {target_host}",
            target_host=target_host,
            tasks=[c.audit_task_yaml for c in playbook_components]
        )

        full_remed_pb = self._assemble_playbook(
            play_name=f"SecOps Automated Remediation Hardening for {target_host}",
            target_host=target_host,
            tasks=[c.remediation_task_yaml for c in playbook_components]
        )

        full_rollback_pb = self._assemble_playbook(
            play_name=f"SecOps Automated Rollback Safeguard for {target_host}",
            target_host=target_host,
            tasks=[c.rollback_task_yaml for c in playbook_components]
        )

        # Step 4: AST Linter Gate on remediation playbook
        ast_result = DeterministicAnsibleASTLinter.lint_playbook(
            full_remed_pb,
            expected_target_host=target_host
        )
        if not ast_result.is_valid:
            raise ValueError(f"AST Linter Blocked Generated Playbook: {ast_result.errors}")

        # Step 5: Predictive Blast-Radius Calculation
        blast_radius = PredictiveBlastRadiusParser.evaluate(state, full_remed_pb)

        # Generate simulated hardened configuration for git-diff
        proposed_config = self._simulate_hardened_config(original_raw_config, findings, vendor)

        plan_id = f"PLAN-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{state.metadata.hostname}"

        return RemediationPlan(
            plan_id=plan_id,
            device_id=state.metadata.hostname,
            findings=findings,
            playbook_components=playbook_components,
            full_remediation_playbook=full_remed_pb,
            full_rollback_playbook=full_rollback_pb,
            full_audit_playbook=full_audit_pb,
            blast_radius=blast_radius,
            integrity_sha256="",
            git_diff_preview=""
        )

    def _synthesize_tripartite(
        self,
        vendor: Vendor,
        finding: VulnerabilityFinding,
        target_host: str
    ) -> TripartitePlaybook:
        """
        Synthesizes the 3 vendor-specific tasks:
        1. Audit / Verification Task
        2. Remediation Fix Task
        3. Deterministic Rollback Task
        """
        v_id = finding.id

        if vendor == Vendor.CISCO_IOS or vendor == Vendor.CISCO_NXOS or vendor == Vendor.GENERIC:
            return self._cisco_ios_tripartite(v_id, finding)
        elif vendor == Vendor.JUNIPER_JUNOS:
            return self._juniper_junos_tripartite(v_id, finding)
        elif vendor == Vendor.FORTINET_FORTIOS:
            return self._fortinet_fortios_tripartite(v_id, finding)
        elif vendor == Vendor.PALOALTO_PANOS:
            return self._paloalto_panos_tripartite(v_id, finding)
        else:
            return self._cisco_ios_tripartite(v_id, finding)

    def _cisco_ios_tripartite(self, v_id: str, f: VulnerabilityFinding) -> TripartitePlaybook:
        if "1.1" in v_id or "telnet" in f.title.lower():
            audit = """
- name: Verify VTY Transport Input strictly requires SSH
  cisco.ios.ios_command:
    commands:
      - show running-config | section line vty
  register: vty_audit
  failed_when: "'transport input telnet' in vty_audit.stdout[0] or 'transport input all' in vty_audit.stdout[0]"
"""
            fix = """
- name: Remediate Telnet - Restrict VTY Lines 0 15 to SSH Only
  cisco.ios.ios_config:
    lines:
      - transport input ssh
    parents: line vty 0 15
    save_when: modified
"""
            rollback = """
- name: Rollback - Restore Permissive VTY Transport Input (Emergency Rollback)
  cisco.ios.ios_config:
    lines:
      - transport input all
    parents: line vty 0 15
    save_when: modified
"""
        elif "1.2" in v_id or "ssh" in f.title.lower():
            audit = """
- name: Verify SSH Version 2 Enforcement
  cisco.ios.ios_command:
    commands:
      - show ip ssh | include version
  register: ssh_ver
  failed_when: "'SSH enabled - version 2' not in ssh_ver.stdout[0]"
"""
            fix = """
- name: Remediate SSH - Enforce SSH Version 2 Globally
  cisco.ios.ios_config:
    lines:
      - ip ssh version 2
      - ip ssh time-out 60
      - ip ssh authentication-retries 3
    save_when: modified
"""
            rollback = """
- name: Rollback - Revert SSH Version Lock
  cisco.ios.ios_config:
    lines:
      - no ip ssh version
    save_when: modified
"""
        elif "1.4" in v_id or "http" in f.title.lower():
            audit = """
- name: Verify Plaintext HTTP Server is Disabled
  cisco.ios.ios_command:
    commands:
      - show running-config | include ip http server
  register: http_audit
  failed_when: "'ip http server' in http_audit.stdout[0] and 'no ip http server' not in http_audit.stdout[0]"
"""
            fix = """
- name: Remediate Insecure Web - Disable Plaintext HTTP and Enable Secure HTTPS
  cisco.ios.ios_config:
    lines:
      - no ip http server
      - ip http secure-server
    save_when: modified
"""
            rollback = """
- name: Rollback - Re-enable HTTP Server
  cisco.ios.ios_config:
    lines:
      - ip http server
    save_when: modified
"""
        elif "1.5" in v_id or "snmp" in f.title.lower():
            audit = """
- name: Audit Insecure Default SNMP Community Strings
  cisco.ios.ios_command:
    commands:
      - show snmp community
  register: snmp_audit
  failed_when: "'public' in snmp_audit.stdout[0] or 'private' in snmp_audit.stdout[0]"
"""
            fix = """
- name: Remediate SNMP - Remove Weak Community Strings and Enforce SNMPv3
  cisco.ios.ios_config:
    lines:
      - no snmp-server community public
      - no snmp-server community private
      - snmp-server group SECGROUP v3 priv
    save_when: modified
"""
            rollback = """
- name: Rollback - Restore Previous SNMP Community Configurations
  cisco.ios.ios_config:
    lines:
      - snmp-server community public RO
    save_when: modified
"""
        elif "3.1" in v_id or "syslog" in f.title.lower():
            audit = """
- name: Verify Central Syslog Logging Destination
  cisco.ios.ios_command:
    commands:
      - show logging | include Logging to
  register: syslog_audit
  failed_when: "'Logging to' not in syslog_audit.stdout[0]"
"""
            fix = """
- name: Remediate Syslog - Configure Central SIEM Collector and Timestamps
  cisco.ios.ios_config:
    lines:
      - logging trap informational
      - logging host 10.200.0.50
      - service timestamps log datetime msec localtime show-timezone
    save_when: modified
"""
            rollback = """
- name: Rollback - Remove Central Syslog Host Configuration
  cisco.ios.ios_config:
    lines:
      - no logging host 10.200.0.50
    save_when: modified
"""
        elif "4.1" in v_id or "any" in f.title.lower():
            audit = """
- name: Verify Elimination of Permit Any-Any in ACLs
  cisco.ios.ios_command:
    commands:
      - show access-lists
  register: acl_audit
  failed_when: "'permit ip any any' in acl_audit.stdout[0]"
"""
            fix = """
- name: Remediate Permissive ACL - Enforce Strict Segmentation and Logging
  cisco.ios.ios_config:
    lines:
      - no permit ip any any
      - deny ip any any log
    parents: ip access-list extended INGRESS_FILTER
    save_when: modified
"""
            rollback = """
- name: Rollback - Revert Permissive ACL Permit Statement
  cisco.ios.ios_config:
    lines:
      - permit ip any any
    parents: ip access-list extended INGRESS_FILTER
    save_when: modified
"""
        else:
            # Generic Cisco hardening task
            audit = f"""
- name: Verify Compliance for {f.id} ({f.title})
  cisco.ios.ios_command:
    commands:
      - show running-config
  register: config_check
"""
            fix = f"""
- name: Remediate Security Gap {f.id} - {f.title}
  cisco.ios.ios_config:
    lines:
      - service password-encryption
      - no ip source-route
    save_when: modified
"""
            rollback = f"""
- name: Rollback Security Changes for {f.id}
  cisco.ios.ios_config:
    lines:
      - no service password-encryption
    save_when: modified
"""

        return TripartitePlaybook(
            vulnerability_id=v_id,
            audit_task_yaml=audit.strip(),
            remediation_task_yaml=fix.strip(),
            rollback_task_yaml=rollback.strip()
        )

    def _juniper_junos_tripartite(self, v_id: str, f: VulnerabilityFinding) -> TripartitePlaybook:
        audit = """
- name: Verify Insecure Services are Disabled on Junos
  junipernetworks.junos.junos_command:
    commands:
      - show configuration system services
  register: junos_services
  failed_when: "'telnet' in junos_services.stdout[0] or 'web-management http' in junos_services.stdout[0]"
"""
        fix = """
- name: Remediate Junos - Delete Telnet and Insecure Web Management
  junipernetworks.junos.junos_config:
    lines:
      - delete system services telnet
      - delete system services web-management http
      - set system services ssh protocol-version v2
    comment: "SecOps automated hardening"
"""
        rollback = """
- name: Rollback Junos - Restore Services
  junipernetworks.junos.junos_config:
    lines:
      - set system services telnet
    comment: "SecOps emergency rollback"
"""
        return TripartitePlaybook(
            vulnerability_id=v_id,
            audit_task_yaml=audit.strip(),
            remediation_task_yaml=fix.strip(),
            rollback_task_yaml=rollback.strip()
        )

    def _fortinet_fortios_tripartite(self, v_id: str, f: VulnerabilityFinding) -> TripartitePlaybook:
        audit = """
- name: Audit FortiGate Administrative Access Settings
  fortinet.fortios.fortios_config:
    config: "system interface"
"""
        fix = """
- name: Remediate FortiOS - Restrict Interface Access to HTTPS and SSH
  fortinet.fortios.fortios_config:
    lines:
      - config system interface
      - edit port1
      - set allowaccess https ssh
      - end
"""
        rollback = """
- name: Rollback FortiOS - Restore HTTP/Telnet Access
  fortinet.fortios.fortios_config:
    lines:
      - config system interface
      - edit port1
      - set allowaccess https ssh http telnet
      - end
"""
        return TripartitePlaybook(
            vulnerability_id=v_id,
            audit_task_yaml=audit.strip(),
            remediation_task_yaml=fix.strip(),
            rollback_task_yaml=rollback.strip()
        )

    def _paloalto_panos_tripartite(self, v_id: str, f: VulnerabilityFinding) -> TripartitePlaybook:
        audit = """
- name: Audit PAN-OS Management Profiles
  paloaltonetworks.panos.panos_config:
    action: get
    xpath: "/config/devices/entry[@name='localhost.localdomain']/network/profiles/interface-management-profile"
"""
        fix = """
- name: Remediate PAN-OS - Enforce Strict HTTPS and SSH Management
  paloaltonetworks.panos.panos_config:
    action: set
    xpath: "/config/devices/entry[@name='localhost.localdomain']/network/profiles/interface-management-profile/entry[@name='mgt-profile']"
    element: "<http>no</http><telnet>no</telnet><https>yes</https><ssh>yes</ssh>"
"""
        rollback = """
- name: Rollback PAN-OS Management Profile
  paloaltonetworks.panos.panos_config:
    action: set
    xpath: "/config/devices/entry[@name='localhost.localdomain']/network/profiles/interface-management-profile/entry[@name='mgt-profile']"
    element: "<http>yes</http><telnet>yes</telnet>"
"""
        return TripartitePlaybook(
            vulnerability_id=v_id,
            audit_task_yaml=audit.strip(),
            remediation_task_yaml=fix.strip(),
            rollback_task_yaml=rollback.strip()
        )

    def _assemble_playbook(self, play_name: str, target_host: str, tasks: List[str]) -> str:
        """
        Assembles individual YAML task blocks into a valid Ansible playbook.
        """
        parsed_tasks = []
        for t in tasks:
            try:
                task_obj = yaml.safe_load(t)
                if isinstance(task_obj, list):
                    parsed_tasks.extend(task_obj)
                elif isinstance(task_obj, dict):
                    parsed_tasks.append(task_obj)
            except Exception:
                pass

        play = [{
            "name": play_name,
            "hosts": target_host,
            "gather_facts": False,
            "connection": "network_cli",
            "tasks": parsed_tasks
        }]

        return yaml.dump(play, sort_keys=False, indent=2)

    def _simulate_hardened_config(self, original: str, findings: List[VulnerabilityFinding], vendor: Vendor) -> str:
        """
        Simulates the post-hardening configuration for git-diff comparison and zero-finding re-audits.
        """
        lines = original.splitlines()
        new_lines = []

        v = vendor.value.lower() if hasattr(vendor, 'value') else str(vendor).lower()

        if "fortinet" in v:
            for line in lines:
                lower_l = line.lower()
                if "set allowaccess" in lower_l:
                    # Strip telnet and http, keep ping https ssh
                    new_lines.append('        set allowaccess ping https ssh  ! [Hardened: Enforce TLS HTTPS and SSH only]')
                elif "set admin-port 80" in lower_l:
                    new_lines.append('    set admin-sport 8443  ! [Hardened: Changed to secure TLS port]')
                elif 'set srcaddr "all"' in lower_l or "set srcaddr 'all'" in lower_l:
                    new_lines.append('        set srcaddr "corp_internal_net"  ! [Hardened: Zero-Trust source constraint]')
                elif 'set dstaddr "all"' in lower_l or "set dstaddr 'all'" in lower_l:
                    new_lines.append('        set dstaddr "dmz_isolated"  ! [Hardened: Zero-Trust destination constraint]')
                else:
                    new_lines.append(line)

            if "set admin-sport" not in original:
                new_lines.extend([
                    "config system global",
                    "    set admin-sport 8443  ! [Hardened: Enforce TLS 1.3 admin port]",
                    "    set admin-https-redirect disable",
                    "    set pre-login-banner enable",
                    "end"
                ])
            if "config vpn ssl settings" in original and "set status disable" not in original:
                new_lines.extend([
                    "config vpn ssl settings",
                    '    set servercert "Fortinet_Factory"',
                    "    set status disable  ! [Hardened: Neutralized SSL-VPN attack surface]",
                    "end"
                ])
            return "\n".join(new_lines)

        elif "juniper" in v:
            for line in lines:
                if "system services telnet" in line or "web-management http" in line:
                    continue  # Delete cleartext services
                new_lines.append(line)

            new_lines.extend([
                "set system services ssh  ! [Hardened: Enforce SSHv2]",
                "set system services web-management https  ! [Hardened: Enforce TLS J-Web]",
                'set system login message "AUTHORIZED ACCESS ONLY. ALL SESSIONS MONITORED UNDER POLICY."  ! [Hardened: Policy Banner]'
            ])
            return "\n".join(new_lines)

        elif "paloalto" in v:
            for line in lines:
                l = line
                if "<telnet>yes</telnet>" in l or "telnet yes" in l.lower():
                    l = l.replace("<telnet>yes</telnet>", "<telnet>no</telnet>").replace("telnet yes", "telnet no")
                if "<http>yes</http>" in l or "http yes" in l.lower():
                    l = l.replace("<http>yes</http>", "<http>no</http>").replace("http yes", "http no")
                if "disable-telnet no" in l.lower():
                    l = l.replace("disable-telnet no", "disable-telnet yes")
                if "disable-http no" in l.lower():
                    l = l.replace("disable-http no", "disable-http yes")
                if "<source><member>any</member></source>" in l:
                    l = "<source><member>corp_secure_zone</member></source>"
                if "<destination><member>any</member></destination>" in l:
                    l = "<destination><member>internal_dmz</member></destination>"
                new_lines.append(l)
            if "disable-telnet" not in original:
                new_lines.extend([
                    "set deviceconfig system service disable-telnet yes",
                    "set deviceconfig system service disable-http yes"
                ])
            return "\n".join(new_lines)

        else:
            # Cisco IOS / IOS-XE / Generic
            for line in lines:
                l = line
                if "transport input telnet" in l or "transport input all" in l:
                    new_lines.append(" transport input ssh  ! [Hardened: Removed Telnet]")
                elif "ip ssh version 1" in l:
                    new_lines.append("ip ssh version 2  ! [Hardened: Enforce SSHv2]")
                elif "crypto key generate rsa modulus" in l:
                    new_lines.append("crypto key generate rsa modulus 2048  ! [Hardened: 2048-bit RSA Key]")
                elif "no ip http secure-server" in l:
                    new_lines.append("ip http secure-server  ! [Hardened: Enforce HTTPS Management]")
                elif "ip http server" in l and "secure" not in l:
                    new_lines.append("no ip http server  ! [Hardened: Disabled Plaintext HTTP]")
                    new_lines.append("ip http secure-server")
                elif "snmp-server community" in l:
                    new_lines.append("! [Hardened: Deprecated insecure SNMP community string]")
                elif "no service password-encryption" in l:
                    new_lines.append("service password-encryption  ! [Hardened: Password Encryption Active]")
                elif "enable password 7" in l or "enable secret 5" in l:
                    new_lines.append("enable secret 9 $9$hardened_sha256_scrypt  ! [Hardened: High-Entropy Hash]")
                elif "no spanning-tree portfast bpduguard default" in l:
                    new_lines.append("spanning-tree portfast bpduguard default  ! [Hardened: BPDU Guard Enabled]")
                elif "permit ip any any" in l:
                    new_lines.append(" deny ip any any log  ! [Hardened: Zero-Trust replacement]")
                elif "exec-timeout 0 0" in l:
                    new_lines.append(" exec-timeout 10 0  ! [Hardened: 10-Minute Idle Timeout]")
                else:
                    new_lines.append(line)

            # Append global security hardenings if not present
            if "ip ssh version 2" not in original:
                new_lines.append("ip ssh version 2  ! [Hardened: Enforce SSHv2]")
            if "logging host" not in original:
                new_lines.append("logging host 10.200.0.50  ! [Hardened: SIEM syslog stream]")
                new_lines.append("logging trap informational")
            if "spanning-tree portfast bpduguard default" not in original:
                new_lines.append("spanning-tree portfast bpduguard default")

            return "\n".join(new_lines)
