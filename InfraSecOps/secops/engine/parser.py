"""
Module 2: Agnostic State Parsing & Transformation Layer.
Ingests unstructured multi-vendor configuration outputs (Cisco, Juniper, Fortinet,
Palo Alto, Arista) and transforms them into strict NormalizedDeviceState models.
"""

import re
import hashlib
from typing import Dict, Any, List, Optional
from secops.config import Vendor
from secops.engine.schema import (
    NormalizedDeviceState,
    DeviceMetadata,
    AdministrativeAccess,
    CryptographicPolicies,
    FirewallRuleSets,
    FirewallRule,
    InterfaceSecurity,
    SystemLogging,
    RoutingResilience
)


class BaseVendorParser:
    """Base class for multi-vendor config parsing."""

    def __init__(self, raw_config: str):
        self.raw_config = raw_config
        self.lines = [line.strip() for line in raw_config.splitlines() if line.strip() and not line.strip().startswith("!")]

    def parse(self) -> NormalizedDeviceState:
        raise NotImplementedError


class CiscoIOSParser(BaseVendorParser):
    """Parses Cisco IOS/IOS-XE/NX-OS configurations."""

    def parse(self) -> NormalizedDeviceState:
        meta = self._parse_metadata()
        admin = self._parse_admin()
        crypto = self._parse_crypto()
        firewall = self._parse_firewall()
        iface = self._parse_interfaces()
        logging = self._parse_logging()
        routing = self._parse_routing()

        return NormalizedDeviceState(
            metadata=meta,
            administrative_access=admin,
            cryptographic_policies=crypto,
            firewall_rulesets=firewall,
            interface_security=iface,
            system_logging=logging,
            routing_resilience=routing,
            raw_config_lines=len(self.lines)
        )

    def _parse_metadata(self) -> DeviceMetadata:
        hostname = "cisco-device"
        version = "unknown"
        for line in self.lines:
            m_host = re.match(r"^hostname\s+(\S+)", line, re.IGNORECASE)
            if m_host:
                hostname = m_host.group(1)
            m_ver = re.match(r"^version\s+([0-9\.\(\)\w]+)", line, re.IGNORECASE)
            if m_ver:
                version = m_ver.group(1)

        return DeviceMetadata(
            hostname=hostname,
            vendor=Vendor.CISCO_IOS,
            os_family="IOS-XE",
            os_version=version,
            model="Cisco Hardware/Catalyst",
            config_hash_sha256=hashlib.sha256(self.raw_config.encode()).hexdigest()
        )

    def _parse_admin(self) -> AdministrativeAccess:
        admin = AdministrativeAccess()
        config_text = self.raw_config.lower()

        # SSH & Telnet
        admin.ssh_enabled = "ip ssh" in config_text or "transport input ssh" in config_text
        m_ssh_ver = re.search(r"ip ssh version (\d+)", config_text)
        if m_ssh_ver:
            admin.ssh_version = m_ssh_ver.group(1)
        
        # Telnet enabled check on VTY
        if "transport input telnet" in config_text or "transport input all" in config_text:
            admin.telnet_enabled = True
        elif "transport input none" in config_text:
            admin.telnet_enabled = False
        elif "transport input" not in config_text and "line vty" in config_text:
            # Default Cisco IOS line vty allows Telnet!
            admin.telnet_enabled = True

        # HTTP Server
        admin.http_server_enabled = "ip http server" in config_text and "no ip http server" not in config_text
        admin.https_server_enabled = "ip http secure-server" in config_text

        # SNMP
        for line in self.lines:
            if line.lower().startswith("snmp-server community"):
                admin.snmp_enabled = True
                parts = line.split()
                if len(parts) >= 3:
                    comm_str = parts[2]
                    access = parts[3] if len(parts) > 3 else "RO"
                    admin.snmp_community_strings.append({"name": comm_str, "access": access})
            if "snmp-server group" in line.lower() and "v3" in line.lower():
                admin.snmp_versions.append("v3")

        # Weak Passwords
        if "enable password " in config_text or re.search(r"password 7\s+", config_text):
            admin.weak_password_algorithms.append("Cisco Type 7 (Reversible XOR)")
        if re.search(r"secret 5\s+", config_text):
            admin.weak_password_algorithms.append("Cisco Type 5 (Weak MD5)")

        # AAA
        admin.aaa_new_model = "aaa new-model" in config_text
        if "aaa authentication login" in config_text:
            admin.aaa_authentication_login = "Configured"

        # Banners
        admin.banner_login_present = "banner login" in config_text
        admin.banner_motd_present = "banner motd" in config_text

        # Exec Timeout
        m_timeout = re.search(r"exec-timeout\s+(\d+)\s+(\d+)", config_text)
        if m_timeout:
            admin.exec_timeout_configured = True
            admin.exec_timeout_minutes = int(m_timeout.group(1))

        # VTY ACL
        admin.vty_access_class_applied = "access-class" in config_text

        return admin

    def _parse_crypto(self) -> CryptographicPolicies:
        crypto = CryptographicPolicies()
        config_text = self.raw_config.lower()

        # Check weak hashes
        if "hash md5" in config_text or "encr des" in config_text or "encr 3des" in config_text:
            crypto.weak_hashes_detected.append("DES/3DES/MD5 detected in IPSec/IKE")
        if "crypto key generate rsa modulus 512" in config_text or "crypto key generate rsa modulus 768" in config_text:
            crypto.rsa_key_size_bits = 512
            crypto.weak_ciphers_permitted.append("Sub-1024-bit RSA Key")
        elif "modulus 1024" in config_text:
            crypto.rsa_key_size_bits = 1024
        elif "modulus 2048" in config_text or "modulus 4096" in config_text:
            crypto.rsa_key_size_bits = 2048

        return crypto

    def _parse_firewall(self) -> FirewallRuleSets:
        fw = FirewallRuleSets()
        rule_idx = 1
        current_acl = None

        acl_header_pattern = re.compile(
            r"^ip\s+access-list\s+(?:extended\s+|standard\s+)?(\S+)",
            re.IGNORECASE
        )
        acl_entry_pattern = re.compile(
            r"^(permit|deny)\s+(.*)",
            re.IGNORECASE
        )
        num_acl_pattern = re.compile(
            r"^access-list\s+(\d+)\s+(permit|deny)\s+(.*)",
            re.IGNORECASE
        )

        for line in self.lines:
            # Check for header
            m_header = acl_header_pattern.match(line)
            if m_header:
                current_acl = m_header.group(1)
                continue

            # Check if block exited
            if line.startswith("interface ") or line.startswith("line ") or line.startswith("router ") or line.startswith("snmp-server "):
                current_acl = None

            acl_name = None
            action = None
            body = None

            m_num = num_acl_pattern.match(line)
            if m_num:
                acl_name = m_num.group(1)
                action = m_num.group(2).lower()
                body = m_num.group(3).strip()
            elif current_acl:
                m_entry = acl_entry_pattern.match(line)
                if m_entry:
                    acl_name = current_acl
                    action = m_entry.group(1).lower()
                    body = m_entry.group(2).strip()

            if acl_name and action and body:
                is_any = (action == "permit" and "any any" in body.lower()) or (action == "permit" and body.lower() == "any") or "permit ip any any" in f"{action} {body}".lower()
                has_log = "log" in body.lower()

                rule = FirewallRule(
                    rule_id=f"ACL-{acl_name}-{rule_idx}",
                    name=acl_name,
                    action=action,
                    source_networks=["any" if "any" in body.lower() else "specific"],
                    destination_networks=["any" if "any any" in body.lower() else "specific"],
                    is_any_to_any=is_any,
                    logging_enabled=has_log,
                    description=line
                )
                fw.rules.append(rule)
                if is_any:
                    fw.any_to_any_count += 1
                if action == "permit" and not has_log:
                    fw.unlogged_permit_rules_count += 1
                rule_idx += 1

        # Check for shadowed rules
        # If permit any any precedes any other rule in the same ACL
        seen_permit_any: Dict[str, str] = {}
        for r in fw.rules:
            if r.name in seen_permit_any:
                r.is_shadowed = True
                r.shadowed_by_rule_id = seen_permit_any[r.name]
                fw.shadowed_rules_count += 1
            elif r.is_any_to_any and r.action == "permit":
                seen_permit_any[r.name or "default"] = r.rule_id

        return fw

    def _parse_interfaces(self) -> InterfaceSecurity:
        iface = InterfaceSecurity()
        config_text = self.raw_config.lower()

        # Port security & Spanning Tree
        iface.port_security_enabled_count = len(re.findall(r"switchport port-security", config_text))
        iface.bpdu_guard_enabled = "spanning-tree portfast bpduguard default" in config_text or "spanning-tree bpduguard enable" in config_text
        iface.root_guard_enabled = "spanning-tree guard root" in config_text
        iface.dhcp_snooping_enabled = "ip dhcp snooping" in config_text
        iface.arp_inspection_enabled = "ip arp inspection" in config_text

        # Count total interfaces
        iface_matches = re.findall(r"^interface\s+([A-Za-z0-9\/\.\-]+)", self.raw_config, re.MULTILINE)
        iface.total_interfaces = len(iface_matches)
        
        # Shutdown interfaces
        shutdown_count = len(re.findall(r"^\s+shutdown", self.raw_config, re.MULTILINE))
        iface.unassigned_shutdown_count = shutdown_count

        return iface

    def _parse_logging(self) -> SystemLogging:
        logging = SystemLogging()
        config_text = self.raw_config.lower()

        # Syslog servers
        syslogs = re.findall(r"logging host\s+(\S+)|logging\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", self.raw_config)
        for s in syslogs:
            logging.syslog_servers.append(s[0] or s[1])

        logging.logging_buffered_enabled = "logging buffered" in config_text
        logging.ntp_authenticated = "ntp authenticate" in config_text
        
        ntp_servers = re.findall(r"ntp server\s+(\S+)", self.raw_config)
        logging.ntp_servers = ntp_servers

        logging.timezone_configured = "clock timezone" in config_text
        logging.audit_trail_enabled = "archive" in config_text and "log config" in config_text

        return logging

    def _parse_routing(self) -> RoutingResilience:
        routing = RoutingResilience()
        config_text = self.raw_config.lower()

        # Management VRF
        routing.management_vrf_present = "ip vrf mgmt" in config_text or "vrf definition mgmt" in config_text or "vrf forwarding mgmt" in config_text

        # Default route
        m_def = re.search(r"ip route\s+0\.0\.0\.0\s+0\.0\.0\.0\s+(\S+)", self.raw_config)
        if m_def:
            routing.default_route_present = True
            routing.default_route_next_hop = m_def.group(1)

        # BGP
        if "router bgp" in config_text:
            routing.bgp_auth_configured = "password" in config_text

        return routing


class JuniperJunosParser(BaseVendorParser):
    """Parses Juniper Junos configurations (hierarchical or set-style)."""

    def parse(self) -> NormalizedDeviceState:
        meta = self._parse_metadata()
        admin = self._parse_admin()
        crypto = self._parse_crypto()
        firewall = self._parse_firewall()
        iface = self._parse_interfaces()
        logging = self._parse_logging()
        routing = self._parse_routing()

        return NormalizedDeviceState(
            metadata=meta,
            administrative_access=admin,
            cryptographic_policies=crypto,
            firewall_rulesets=firewall,
            interface_security=iface,
            system_logging=logging,
            routing_resilience=routing,
            raw_config_lines=len(self.lines)
        )

    def _parse_metadata(self) -> DeviceMetadata:
        hostname = "junos-device"
        for line in self.lines:
            m_host = re.search(r"host-name\s+(\S+);", line)
            if m_host:
                hostname = m_host.group(1)

        return DeviceMetadata(
            hostname=hostname,
            vendor=Vendor.JUNIPER_JUNOS,
            os_family="Junos OS",
            os_version="18.x/20.x",
            model="Juniper MX/SRX/EX",
            config_hash_sha256=hashlib.sha256(self.raw_config.encode()).hexdigest()
        )

    def _parse_admin(self) -> AdministrativeAccess:
        admin = AdministrativeAccess()
        text = self.raw_config.lower()

        admin.ssh_enabled = "system services ssh" in text or "ssh {" in text or "ssh;" in text
        admin.telnet_enabled = "system services telnet" in text or "telnet {" in text or "telnet;" in text
        admin.http_server_enabled = "system services web-management http" in text or "http;" in text or bool(re.search(r'web-management\s*\{[^}]*\bhttp\b[^\w-]', text))
        admin.https_server_enabled = "system services web-management https" in text or "https;" in text or ("web-management" in text and "https" in text)
        admin.snmp_enabled = "snmp {" in text or "set snmp" in text or "snmp" in text

        # Check community strings
        for comm in re.findall(r"community\s+(\S+)", text):
            admin.snmp_community_strings.append({"name": comm.replace(";", ""), "access": "rw" if "authorization read-write" in text else "ro"})

        admin.banner_login_present = "login message" in text
        return admin

    def _parse_crypto(self) -> CryptographicPolicies:
        crypto = CryptographicPolicies()
        text = self.raw_config.lower()
        if "ciphers [" in text and "des" in text:
            crypto.weak_ciphers_permitted.append("DES cipher allowed in Junos SSH")
        return crypto

    def _parse_firewall(self) -> FirewallRuleSets:
        fw = FirewallRuleSets()
        text = self.raw_config.lower()
        # SRX security policies or stateless filters
        if "policy" in text and "then permit" in text and "source-address any" in text and "destination-address any" in text:
            rule = FirewallRule(
                rule_id="SRX-POL-ANY-ANY",
                name="default-permit-any",
                action="permit",
                source_networks=["any"],
                destination_networks=["any"],
                is_any_to_any=True,
                logging_enabled="then log" in text,
                description="SRX security policy permit any-to-any"
            )
            fw.rules.append(rule)
            fw.any_to_any_count += 1
        return fw

    def _parse_interfaces(self) -> InterfaceSecurity:
        iface = InterfaceSecurity()
        text = self.raw_config.lower()
        iface.bpdu_guard_enabled = "bpdu-block" in text
        iface.total_interfaces = len(re.findall(r"interfaces\s+([a-z0-9\/\-]+)", text))
        return iface

    def _parse_logging(self) -> SystemLogging:
        logging = SystemLogging()
        text = self.raw_config.lower()
        syslogs = re.findall(r"host\s+(\S+)\s+{", text)
        logging.syslog_servers = [s.strip(";") for s in syslogs]
        logging.ntp_servers = [s.strip(";") for s in re.findall(r"ntp server\s+(\S+)", text)]
        return logging

    def _parse_routing(self) -> RoutingResilience:
        routing = RoutingResilience()
        text = self.raw_config.lower()
        routing.management_vrf_present = "routing-instances mgmt" in text
        return routing


class FortinetFortiOSParser(BaseVendorParser):
    """Parses Fortinet FortiOS configuration syntax."""

    def parse(self) -> NormalizedDeviceState:
        hostname = "fortigate-unit"
        for line in self.lines:
            m = re.search(r'set hostname\s+["\']?([^"\'\s]+)["\']?', line)
            if m:
                hostname = m.group(1)

        # Detect FortiOS version from config header (e.g., #config-version=FGVM64-8.0.2-FW-build0251-260928)
        os_version = "7.x"
        ver_match = re.search(r'#config-version=(?:FG\w*)-([0-9.]+)', self.raw_config)
        if ver_match:
            os_version = ver_match.group(1)
        else:
            ver_match = re.search(r'FortiOS\s+v?([0-9.]+)', self.raw_config, re.IGNORECASE)
            if ver_match:
                os_version = ver_match.group(1)

        meta = DeviceMetadata(
            hostname=hostname,
            vendor=Vendor.FORTINET_FORTIOS,
            os_family="FortiOS",
            os_version=os_version,
            model="FortiGate Firewall",
            config_hash_sha256=hashlib.sha256(self.raw_config.encode()).hexdigest()
        )

        admin = AdministrativeAccess()
        crypto = CryptographicPolicies()
        fw = FirewallRuleSets()
        iface = InterfaceSecurity()
        logging = SystemLogging()
        routing = RoutingResilience()

        clean_lines = [re.sub(r'[!#].*$', '', line).strip() for line in self.lines]
        clean_text = "\n".join(clean_lines).lower()

        # Admin access - word boundaries prevent 'https' from triggering 'http'
        admin.telnet_enabled = bool(re.search(r'set\s+allowaccess\b[^\n]*\btelnet\b', clean_text))
        has_http_allowaccess = bool(re.search(r'set\s+allowaccess\b[^\n]*\bhttp\b(?!s)', clean_text))
        has_global_http = "set admin-http enable" in clean_text
        admin.http_server_enabled = has_http_allowaccess or has_global_http
        admin.ssh_enabled = bool(re.search(r'set\s+allowaccess\b[^\n]*\bssh\b', clean_text))
        admin.https_server_enabled = bool(re.search(r'set\s+allowaccess\b[^\n]*\bhttps\b', clean_text))
        admin.snmp_enabled = "config system snmp" in clean_text

        # Check firewall policy any-any
        # FortiOS policies: set srcaddr "all", set dstaddr "all", set action accept
        policies = re.findall(r"edit\s+(\d+).*?set srcaddr\s+\"all\".*?set dstaddr\s+\"all\".*?set action\s+accept", self.raw_config, re.DOTALL | re.IGNORECASE)
        for p_id in policies:
            rule = FirewallRule(
                rule_id=f"Forti-Policy-{p_id}",
                name=f"Policy_{p_id}",
                action="permit",
                source_networks=["all"],
                destination_networks=["all"],
                is_any_to_any=True,
                logging_enabled="set logtraffic all" in self.raw_config,
                description=f"FortiOS Policy {p_id} permits all-to-all"
            )
            fw.rules.append(rule)
            fw.any_to_any_count += 1

        return NormalizedDeviceState(
            metadata=meta,
            administrative_access=admin,
            cryptographic_policies=crypto,
            firewall_rulesets=fw,
            interface_security=iface,
            system_logging=logging,
            routing_resilience=routing,
            raw_config_lines=len(self.lines)
        )


class PaloAltoPanOSParser(BaseVendorParser):
    """Parses Palo Alto PAN-OS configurations (XML or set commands)."""

    def parse(self) -> NormalizedDeviceState:
        hostname = "paloalto-firewall"
        for line in self.lines:
            m = re.search(r"set deviceconfig system hostname\s+(\S+)", line)
            if m:
                hostname = m.group(1)

        meta = DeviceMetadata(
            hostname=hostname,
            vendor=Vendor.PALOALTO_PANOS,
            os_family="PAN-OS",
            os_version="10.x/11.x",
            model="Palo Alto PA-Series",
            config_hash_sha256=hashlib.sha256(self.raw_config.encode()).hexdigest()
        )

        admin = AdministrativeAccess()
        crypto = CryptographicPolicies()
        fw = FirewallRuleSets()
        iface = InterfaceSecurity()
        logging = SystemLogging()
        routing = RoutingResilience()

        text = self.raw_config.lower()
        # Check telnet - explicit disable overrides enable
        has_disable_telnet = "disable-telnet yes" in text or "<telnet>no</telnet>" in text or "<telnet>false</telnet>" in text or "set service telnet no" in text or "telnet no" in text
        has_enable_telnet = ("service telnet" in text and "disable-telnet" not in text) or "<telnet>yes</telnet>" in text or "<telnet>true</telnet>" in text or "set service telnet yes" in text or bool(re.search(r'(?<!disable-)\btelnet\s+yes\b', text))
        admin.telnet_enabled = bool(has_enable_telnet and not has_disable_telnet)

        # Check http - explicit disable overrides enable
        has_disable_http = "disable-http yes" in text or "<http>no</http>" in text or "<http>false</http>" in text or "set service http no" in text or "http no" in text
        has_enable_http = ("service http" in text and "disable-http" not in text) or "<http>yes</http>" in text or "<http>true</http>" in text or "set service http yes" in text or bool(re.search(r'(?<!disable-)\bhttp\s+yes\b', text))
        admin.http_server_enabled = bool(has_enable_http and not has_disable_http)

        admin.ssh_enabled = "service ssh" in text or "<ssh>" in text or "<ssh>yes</ssh>" in text or "ssh yes" in text or bool(re.search(r'\bssh\s+yes\b', text))
        admin.https_server_enabled = "service https" in text or "<https>yes</https>" in text or "https yes" in text or "interface-management-profile" in text or bool(re.search(r'\bhttps\s+yes\b', text))
        admin.aaa_new_model = "authentication-profile" in text or "aaa_new_model" in text or ("<mgt-config>" in text and "<authentication-profile>" in text) or "set mgt-config users" in text

        # Check for any-to-any security rules
        if ("<source><member>any</member></source>" in text or "source any" in text) and \
           ("<destination><member>any</member></destination>" in text or "destination any" in text) and \
           ("<action>allow</action>" in text or "action allow" in text):
            rule = FirewallRule(
                rule_id="PAN-SEC-ANY",
                name="allow-any-to-any",
                action="permit",
                source_networks=["any"],
                destination_networks=["any"],
                is_any_to_any=True,
                logging_enabled="<log-end>yes</log-end>" in text or "log-end yes" in text,
                description="Palo Alto Security Rule allows Any to Any traffic"
            )
            fw.rules.append(rule)
            fw.any_to_any_count += 1

        return NormalizedDeviceState(
            metadata=meta,
            administrative_access=admin,
            cryptographic_policies=crypto,
            firewall_rulesets=fw,
            interface_security=iface,
            system_logging=logging,
            routing_resilience=routing,
            raw_config_lines=len(self.lines)
        )


class AgnosticParsingEngine:
    """
    Main Parsing Dispatcher. Automatically resolves vendor type
    and executes deterministic parsing into NormalizedDeviceState.
    """

    @classmethod
    def parse_configuration(cls, raw_config: str, vendor: Optional[Vendor] = None) -> NormalizedDeviceState:
        if not vendor or vendor == Vendor.GENERIC:
            # Determine vendor automatically
            lower = raw_config.lower()
            if "version 1" in lower and ("interface" in lower or "line vty" in lower):
                vendor = Vendor.CISCO_IOS
            elif "set system root-authentication" in lower or "interfaces {" in lower or "system {" in lower:
                vendor = Vendor.JUNIPER_JUNOS
            elif "config system" in lower or "config firewall" in lower or "config router" in lower or "fortinet" in lower or "fortigate" in lower or "#config-version" in lower or "set allowaccess" in lower:
                vendor = Vendor.FORTINET_FORTIOS
            elif "<config version=" in lower or "set deviceconfig" in lower or "pan-os" in lower or "<devices>" in lower:
                vendor = Vendor.PALOALTO_PANOS
            elif "arista" in lower or "transceiver qsfp" in lower:
                vendor = Vendor.ARISTA_EOS
            else:
                vendor = Vendor.CISCO_IOS  # Safe default parser

        if vendor in [
            Vendor.CISCO_IOS, Vendor.CISCO_NXOS, Vendor.CISCO_XR, Vendor.CISCO_ASA,
            Vendor.ARISTA_EOS, Vendor.HPE_ARUBA, Vendor.DELL_OS10,
            Vendor.EXTREME_EXOS, Vendor.BROCADE_FASTIRON, Vendor.ALLIED_TELESIS,
            Vendor.HUAWEI_VRP, Vendor.UBIQUITI_EDGEOS, Vendor.VYOS, Vendor.GENERIC
        ]:
            parser = CiscoIOSParser(raw_config)
        elif vendor in [Vendor.JUNIPER_JUNOS, Vendor.NOKIA_SROS]:
            parser = JuniperJunosParser(raw_config)
        elif vendor in [Vendor.FORTINET_FORTIOS, Vendor.CHECKPOINT_GAIA, Vendor.SONICWALL_SONICOS, Vendor.WATCHGUARD_FIREWARE, Vendor.BARRACUDA_FW]:
            parser = FortinetFortiOSParser(raw_config)
        elif vendor in [Vendor.PALOALTO_PANOS, Vendor.SOPHOS_SFOS, Vendor.PFSENSE, Vendor.OPNSENSE, Vendor.FORCEPOINT_NGFW, Vendor.F5_BIGIP, Vendor.MIKROTIK_ROUTEROS]:
            parser = PaloAltoPanOSParser(raw_config)
        else:
            parser = CiscoIOSParser(raw_config)

        normalized = parser.parse()
        normalized.metadata.vendor = vendor
        return normalized
