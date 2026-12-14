"""
Tests for Module 2: Agnostic Multi-Vendor State Parsing & Normalization.
"""

from pathlib import Path
from secops.config import SAMPLES_DIR, Vendor
from secops.engine.parser import AgnosticParsingEngine


def test_cisco_ios_parsing():
    cisco_cfg = (SAMPLES_DIR / "cisco_ios_vulnerable.cfg").read_text(encoding="utf-8")
    state = AgnosticParsingEngine.parse_configuration(cisco_cfg)

    assert state.metadata.vendor == Vendor.CISCO_IOS
    assert state.metadata.hostname == "CORE-ROUTER-EDGE01"
    assert state.administrative_access.telnet_enabled is True
    assert state.administrative_access.http_server_enabled is True
    assert len(state.administrative_access.snmp_community_strings) >= 2
    assert state.firewall_rulesets.any_to_any_count >= 1
    assert state.firewall_rulesets.shadowed_rules_count >= 1
    assert state.routing_resilience.default_route_present is True


def test_juniper_junos_parsing():
    junos_cfg = (SAMPLES_DIR / "juniper_junos_vulnerable.cfg").read_text(encoding="utf-8")
    state = AgnosticParsingEngine.parse_configuration(junos_cfg)

    assert state.metadata.vendor == Vendor.JUNIPER_JUNOS
    assert state.metadata.hostname == "MX-EDGE-ROUTER"
    assert state.administrative_access.telnet_enabled is True
    assert state.administrative_access.http_server_enabled is True


def test_fortinet_fortios_parsing():
    forti_cfg = (SAMPLES_DIR / "fortinet_fortios_vulnerable.cfg").read_text(encoding="utf-8")
    state = AgnosticParsingEngine.parse_configuration(forti_cfg)

    assert state.metadata.vendor == Vendor.FORTINET_FORTIOS
    assert state.metadata.hostname == "FG-PERIMETER-01"
    assert state.administrative_access.telnet_enabled is True
    assert state.firewall_rulesets.any_to_any_count >= 1


def test_fortinet_fortios_hardened_remediation():
    """Verify that removing telnet/http from allowaccess and FortiOS 8.x header parse accurately."""
    hardened_cfg = """
#config-version=FGVM64-8.0.2-FW-build0251-260928
config system global
    set hostname "FGT-VM64-HARDENED"
    set admin-sport 8443
    set admin-http-redirect disable
end
config system interface
    edit "port1"
        set allowaccess ping https ssh
    next
end
config vpn ssl settings
    set status disable
end
"""
    state = AgnosticParsingEngine.parse_configuration(hardened_cfg)
    assert state.metadata.vendor == Vendor.FORTINET_FORTIOS
    assert state.metadata.hostname == "FGT-VM64-HARDENED"
    assert state.metadata.os_version == "8.0.2"
    assert state.administrative_access.telnet_enabled is False
    assert state.administrative_access.http_server_enabled is False
    assert state.administrative_access.https_server_enabled is True
    assert state.administrative_access.ssh_enabled is True


def test_paloalto_panos_parsing():
    pan_cfg = (SAMPLES_DIR / "paloalto_panos_vulnerable.xml").read_text(encoding="utf-8")
    state = AgnosticParsingEngine.parse_configuration(pan_cfg)

    assert state.metadata.vendor == Vendor.PALOALTO_PANOS
    assert state.administrative_access.telnet_enabled is True
    assert state.administrative_access.http_server_enabled is True
    assert state.firewall_rulesets.any_to_any_count >= 1
