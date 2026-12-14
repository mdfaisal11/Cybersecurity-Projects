import pytest
import asyncio
from secops.engine.config_converter import ConfigConverterEngine
from secops.server.api import (
    ConvertConfigRequest,
    translate_configuration,
    get_converter_sample
)

SAMPLE_CISCO = """
hostname Core-R1
interface GigabitEthernet0/1
 ip address 10.0.0.1 255.255.255.0
ip route 0.0.0.0 0.0.0.0 10.0.0.254
ip access-list extended SECURE_IN
 permit tcp any any eq 443
 permit tcp any any eq 22
 deny ip any any
line vty 0 4
 transport input ssh
"""

SAMPLE_FORTINET = """
config system global
    set hostname FGT-EDGE-01
end
config system interface
    edit "port1"
        set ip 192.168.1.1 255.255.255.0
        set allowaccess ping https ssh
    next
end
config router static
    edit 1
        set gateway 192.168.1.254
        set device "port1"
    next
end
"""

SAMPLE_JUNIPER = """
set system host-name SRX-FW-01
set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.1/24
set routing-options static route 0.0.0.0/0 next-hop 172.16.1.254
set system services ssh
"""


def test_converter_cisco_to_all_vendors():
    vendors = [
        "cisco_ios", "juniper_junos", "huawei_vrp", "fortinet_fortios",
        "paloalto_panos", "sophos_sfos", "checkpoint_gaia", "arista_eos",
        "mikrotik_routeros", "hpe_aruba"
    ]
    for target in vendors:
        res = ConfigConverterEngine.convert(
            raw_config=SAMPLE_CISCO,
            source_vendor="cisco_ios",
            target_vendor=target,
            harden=True
        )
        assert res["status"] == "success"
        assert res["target_vendor"] == target
        assert len(res["converted_config"]) > 20
        assert "Core-R1" in res["converted_config"] or "core-r1" in res["converted_config"].lower()


def test_converter_fortinet_to_juniper_and_huawei():
    res_juniper = ConfigConverterEngine.convert(
        raw_config=SAMPLE_FORTINET,
        source_vendor="fortinet_fortios",
        target_vendor="juniper_junos",
        harden=True
    )
    assert res_juniper["status"] == "success"
    assert "set system host-name FGT-EDGE-01" in res_juniper["converted_config"]
    assert "192.168.1.1" in res_juniper["converted_config"]

    res_huawei = ConfigConverterEngine.convert(
        raw_config=SAMPLE_FORTINET,
        source_vendor="fortinet_fortios",
        target_vendor="huawei_vrp",
        harden=True
    )
    assert res_huawei["status"] == "success"
    assert "sysname FGT-EDGE-01" in res_huawei["converted_config"]
    assert "stelnet server enable" in res_huawei["converted_config"]


def test_converter_api_endpoints_direct():
    # Direct endpoint invocation
    req = ConvertConfigRequest(
        raw_config=SAMPLE_CISCO,
        source_vendor="cisco_ios",
        target_vendor="huawei_vrp",
        harden=True
    )
    res = asyncio.run(translate_configuration(req))
    assert res["status"] == "success"
    assert res["target_vendor"] == "huawei_vrp"
    assert "sysname Core-R1" in res["converted_config"]

    # Test sample endpoint for multiple vendors
    for v in ["fortinet_fortios", "cisco_ios", "juniper_junos", "paloalto_panos", "huawei_vrp", "sophos_sfos", "mikrotik_routeros"]:
        sample_res = asyncio.run(get_converter_sample(v))
        assert sample_res["status"] == "success"
        assert len(sample_res["sample_config"]) > 0
