"""
Dynamic Multi-Vendor Inventory & Central Device Management Engine.
Manages enterprise network inventories with vendor grouping, connection plugins,
credentials, and seamless Ansible AWX / Automation Platform compatibility.
"""

import json
import yaml
from pathlib import Path
from typing import Dict, List, Optional, Any
from pydantic import BaseModel, Field

from secops.config import Vendor, DATA_DIR


class NetworkDeviceEntry(BaseModel):
    name: str
    host: str  # IP or FQDN
    vendor: Vendor = Vendor.CISCO_IOS
    port: int = 22
    group: str = "routers"  # routers, switches, firewalls, edge, core
    environment: str = "production"  # production, staging, lab
    username: Optional[str] = None
    auth_method: str = "password"  # password, ssh_key, vault
    key_file: Optional[str] = None
    last_audit_score: Optional[float] = None
    last_audit_grade: Optional[str] = None
    last_audit_timestamp: Optional[str] = None
    is_compliant: Optional[bool] = None


class CentralInventoryManager:
    """
    Centralized Inventory Repository. Manages enterprise fleets,
    generates Ansible inventory files (YAML and INI formats), and supports grouping.
    """

    INVENTORY_FILE = DATA_DIR / "inventory.json"

    def __init__(self):
        self.devices: Dict[str, NetworkDeviceEntry] = {}
        self.load_inventory()

    def load_inventory(self):
        if self.INVENTORY_FILE.exists():
            try:
                with open(self.INVENTORY_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    for item in data:
                        dev = NetworkDeviceEntry(**item)
                        self.devices[dev.name] = dev
            except Exception:
                self._load_default_seed()
        else:
            self._load_default_seed()

    def _load_default_seed(self):
        """Seed realistic enterprise inventory."""
        seeds = [
            NetworkDeviceEntry(name="CORE-ROUTER-EDGE01", host="192.168.1.1", vendor=Vendor.CISCO_IOS, group="routers", environment="production"),
            NetworkDeviceEntry(name="MX-EDGE-JUNOS01", host="192.168.1.2", vendor=Vendor.JUNIPER_JUNOS, group="routers", environment="production"),
            NetworkDeviceEntry(name="FG-PERIMETER-FW01", host="192.168.1.3", vendor=Vendor.FORTINET_FORTIOS, group="firewalls", environment="production"),
            NetworkDeviceEntry(name="PA-DATACENTER-FW01", host="192.168.1.4", vendor=Vendor.PALOALTO_PANOS, group="firewalls", environment="production"),
            NetworkDeviceEntry(name="ARISTA-SPINE-SW01", host="192.168.1.5", vendor=Vendor.ARISTA_EOS, group="switches", environment="production"),
        ]
        for s in seeds:
            self.devices[s.name] = s
        self.save_inventory()

    def save_inventory(self):
        self.INVENTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(self.INVENTORY_FILE, "w", encoding="utf-8") as f:
            json.dump([dev.model_dump() for dev in self.devices.values()], f, indent=2)

    def add_device(self, device: NetworkDeviceEntry) -> NetworkDeviceEntry:
        self.devices[device.name] = device
        self.save_inventory()
        return device

    def remove_device(self, name: str) -> bool:
        if name in self.devices:
            del self.devices[name]
            self.save_inventory()
            return True
        return False

    def get_devices(self, group: Optional[str] = None, vendor: Optional[Vendor] = None) -> List[NetworkDeviceEntry]:
        results = list(self.devices.values())
        if group:
            results = [d for d in results if d.group.lower() == group.lower()]
        if vendor:
            results = [d for d in results if d.vendor == vendor]
        return results

    def export_ansible_inventory_ini(self) -> str:
        """
        Exports the entire inventory in standard Ansible INI format,
        complete with official network connection plugins per vendor OS.
        """
        lines = [
            "# Ansible Network Multi-Vendor Inventory",
            "# Generated automatically by NetworkSecOps Platform",
            ""
        ]

        # Group by category
        groups: Dict[str, List[NetworkDeviceEntry]] = {}
        for dev in self.devices.values():
            groups.setdefault(dev.group, []).append(dev)

        for g_name, dev_list in groups.items():
            lines.append(f"[{g_name}]")
            for dev in dev_list:
                os_map = {
                    Vendor.CISCO_IOS: "cisco.ios.ios",
                    Vendor.CISCO_NXOS: "cisco.nxos.nxos",
                    Vendor.JUNIPER_JUNOS: "junipernetworks.junos.junos",
                    Vendor.FORTINET_FORTIOS: "fortinet.fortios.fortios",
                    Vendor.PALOALTO_PANOS: "paloaltonetworks.panos.panos",
                    Vendor.ARISTA_EOS: "arista.eos.eos"
                }
                net_os = os_map.get(dev.vendor, "cisco.ios.ios")
                conn = "httpapi" if dev.vendor in [Vendor.FORTINET_FORTIOS, Vendor.PALOALTO_PANOS] else "network_cli"
                lines.append(
                    f"{dev.name} ansible_host={dev.host} ansible_port={dev.port} "
                    f"ansible_network_os={net_os} ansible_connection={conn}"
                )
            lines.append("")

        return "\n".join(lines)

    def export_ansible_inventory_yaml(self) -> str:
        """Exports Ansible inventory in standard YAML hierarchy."""
        inv_dict = {"all": {"children": {}}}

        for dev in self.devices.values():
            group_key = dev.group
            if group_key not in inv_dict["all"]["children"]:
                inv_dict["all"]["children"][group_key] = {"hosts": {}}

            conn = "httpapi" if dev.vendor in [Vendor.FORTINET_FORTIOS, Vendor.PALOALTO_PANOS] else "network_cli"
            inv_dict["all"]["children"][group_key]["hosts"][dev.name] = {
                "ansible_host": dev.host,
                "ansible_port": dev.port,
                "ansible_connection": conn,
                "vendor": dev.vendor.value
            }

        return yaml.dump(inv_dict, sort_keys=False, indent=2)
