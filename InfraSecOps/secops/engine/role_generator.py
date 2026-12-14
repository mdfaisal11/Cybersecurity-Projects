"""
Ansible Role & AWX / Tower Project Bundle Generator.
Packages synthesized multi-vendor playbooks and inventories into modular,
production-grade Ansible Roles with full standard directory hierarchy.
"""

import os
import shutil
import zipfile
from pathlib import Path
from typing import Dict, Any, Optional

from secops.config import DATA_DIR
from secops.engine.inventory import CentralInventoryManager


class AnsibleRoleGenerator:
    """
    Generates standard Ansible Role directories:
    roles/network_hardening/
      ├── tasks/
      │   ├── main.yml
      │   ├── cisco.yml
      │   ├── juniper.yml
      │   └── fortinet.yml
      ├── defaults/
      │   └── main.yml
      ├── vars/
      │   └── main.yml
      ├── handlers/
      │   └── main.yml
      └── meta/
          └── main.yml
    Plus root site.yml, inventory.ini, and ansible.cfg.
    """

    @classmethod
    def generate_project(cls, output_dir: Path) -> Path:
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        inv_mgr = CentralInventoryManager()

        # 1. Root ansible.cfg
        ansible_cfg = """[defaults]
inventory = inventory.ini
host_key_checking = False
timeout = 30
retry_files_enabled = False
stdout_callback = yaml

[persistent_connection]
connect_timeout = 60
command_timeout = 30
"""
        (output_dir / "ansible.cfg").write_text(ansible_cfg, encoding="utf-8")

        # 2. Root inventory.ini
        (output_dir / "inventory.ini").write_text(inv_mgr.export_ansible_inventory_ini(), encoding="utf-8")

        # 3. Root site.yml (Master Orchestration Playbook)
        site_yml = """---
# Master Network Hardening Orchestration Playbook
- name: Enterprise Multi-Vendor Hardening Pipeline
  hosts: all
  gather_facts: false
  roles:
    - network_hardening
"""
        (output_dir / "site.yml").write_text(site_yml, encoding="utf-8")

        # 4. Roles Directory Hierarchy
        role_dir = output_dir / "roles" / "network_hardening"
        tasks_dir = role_dir / "tasks"
        defaults_dir = role_dir / "defaults"
        vars_dir = role_dir / "vars"
        handlers_dir = role_dir / "handlers"
        meta_dir = role_dir / "meta"

        for d in [tasks_dir, defaults_dir, vars_dir, handlers_dir, meta_dir]:
            d.mkdir(parents=True, exist_ok=True)

        # Meta
        meta_yml = """galaxy_info:
  author: SecOps Engineering Team
  description: Unified Multi-Vendor Hardening and Security Compliance Role
  company: Enterprise SecOps
  license: Apache-2.0
  min_ansible_version: "2.14"
  platforms:
    - name: Cisco
    - name: Juniper
    - name: Fortinet
    - name: PaloAlto
dependencies: []
"""
        (meta_dir / "main.yml").write_text(meta_yml, encoding="utf-8")

        # Defaults
        defaults_yml = """---
# Default baseline hardening variables
syslog_server_primary: "10.200.0.50"
ntp_server_primary: "10.200.0.1"
ssh_timeout_seconds: 60
exec_timeout_minutes: 10
snmp_community_name: "SECGROUP_V3"
"""
        (defaults_dir / "main.yml").write_text(defaults_yml, encoding="utf-8")

        # Handlers
        handlers_yml = """---
- name: save cisco running config
  cisco.ios.ios_config:
    save_when: modified

- name: commit junos config
  junipernetworks.junos.junos_config:
    comment: "SecOps automated hardening commit"
"""
        (handlers_dir / "main.yml").write_text(handlers_yml, encoding="utf-8")

        # Tasks: main.yml (Dynamic Vendor Dispatcher)
        tasks_main = """---
# Dynamic Vendor Task Dispatcher
- name: Dispatch Cisco IOS Hardening
  ansible.builtin.include_tasks: cisco_ios.yml
  when: ansible_network_os == 'cisco.ios.ios'

- name: Dispatch Juniper Junos Hardening
  ansible.builtin.include_tasks: juniper_junos.yml
  when: ansible_network_os == 'junipernetworks.junos.junos'

- name: Dispatch Fortinet FortiOS Hardening
  ansible.builtin.include_tasks: fortinet_fortios.yml
  when: ansible_network_os == 'fortinet.fortios.fortios'
"""
        (tasks_dir / "main.yml").write_text(tasks_main, encoding="utf-8")

        # Tasks: cisco_ios.yml
        cisco_tasks = """---
- name: Cisco - Enforce SSHv2 and Terminate Telnet
  cisco.ios.ios_config:
    lines:
      - transport input ssh
      - exec-timeout {{ exec_timeout_minutes }} 0
    parents: line vty 0 15
  notify: save cisco running config

- name: Cisco - Disable Plaintext HTTP Web Daemon
  cisco.ios.ios_config:
    lines:
      - no ip http server
      - ip http secure-server
  notify: save cisco running config

- name: Cisco - Remove Weak SNMP Communities
  cisco.ios.ios_config:
    lines:
      - no snmp-server community public
      - no snmp-server community private
  notify: save cisco running config
"""
        (tasks_dir / "cisco_ios.yml").write_text(cisco_tasks, encoding="utf-8")

        # Tasks: juniper_junos.yml
        junos_tasks = """---
- name: Junos - Terminate Insecure Services
  junipernetworks.junos.junos_config:
    lines:
      - delete system services telnet
      - delete system services web-management http
      - set system services ssh protocol-version v2
  notify: commit junos config
"""
        (tasks_dir / "juniper_junos.yml").write_text(junos_tasks, encoding="utf-8")

        # Tasks: fortinet_fortios.yml
        forti_tasks = """---
- name: Fortinet - Restrict Ingress Management to HTTPS/SSH
  fortinet.fortios.fortios_config:
    lines:
      - config system interface
      - edit port1
      - set allowaccess https ssh
      - end
"""
        (tasks_dir / "fortinet_fortios.yml").write_text(forti_tasks, encoding="utf-8")

        return output_dir

    @classmethod
    def export_project_zip(cls, zip_output_path: Path) -> Path:
        """Packages the Ansible project bundle into a downloadable .zip archive."""
        temp_dir = DATA_DIR / "temp_ansible_project"
        cls.generate_project(temp_dir)

        zip_output_path = Path(zip_output_path)
        zip_output_path.parent.mkdir(parents=True, exist_ok=True)

        with zipfile.ZipFile(zip_output_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for root, _, files in os.walk(temp_dir):
                for file in files:
                    full_path = Path(root) / file
                    arcname = full_path.relative_to(temp_dir)
                    zf.write(full_path, arcname)

        shutil.rmtree(temp_dir, ignore_errors=True)
        return zip_output_path
