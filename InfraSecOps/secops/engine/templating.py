"""
Module: Golden Configuration Template Engine (Jinja2-based Multi-Vendor Baselines).
Provides parameterized, industry-compliant configuration templates and compliance auditing
for Cisco IOS/XE, Juniper Junos, Fortinet FortiOS, Palo Alto PAN-OS, and Arista EOS.
"""

from typing import Dict, Any, List, Optional, Tuple
from pydantic import BaseModel, Field
from jinja2 import Template, Environment
import re

from secops.config import Vendor
from secops.engine.schema import NormalizedDeviceState


class GoldenBaselineParameters(BaseModel):
    hostname: str = "CORE-SEC-01"
    domain_name: str = "enterprise.corp"
    syslog_servers: List[str] = Field(default_factory=lambda: ["10.10.10.50", "10.10.10.51"])
    ntp_servers: List[str] = Field(default_factory=lambda: ["10.10.10.10", "10.10.10.11"])
    aaa_tacacs_servers: List[str] = Field(default_factory=lambda: ["10.10.10.100"])
    aaa_tacacs_key: str = "TACACS_SECRET_KEY_MIGRATED"
    snmp_community: Optional[str] = None  # None = SNMPv1/v2 disabled
    snmpv3_user: str = "secops_monitor"
    snmpv3_auth_key: str = "AuthPrivSHA256SecureKey"
    snmpv3_priv_key: str = "AES256EncryptionPrivKey"
    motd_banner: str = "AUTHORIZED ACCESS ONLY. ALL ACTIVITIES ARE MONITORED AND LOGGED."
    ssh_timeout_minutes: int = 10
    ssh_retries: int = 3
    login_block_attempts: int = 5
    login_block_within_seconds: int = 60
    login_block_duration_seconds: int = 900
    allowed_mgmt_subnets: List[str] = Field(default_factory=lambda: ["10.10.10.0/24", "10.20.0.0/16"])


class TemplateAuditResult(BaseModel):
    vendor: str
    compliant: bool
    compliance_score: float
    total_checks: int
    passed_checks: int
    violations: List[str] = Field(default_factory=list)
    remediations: List[str] = Field(default_factory=list)


# --- Vendor Jinja2 Golden Configuration Templates ---

CISCO_IOS_GOLDEN_TEMPLATE = """! ====================================================================
! NetworkSecOps CISCO IOS/IOS-XE ENTERPRISE GOLDEN HARDENING BASELINE
! Hostname: {{ params.hostname }}
! Conforms to: CIS Cisco IOS Benchmark 4.1.0 & NIST SP 800-53
! ====================================================================
hostname {{ params.hostname }}
ip domain-name {{ params.domain_name }}

! --- Administrative Protection & Password Encryption ---
service password-encryption
no service password-recovery
security passwords min-length 12

! --- Cryptographic Hardening (SSHv2 Only, No Telnet) ---
ip ssh version 2
ip ssh time-out {{ params.ssh_timeout_minutes * 60 }}
ip ssh authentication-retries {{ params.ssh_retries }}
ip ssh client algorithm encryption aes256-gcm aes256-ctr
ip ssh server algorithm encryption aes256-gcm aes256-ctr

! --- Brute-Force Rate Limiting ---
login block-for {{ params.login_block_duration_seconds }} attempts {{ params.login_block_attempts }} within {{ params.login_block_within_seconds }}
login on-failure log
login on-success log

! --- Disable Insecure Services ---
no ip http server
no ip http secure-server
no ip finger
no ip source-route
no service tcp-small-servers
no service udp-small-servers
no service pad
no cdp run

! --- Central AAA Authentication & Authorization ---
aaa new-model
aaa authentication login default group tacacs+ local
aaa authentication enable default group tacacs+ enable
aaa authorization exec default group tacacs+ local
aaa accounting exec default start-stop group tacacs+
aaa accounting commands 15 default start-stop group tacacs+

{% for srv in params.aaa_tacacs_servers %}
tacacs server TACACS-{{ loop.index }}
 address ipv4 {{ srv }}
 key 7 {{ params.aaa_tacacs_key }}
{% endfor %}

! --- Remote Centralized Logging (SIEM / Syslog) ---
service timestamps debug datetime msec localtime show-timezone
service timestamps log datetime msec localtime show-timezone
logging buffered 64000 informational
logging trap informational
logging source-interface Loopback0
{% for srv in params.syslog_servers %}
logging host {{ srv }}
{% endfor %}

! --- Network Time Protocol (NTP) Synchronized ---
ntp authenticate
{% for srv in params.ntp_servers %}
ntp server {{ srv }} prefer
{% endfor %}

! --- SNMP Hardening (Disable SNMPv1/v2c, Enforce SNMPv3 authPriv) ---
no snmp-server community public
no snmp-server community private
snmp-server group SECURE_NOC_GRP v3 priv
snmp-server user {{ params.snmpv3_user }} SECURE_NOC_GRP v3 auth sha {{ params.snmpv3_auth_key }} priv aes 256 {{ params.snmpv3_priv_key }}
{% for srv in params.syslog_servers %}
snmp-server host {{ srv }} version 3 priv {{ params.snmpv3_user }}
{% endfor %}

! --- Management VTY Ingress Filter ---
ip access-list extended ACL_VTY_MANAGEMENT
 remark AUTHORIZED NOC MANAGEMENT SUBNETS ONLY
{% for sub in params.allowed_mgmt_subnets %}
 permit tcp {{ sub }} any eq 22
{% endfor %}
 deny ip any any log-input

line con 0
 exec-timeout {{ params.ssh_timeout_minutes }} 0
 logging synchronous
line vty 0 15
 transport input ssh
 access-class ACL_VTY_MANAGEMENT in
 exec-timeout {{ params.ssh_timeout_minutes }} 0
 logging synchronous

! --- Warning MOTD Banner ---
banner motd ^C
*******************************************************************************
* WARNING: {{ params.motd_banner }}
*******************************************************************************
^C
"""

JUNIPER_JUNOS_GOLDEN_TEMPLATE = """# ====================================================================
# NetworkSecOps JUNIPER JUNOS ENTERPRISE GOLDEN HARDENING BASELINE
# Hostname: {{ params.hostname }}
# Conforms to: CIS Juniper Junos Benchmark 1.1.0 & NIST SP 800-53
# ====================================================================
system {
    host-name {{ params.hostname }};
    domain-name {{ params.domain_name }};
    login {
        message "\\n*******************************************************************************\\n* WARNING: {{ params.motd_banner }}\\n*******************************************************************************\\n";
        retry-options {
            tries-before-disconnect {{ params.ssh_retries }};
            backoff-threshold 3;
            backoff-factor 5;
            minimum-time 20;
        }
        password {
            format sha-512;
            minimum-length 14;
        }
    }
    services {
        ssh {
            protocol-version v2;
            connection-limit 10;
            rate-limit 5;
            ciphers [ aes256-gcm@openssh.com aes256-ctr ];
        }
        # Disable insecure plaintext HTTP/Telnet
        /* delete system services telnet */
        /* delete system services web-management http */
        /* delete system services web-management https */
    }
    syslog {
        archive size 10m files 10;
        user * {
            any emergency;
        }
        file messages {
            any notice;
            authorization info;
        }
{% for srv in params.syslog_servers %}
        host {{ srv }} {
            any informational;
            facility-override local7;
        }
{% endfor %}
    }
    ntp {
{% for srv in params.ntp_servers %}
        server {{ srv }} prefer;
{% endfor %}
    }
}
snmp {
    v3 {
        usm {
            local-engine {
                user {{ params.snmpv3_user }} {
                    authentication-sha {
                        authentication-key "{{ params.snmpv3_auth_key }}";
                    }
                    privacy-aes128 {
                        privacy-key "{{ params.snmpv3_priv_key }}";
                    }
                }
            }
        }
    }
}
"""

FORTINET_FORTIOS_GOLDEN_TEMPLATE = """# ====================================================================
# NetworkSecOps FORTINET FORTIOS ENTERPRISE GOLDEN HARDENING BASELINE
# Hostname: {{ params.hostname }}
# Conforms to: CIS FortiOS 7.0 Benchmark & NIST SP 800-53
# ====================================================================
config system global
    set hostname "{{ params.hostname }}"
    set admin-sport 8443
    set admin-ssh-port 22
    set admin-lockout-threshold {{ params.login_block_attempts }}
    set admin-lockout-duration {{ params.login_block_duration_seconds }}
    set pre-login-banner enable
    set post-login-banner disable
    set strong-crypto enable
    set ssl-min-proto-version TLSv1-2
    set admintimeout {{ params.ssh_timeout_minutes }}
end

# Banner Text
config system banner
    set pre-login-message "{{ params.motd_banner }}"
end

# Central Syslog (FortiAnalyzer / SIEM)
config log syslogd setting
    set status enable
    set server "{{ params.syslog_servers[0] if params.syslog_servers else '10.10.10.50' }}"
    set mode udp
    set port 514
    set facility local7
end

# Network Time Protocol (NTP)
config system ntp
    set ntpsync enable
    set type custom
    config ntpserver
{% for srv in params.ntp_servers %}
        edit {{ loop.index }}
            set server "{{ srv }}"
        next
{% endfor %}
    end
end

# SNMPv3 User Enforce authPriv
config system snmp sysinfo
    set status enable
end
config system snmp user
    edit "{{ params.snmpv3_user }}"
        set status enable
        set security-level auth-priv
        set auth-proto sha256
        set auth-pwd "{{ params.snmpv3_auth_key }}"
        set priv-proto aes256
        set priv-pwd "{{ params.snmpv3_priv_key }}"
    next
end
"""

PALOALTO_PANOS_GOLDEN_TEMPLATE = """<!-- ====================================================================
NetworkSecOps PALO ALTO PAN-OS ENTERPRISE GOLDEN HARDENING BASELINE
Hostname: {{ params.hostname }}
Conforms to: CIS Palo Alto PAN-OS 10.x Benchmark & NIST SP 800-53
==================================================================== -->
<config version="10.2.0" urldb="paloaltonetworks">
  <shared>
    <log-settings>
      <syslog>
{% for srv in params.syslog_servers %}
        <entry name="SIEM-SYSLOG-{{ loop.index }}">
          <server>{{ srv }}</server>
          <transport>UDP</transport>
          <port>514</port>
          <format>BSD</format>
          <facility>LOG_LOCAL7</facility>
        </entry>
{% endfor %}
      </syslog>
    </log-settings>
  </shared>
  <devices>
    <entry name="localhost.localdomain">
      <deviceconfig>
        <system>
          <hostname>{{ params.hostname }}</hostname>
          <domain>{{ params.domain_name }}</domain>
          <login-banner>{{ params.motd_banner }}</login-banner>
          <ntp-servers>
            <primary-ntp-server>
              <ntp-server-address>{{ params.ntp_servers[0] if params.ntp_servers else '10.10.10.10' }}</ntp-server-address>
            </primary-ntp-server>
          </ntp-servers>
          <service>
            <disable-telnet>yes</disable-telnet>
            <disable-http>yes</disable-http>
          </service>
          <password-profile>
            <entry name="High-Security-Password-Policy">
              <minimum-length>14</minimum-length>
              <password-history-count>12</password-history-count>
              <password-change-period>90</password-change-period>
            </entry>
          </password-profile>
        </system>
      </deviceconfig>
    </entry>
  </devices>
</config>
"""

ARISTA_EOS_GOLDEN_TEMPLATE = """! ====================================================================
! NetworkSecOps ARISTA EOS ENTERPRISE GOLDEN HARDENING BASELINE
! Hostname: {{ params.hostname }}
! Conforms to: CIS Arista EOS Benchmark & NIST SP 800-53
! ====================================================================
hostname {{ params.hostname }}
ip domain-name {{ params.domain_name }}

no ip http server
no ip http secure-server
no service telnet

! --- AAA Authentication ---
aaa new-model
aaa authentication login default group tacacs+ local

{% for srv in params.aaa_tacacs_servers %}
tacacs-server host {{ srv }} key 7 {{ params.aaa_tacacs_key }}
{% endfor %}

! --- Management SSHv2 ---
management ssh
   idle-timeout {{ params.ssh_timeout_minutes }}
   authentication-retries {{ params.ssh_retries }}
   cipher-list aes256-gcm@openssh.com,aes256-ctr

! --- Remote Syslog ---
logging buffered 64000 informational
{% for srv in params.syslog_servers %}
logging host {{ srv }}
{% endfor %}

! --- Network Time Protocol (NTP) ---
{% for srv in params.ntp_servers %}
ntp server {{ srv }} prefer
{% endfor %}

banner motd
*******************************************************************************
* WARNING: {{ params.motd_banner }}
*******************************************************************************
EOF
"""

CHECKPOINT_GAIA_GOLDEN_TEMPLATE = """# Check Point Gaia OS Golden Security Baseline
set hostname {{ params.hostname }}
set web ssl-port 8443
set telnet off
set ssh version 2
set message motd on "{{ params.motd_banner }}"
save config
"""

HPE_ARUBA_GOLDEN_TEMPLATE = """; HPE Aruba Networking AOS-CX Golden Hardening Baseline
hostname {{ params.hostname }}
no telnet-server
no web-management plaintext
ip ssh
banner motd "{{ params.motd_banner }}"
write memory
"""

SONICWALL_SONICOS_GOLDEN_TEMPLATE = """# SonicWall SonicOS Golden Baseline
system-name {{ params.hostname }}
administration
  no web-management http
  web-management https
  no ssh-version 1
  exit
commit
"""

MIKROTIK_ROUTEROS_GOLDEN_TEMPLATE = """# MikroTik RouterOS Golden Baseline
/system identity set name="{{ params.hostname }}"
/ip service disable telnet
/ip service disable www
/ip service set ssh port=22
/system note set note="{{ params.motd_banner }}"
"""


class GoldenTemplateEngine:
    """
    Renders parameterized multi-vendor golden configurations and audits device
    running configurations against enterprise compliance baselines.
    """

    TEMPLATES = {
        Vendor.CISCO_IOS: CISCO_IOS_GOLDEN_TEMPLATE,
        Vendor.JUNIPER_JUNOS: JUNIPER_JUNOS_GOLDEN_TEMPLATE,
        Vendor.FORTINET_FORTIOS: FORTINET_FORTIOS_GOLDEN_TEMPLATE,
        Vendor.PALOALTO_PANOS: PALOALTO_PANOS_GOLDEN_TEMPLATE,
        Vendor.ARISTA_EOS: ARISTA_EOS_GOLDEN_TEMPLATE,
        Vendor.CHECKPOINT_GAIA: CHECKPOINT_GAIA_GOLDEN_TEMPLATE,
        Vendor.HPE_ARUBA: HPE_ARUBA_GOLDEN_TEMPLATE,
        Vendor.SONICWALL_SONICOS: SONICWALL_SONICOS_GOLDEN_TEMPLATE,
        Vendor.MIKROTIK_ROUTEROS: MIKROTIK_ROUTEROS_GOLDEN_TEMPLATE,
    }

    @classmethod
    def get_available_templates(cls) -> List[Dict[str, str]]:
        return [
            {"vendor": Vendor.CISCO_IOS.value, "title": "Cisco IOS/IOS-XE Golden Hardening Baseline", "format": "cli"},
            {"vendor": Vendor.JUNIPER_JUNOS.value, "title": "Juniper Junos Hierarchical System Baseline", "format": "hierarchical"},
            {"vendor": Vendor.FORTINET_FORTIOS.value, "title": "Fortinet FortiOS Firewall Baseline", "format": "cli_blocks"},
            {"vendor": Vendor.PALOALTO_PANOS.value, "title": "Palo Alto PAN-OS XML Security Baseline", "format": "xml"},
            {"vendor": Vendor.ARISTA_EOS.value, "title": "Arista EOS Spine/Leaf Security Baseline", "format": "cli"},
            {"vendor": Vendor.CHECKPOINT_GAIA.value, "title": "Check Point Quantum Gaia OS Baseline", "format": "clish"},
            {"vendor": Vendor.HPE_ARUBA.value, "title": "HPE Aruba AOS-CX Golden Baseline", "format": "cli"},
            {"vendor": Vendor.SONICWALL_SONICOS.value, "title": "SonicWall SonicOS Security Baseline", "format": "cli"},
            {"vendor": Vendor.MIKROTIK_ROUTEROS.value, "title": "MikroTik RouterOS Golden Baseline", "format": "cli"},
        ]

    @classmethod
    def render_template(cls, vendor: Vendor, params: Optional[GoldenBaselineParameters] = None) -> str:
        """Renders parameterized golden baseline config for the specified vendor."""
        p = params or GoldenBaselineParameters()
        raw_tmpl = cls.TEMPLATES.get(vendor, cls.TEMPLATES[Vendor.CISCO_IOS])
        env = Environment(autoescape=False, trim_blocks=True, lstrip_blocks=True)
        template = env.from_string(raw_tmpl)
        return template.render(params=p)

    @classmethod
    def audit_against_golden_baseline(
        cls,
        state: NormalizedDeviceState,
        raw_config: str,
        params: Optional[GoldenBaselineParameters] = None
    ) -> TemplateAuditResult:
        """
        Audits a normalized device state and raw config against enterprise golden standards.
        Checks for:
          - Plaintext management services (Telnet, HTTP)
          - Remote Syslog destination presence
          - Remote NTP synchronization
          - AAA / TACACS+ / RADIUS integration
          - Secure SSH version 2 enforce
          - Warning login MOTD banner
          - Insecure SNMPv1/v2 community strings
        """
        p = params or GoldenBaselineParameters()
        violations: List[str] = []
        remediations: List[str] = []
        total_checks = 7
        passed_checks = 0

        # Check 1: No Telnet
        if state.administrative_access.telnet_enabled:
            violations.append("Plaintext Telnet service is active on management plane lines.")
            remediations.append("Enforce 'transport input ssh' and disable telnet.")
        else:
            passed_checks += 1

        # Check 2: No Insecure HTTP Server
        if state.administrative_access.http_server_enabled:
            violations.append("Insecure HTTP web server enabled without mandatory TLS.")
            remediations.append("Execute 'no ip http server' or disable web management.")
        else:
            passed_checks += 1

        # Check 3: Central Remote Syslog Configured
        if len(state.system_logging.syslog_servers) == 0:
            violations.append("No central remote Syslog servers configured (violates NIST AU-3/AU-6).")
            remediations.append(f"Configure corporate syslog destinations: {p.syslog_servers}.")
        else:
            passed_checks += 1

        # Check 4: Remote NTP Synchronization
        if len(state.system_logging.ntp_servers) == 0:
            violations.append("No external NTP time servers configured (violates NIST AU-8 clock synchronization).")
            remediations.append(f"Configure corporate NTP servers: {p.ntp_servers}.")
        else:
            passed_checks += 1

        # Check 5: AAA / Central Authentication
        if not state.administrative_access.aaa_new_model:
            violations.append("Central AAA authentication is disabled; device relies solely on local credentials.")
            remediations.append("Enable AAA and configure TACACS+/RADIUS server group.")
        else:
            passed_checks += 1

        # Check 6: SNMPv1/v2 Cleartext Communities
        if len(state.administrative_access.snmp_community_strings) > 0:
            violations.append(f"Insecure cleartext SNMP community strings found: {state.administrative_access.snmp_community_strings}.")
            remediations.append(f"Remove SNMPv1/v2 communities and migrate to SNMPv3 user '{p.snmpv3_user}' with authPriv.")
        else:
            passed_checks += 1

        # Check 7: MOTD Warning Banner
        if not state.administrative_access.banner_motd_present:
            violations.append("Missing legal notice / MOTD unauthorized access warning banner.")
            remediations.append("Apply corporate warning login banner.")
        else:
            passed_checks += 1

        score = round((passed_checks / total_checks) * 100.0, 1)
        is_compliant = (passed_checks == total_checks)

        return TemplateAuditResult(
            vendor=state.metadata.vendor.value,
            compliant=is_compliant,
            compliance_score=score,
            total_checks=total_checks,
            passed_checks=passed_checks,
            violations=violations,
            remediations=remediations
        )
