"""
Global Configuration and Constants for NetworkSecOps Platform.
"""

from enum import Enum
import os
from pathlib import Path
from typing import Dict, List, Optional
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
DATA_DIR = PROJECT_ROOT / "data"
KNOWLEDGE_BASE_DIR = BASE_DIR / "knowledge_base"
TEMPLATES_DIR = DATA_DIR / "templates" if (DATA_DIR / "templates").exists() else PROJECT_ROOT / "ansible_templates"
SAMPLES_DIR = DATA_DIR / "samples" if (DATA_DIR / "samples").exists() else PROJECT_ROOT / "samples"

# Ensure runtime directories exist
DATA_DIR.mkdir(parents=True, exist_ok=True)
(DATA_DIR / "audits").mkdir(parents=True, exist_ok=True)
(DATA_DIR / "playbooks").mkdir(parents=True, exist_ok=True)
(DATA_DIR / "vault").mkdir(parents=True, exist_ok=True)
(DATA_DIR / "templates").mkdir(parents=True, exist_ok=True)
(DATA_DIR / "samples").mkdir(parents=True, exist_ok=True)


class Vendor(str, Enum):
    # Cisco Enterprise
    CISCO_IOS = "cisco_ios"
    CISCO_NXOS = "cisco_nxos"
    CISCO_XR = "cisco_xr"
    CISCO_ASA = "cisco_asa"

    # Firewalls & Next-Gen Security
    FORTINET_FORTIOS = "fortinet_fortios"
    PALOALTO_PANOS = "paloalto_panos"
    CHECKPOINT_GAIA = "checkpoint_gaia"
    SONICWALL_SONICOS = "sonicwall_sonicos"
    SOPHOS_SFOS = "sophos_sfos"
    WATCHGUARD_FIREWARE = "watchguard_fireware"
    PFSENSE = "pfsense"
    OPNSENSE = "opnsense"
    BARRACUDA_FW = "barracuda_fw"
    FORCEPOINT_NGFW = "forcepoint_ngfw"

    # Routers & Edge Routing
    JUNIPER_JUNOS = "juniper_junos"
    HUAWEI_VRP = "huawei_vrp"
    MIKROTIK_ROUTEROS = "mikrotik_routeros"
    NOKIA_SROS = "nokia_sros"
    UBIQUITI_EDGEOS = "ubiquiti_edgeos"
    VYOS = "vyos"

    # Enterprise & Data Center Switches
    ARISTA_EOS = "arista_eos"
    HPE_ARUBA = "hpe_aruba"
    DELL_OS10 = "dell_os10"
    EXTREME_EXOS = "extreme_exos"
    BROCADE_FASTIRON = "brocade_fastiron"
    ALLIED_TELESIS = "allied_telesis"
    F5_BIGIP = "f5_bigip"

    GENERIC = "generic_network"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ComplianceStandard(str, Enum):
    CIS = "CIS Benchmarks"
    NIST = "NIST SP 800-53 Rev 5"
    PCI_DSS = "PCI-DSS v4.0"
    ISO_27001 = "ISO/IEC 27001:2022"
    DISA_STIG = "DoD DISA STIG"


class LLMProvider(str, Enum):
    GEMINI = "gemini"
    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    LOCAL_RULE = "deterministic_expert"


class SystemSettings(BaseModel):
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    debug: bool = False
    
    # AI Engine settings
    llm_provider: LLMProvider = LLMProvider.LOCAL_RULE
    gemini_api_key: Optional[str] = Field(default_factory=lambda: os.getenv("GEMINI_API_KEY"))
    openai_api_key: Optional[str] = Field(default_factory=lambda: os.getenv("OPENAI_API_KEY"))
    anthropic_api_key: Optional[str] = Field(default_factory=lambda: os.getenv("ANTHROPIC_API_KEY"))
    
    # Scanner defaults
    scanner_timeout: float = 2.0
    scanner_concurrency: int = 50
    default_ports: List[int] = [
        21, 22, 23, 25, 53, 69, 80, 161, 162, 179, 389, 443, 
        514, 636, 830, 8443, 8080, 2222, 10000
    ]
    
    # Prompt injection and security safeguards
    max_config_bytes: int = 2_000_000  # 2MB maximum per device config
    max_token_quota: int = 16_000
    disallowed_ansible_modules: List[str] = [
        "ansible.builtin.shell",
        "ansible.builtin.command",
        "ansible.builtin.raw",
        "ansible.builtin.script",
        "ansible.builtin.expect",
        "shell",
        "command",
        "raw",
        "script",
        "expect"
    ]


settings = SystemSettings()
