# InfraSecOps: Enterprise Infrastructure Security & Orchestration Platform

[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-blue.svg)](https://python.org)
[![Ansible](https://img.shields.io/badge/Ansible-Certified%20Collections-red.svg)](https://galaxy.ansible.com)
[![License](https://img.shields.io/badge/License-Apache%202.0-green.svg)](LICENSE)
[![Security Gates](https://img.shields.io/badge/Security-AST%20Gate%20%2B%20Prompt%20Shield-brightgreen.svg)]()

> **Enterprise Network Infrastructure Security Operations Platform**: Combines the deterministic precision of **Ansible** with advanced **Generative AI & RAG** to discover, audit, and synthesize certified remediation scripts across Cisco, Juniper, Fortinet, Palo Alto, and Arista infrastructure, with end-to-end prompt/payload injection defense.

---

## Architecture Overview

```
                      ┌──────────────────────────────────────────────┐
                      │ Target Network Infrastructure (Multi-Vendor) │
                      └──────────────────────┬───────────────────────┘
                                             │
                       (Step 1: Credentialed Local Pull / Remote Scan)
                                             ▼
                      ┌──────────────────────────────────────────────┐
                      │ Module 1: Dual-Deployment Auditing Engine    │
                      │  - Local Credentialed Collector (SSH/Vault)  │
                      │  - Remote Perimeter Probe (Zero-Trust)       │
                      └──────────────────────┬───────────────────────┘
                                             │
                                             ▼
                      ┌──────────────────────────────────────────────┐
                      │ Module 2: Agnostic State Normalization Layer │
                      │  - Cisco / Juniper / Fortinet / Palo Alto    │
                      │  - Normalized JSON / Pydantic Data Model     │
                      └──────────────────────┬───────────────────────┘
                                             │
                                             ▼
                      ┌──────────────────────────────────────────────┐
                      │ Module 3: Security Knowledge RAG Engine      │
                      │  - CIS Benchmarks, NIST SP 800-53, CVEs, PCI │
                      │  - In-Memory Cosine Vector Similarity Index  │
                      └──────────────────────┬───────────────────────┘
                                             │
                                             ▼
  ┌─────────────────────────────────────────────────────────────────────────────────┐
  │ Module 5: Prompt / Payload Injection Hardening & Defense-in-Depth               │
  │  1. Context-Free Validation Layer (Regex & behavioral attack neutralizer)       │
  │  2. Structural Isolation Sandbox (<untrusted_device_config> enclave tags)       │
  └──────────────────────────────────┬──────────────────────────────────────────────┘
                                     │
                                     ▼
                      ┌──────────────────────────────────────────────┐
                      │ Module 4: AI Logic & Playbook Synthesizer    │
                      │  - Synthesizes 3-Part Component Playbooks    │
                      │    (1. Audit Task, 2. Fix, 3. Rollback)      │
                      │  - Predictive Blast-Radius Analyzer          │
                      └──────────────────────┬───────────────────────┘
                                             │
                                             ▼
  ┌─────────────────────────────────────────────────────────────────────────────────┐
  │ Module 5: Output Validation & Deterministic Gatekeeper                          │
  │  3. Deterministic AST Linter (Blocks shell/raw, validates host inventory scope) │
  │  4. Human-in-the-Loop Approval Gate (Git-diff delta & SHA-256 cryptographic seal)│
  └──────────────────────────────────┬──────────────────────────────────────────────┘
                                     │
                      (Step 6: Signed Ansible Execution)
                                     ▼
                      ┌──────────────────────────────────────────────┐
                      │ Production Ansible Control Node Execution    │
                      └──────────────────────────────────────────────┘
```

---

## Key Modules & Capabilities

### 1. Module 1: Dual-Deployment Auditing Engine
- **Local (Credentialed/Agentless) Engine**: Connects via SSH, Netconf, or HTTPS REST APIs. Natively supports **Ansible Vault 1.1 AES-256-CBC** credential encryption and decryption. Collects `running-config`, routing tables, interface states, cryptographic keys, and ACLs.
- **Remote (Uncredentialed) Perimeter Scanner**: Non-destructive, concurrent socket probe engine auditing external management planes (Telnet TCP 23, HTTP TCP 80, SNMP UDP 161, TFTP UDP 69, SSH TCP 22, CWMP TCP 7547) from a zero-trust perspective.

### 2. Module 2: Agnostic State Parsing & Transformation Layer
Normalizes diverse vendor configurations into a unified schema:
- **`administrative_access`**: Telnet, SSH, HTTP/HTTPS, SNMP community strings, weak password hashes (Type 7 / Type 5 MD5), exec-timeout, AAA.
- **`cryptographic_policies`**: RSA key length (<2048-bit), weak ciphers (DES/3DES/MD5), TLS minimum version.
- **`firewall_rulesets`**: Access Control Lists, `permit any any` detection, shadowed rule isolation, unlogged permits.
- **`interface_security`**: BPDU guard, root guard, storm control, port-security, unassigned shutdown ports.
- **`system_logging`**: Remote syslog SIEM streaming, authenticated NTP synchronization, audit trail logging.
- **`routing_resilience`**: Management VRFs, default gateway validation, BGP peer MD5 authentication, anti-spoofing uRPF.

### 3. Module 3: Security Knowledge RAG Engine
- Self-contained, in-memory **TF-IDF + Cosine Similarity Vector Store** requiring zero external API keys or cloud dependencies.
- Grounded reference datasets included out of the box:
  - **CIS Benchmarks**: Cisco IOS, Juniper Junos, Fortinet FortiOS, Palo Alto PAN-OS.
  - **NIST SP 800-53 Rev 5**: AC-2, AC-3, AC-17, CM-6, CM-7, IA-2, IA-5, SC-8, SC-13, SI-4.
  - **CVE Security Advisories**: Actively checks for high-profile network CVEs (e.g. CVE-2023-20198, CVE-2024-3400, CVE-2023-27997, CVE-2023-36845, CVE-2002-0012).
  - **PCI-DSS 4.0 & ISO 27001**: Requirements 1.2.1, 2.2.3, 10.2.1.

### 4. Module 4: AI Logic & 3-Part Playbook Remediation Synthesizer
Every identified vulnerability generates **three deterministic components**:
1. **Audit/Verification Task**: Verifies existence and confirms successful post-remediation state.
2. **Remediation Fix Task**: Exact vendor-specific task using official Ansible collections (`cisco.ios.ios_config`, `junipernetworks.junos.junos_config`, `fortinet.fortios.fortios_config`, `paloaltonetworks.panos.panos_config`).
3. **Deterministic Rollback Task**: Inverted micro-task to restore initial operational state if validation checks fail.
- **Predictive Blast-Radius Analyzer**: Evaluates management access lockout hazards, routing table disruptions (`0.0.0.0/0`), STP loops, and AAA lockout risks. Computes a numeric risk score (0-100) and prescribes pre-flight guards (`reload in 10` on Cisco, `commit confirmed 5` on Junos).

### 5. Module 5: Prompt / Payload Injection Hardening & Sanity Gate
1. **Context-Free Validation**: Strips behavioral overrides, jailbreak phrases (`ignore previous instructions`, `DAN mode`, `system override`), and execution tokens before LLM context entry.
2. **Structural Isolation Sandbox**: Encapsulates configuration streams within immutable `<untrusted_device_config>` enclaves.
3. **Deterministic AST Linter Gate**: Programs an Abstract Syntax Tree checker that programmatically inspects generated YAML. **Hard blocks** raw shell execution (`ansible.builtin.shell`, `ansible.builtin.command`, `raw`, `expect`, `/bin/sh`, bash pipes) and out-of-scope host targeting.
4. **Human-in-the-Loop Approval Gate**: Displays side-by-side git-diff previews and requires authenticated operator digital signatures with SHA-256 seals before releasing playbooks to execution.

### 6. Module 6: Enterprise Fleet & Central Ansible AWX Controller
- **Central Multi-Vendor Device Inventory**: Dynamic repository storing device credentials (passwords, SSH keys, Ansible Vault tokens), vendor engines, device groups (`routers`, `switches`, `firewalls`, `edge`, `core`), and environment tags.
- **Ansible AWX / Automation Platform Bundle Generator**: Generates production-ready standalone Ansible project packages (`.zip`) containing `roles/network_hardening/tasks/main.yml`, `site.yml`, `inventory.ini`, and `ansible.cfg`.
- **Parallel Fleet Auditing**: Concurrent worker thread pool auditing entire enterprise infrastructure simultaneously, outputting fleet compliance percentage, letter grade, and an interactive fleet risk heatmap.

### 7. Module 7: Continuous Compliance Scheduler & Drift Monitoring
- **Background Periodic Engine**: Automated continuous auditing daemon running on a configurable interval (minutes or hours).
- **Compliance Drift History Log**: Persists historical execution records (`data/audit_history.json`), tracking security posture drift over time.
- **Enterprise Webhook Integration**: Automatically dispatches alerts to Slack, Microsoft Teams, Splunk, or SIEM receivers whenever fleet compliance falls below a set threshold or critical CVEs are detected.

### 8. Module 8: Multi-Vendor Golden Baseline Template Engine
- **Jinja2 Parameterized Compliant Baselines**: Generates hardened, industry-standard configuration templates for Cisco IOS/XE, Juniper Junos, Fortinet FortiOS, Palo Alto PAN-OS, and Arista EOS.
- **Baseline Policy Auditor**: Checks running configurations against corporate golden parameters (AAA TACACS/RADIUS, NTP authentication, remote Syslog destinations, SNMPv3 authPriv, legal warning banners, SSH timeouts).

---

## Quickstart & Installation

```bash
# Clone and navigate to workspace
cd NetworkSecOps

# Install dependencies
pip install -r requirements.txt

# Run full test suite (26 unit/integration tests)
python -m pytest -v tests/
```

---

## Command-Line Interface (CLI) Usage

### 1. Live Remote SSH Operations (Pull, Push & Remote Audit)
```bash
# Pull running-config live from router/switch/firewall over SSH
python -m secops pull 192.168.1.1 --username admin --password secret --vendor cisco_ios --output pulled_cisco.cfg

# Push hardening commands directly to live device over SSH (enters config mode & writes to memory)
python -m secops push 192.168.1.1 --username admin --password secret --commands "no ip http server, transport input ssh"

# Pull live config over SSH and audit immediately in one step
python -m secops audit-remote 192.168.1.1 --username admin --password secret --vendor cisco_ios --output cisco_fix.yml
```

### 2. Central Fleet Management & AWX Export
```bash
# List all registered enterprise network devices
python -m secops inventory list

# Register a new device into the central inventory
python -m secops inventory add CORE-FW-01 192.168.1.5 --vendor fortinet_fortios --group firewalls

# Run parallel security audit across the entire enterprise fleet
python -m secops fleet-audit

# Export complete Ansible Role & AWX Project Bundle (.zip)
python -m secops export-role --output ./ansible_network_project
```

### 3. Golden Configuration Baselines & Templating
```bash
# Render parameterized golden hardening baseline for Cisco IOS
python -m secops template render --vendor cisco_ios --syslog 10.10.10.50,10.10.10.51 --ntp 10.10.10.10

# Audit running configuration against corporate golden baseline
python -m secops template check samples/cisco_ios_vulnerable.cfg --vendor cisco_ios
```

### 4. Continuous Audit Scheduler & Drift Monitoring
```bash
# Check scheduler status, interval, and alert webhook
python -m secops scheduler status

# Trigger an immediate fleet compliance audit cycle and log results
python -m secops scheduler run-now

# View historical fleet compliance drift log
python -m secops scheduler history
```

### 5. Ansible Vault Credential Encryption
```bash
# Encrypt secret into native Ansible Vault 1.1 format
python -m secops vault encrypt "MyRouterSecretPassword" --password "VaultMasterKey"

# Decrypt an Ansible Vault file
python -m secops vault decrypt vault_secret.txt --password "VaultMasterKey"
```

### 6. Audit Local Configuration Files
```bash
# Audit Cisco IOS running-config
python -m secops audit-config samples/cisco_ios_vulnerable.cfg

# Audit Juniper Junos config
python -m secops audit-config samples/juniper_junos_vulnerable.cfg

# Audit Fortinet FortiOS config
python -m secops audit-config samples/fortinet_fortios_vulnerable.cfg

# Audit Palo Alto PAN-OS XML config
python -m secops audit-config samples/paloalto_panos_vulnerable.xml
```

### 7. ManageEngine NCM Drift & Titania Nipper Reports
```bash
# ManageEngine NCM: Detect configuration drift against gold standard
python -m secops drift samples/cisco_ios_vulnerable.cfg samples/cisco_ios_vulnerable.cfg

# Ansible Auditing: Execute non-destructive check mode assertions
python -m secops run-audit samples/cisco_ios_vulnerable.cfg

# Titania Nipper: Generate standalone executive HTML compliance report
python -m secops compliance-report samples/cisco_ios_vulnerable.cfg --output cisco_audit.html
```

### 8. Remote Perimeter Scanner & AST Linter
```bash
# Probe remote target for exposed management plane services (Nmap style)
python -m secops scan-remote 192.168.1.1 --ports 21,22,23,80,161,443,830,8080

# Verify an Ansible playbook against the AST Linter
python -m secops validate-playbook hardened_playbook.yml --host CORE-ROUTER-EDGE01
```

### 9. Launch Web Dashboard & REST API Server
```bash
python -m secops server --host 127.0.0.1 --port 8000
```
Open your browser and navigate to: **`http://127.0.0.1:8000`**

---

## Enterprise Web Dashboard (Professional Sidebar Layout with 13 Unified Modules)

The Web Dashboard features a modern enterprise cybersecurity sidebar layout (inspired by Palo Alto Panorama, Splunk, and Datadog), with sticky breadcrumbs, live fleet telemetry, and 13 categorized operational modules:

### Category 1: Auditing & Compliance
1. **Local Config Audit**: Ingest, parse, sanitize, evaluate RAG benchmarks (CIS/NIST/CVE), and synthesize tripartite Ansible playbooks with Git-diff preview and digital sign-off.
2. **Titania Nipper Compliance**: Executive scorecards (CIS, NIST SP 800-53, PCI-DSS), letter grades (A-F), and downloadable standalone HTML executive audit reports.
3. **NCM Configuration Drift**: Gold standard baseline vs running-config diff tracker detecting unauthorized changes and security-critical additions/deletions.
4. **Remote Perimeter Scanner**: Concurrent TCP port scanner and service banner grabber probing external exposure.
5. **Attack Surface Correlator**: Correlates external perimeter open ports with interior firewall rules to confirm live exploitable attack pathways.

### Category 2: Fleet & Automation
6. **Fleet & AWX Central**: Central inventory table, live fleet-wide concurrent security audit, risk heatmap matrix, and one-click AWX Project Bundle (.zip) download.
7. **Live Remote SSH Ops**: Agentless direct SSH connection to pull live running-configs or push hardened remediation commands directly with NVRAM write and live terminal execution log.
8. **Ansible Dual-Mode Runner**: Interactive Check Mode (`--check`) non-destructive assertion verification and authorized remediation execution.
9. **Golden Baselines**: Parameterized Jinja2 template generator for Cisco, Juniper, Fortinet, Palo Alto, and Arista with baseline compliance verification checklist.
10. **Continuous Scheduler**: Background automated fleet audits, interval controls, alert threshold settings, Slack/SIEM Webhook integration, and execution history log.

### Category 3: Security Tools & Enclaves
11. **AST Linter Sandbox**: Deterministic AST analyzer blocking shell backdoors, command injection, and host scope violations.
12. **Ansible Vault Utility**: Interactive credential tool to encrypt and decrypt sensitive device passwords into native Ansible Vault 1.1 AES-256 format.
13. **Security Knowledge Base**: Interactive searchable RAG repository indexing CIS Benchmarks, NIST controls, CVEs, and PCI-DSS rules.

---

## Verified Multi-Vendor Coverage

| Vendor Platform | Operating System | Connection Drivers | Config Module Utilized |
| :--- | :--- | :--- | :--- |
| **Cisco Systems** | IOS, IOS-XE, NX-OS | `network_cli` / SSH | `cisco.ios.ios_config` |
| **Juniper Networks** | Junos OS | `network_cli` / Netconf | `junipernetworks.junos.junos_config` |
| **Fortinet** | FortiOS 6.x / 7.x | `httpapi` / SSH | `fortinet.fortios.fortios_config` |
| **Palo Alto Networks** | PAN-OS 10.x / 11.x | XML API / SSH | `paloaltonetworks.panos.panos_config` |
| **Arista Networks** | EOS | `network_cli` / eAPI | `arista.eos.eos_config` |
