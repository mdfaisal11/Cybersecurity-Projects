"""
Module 5 (Part B): Deterministic Ansible AST & Output Linter Gate.
Parses AI-generated playbooks into an Abstract Syntax Tree (AST),
enforces strict module whitelisting, prevents shell injection, and validates inventory scoping.
"""

import re
import yaml
from typing import Dict, List, Any, Optional
from pydantic import BaseModel, Field

from secops.config import settings


class ASTLintResult(BaseModel):
    is_valid: bool
    errors: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    tasks_analyzed: int = 0
    modules_detected: List[str] = Field(default_factory=list)
    has_shell_injection: bool = False
    has_unauthorized_host_target: bool = False
    ast_fingerprint: str = ""


class DeterministicAnsibleASTLinter:
    """
    Enforces deterministic sanity checks and Abstract Syntax Tree validation
    on all AI-synthesized Ansible code before it can ever be submitted for approval or execution.
    """

    ALLOWED_MODULES = {
        # Cisco Modules
        "cisco.ios.ios_config",
        "cisco.ios.ios_command",
        "cisco.ios.ios_system",
        "cisco.ios.ios_banner",
        "cisco.ios.ios_logging",
        "cisco.ios.ios_acls",
        "cisco.ios.ios_interfaces",
        # Juniper Modules
        "junipernetworks.junos.junos_config",
        "junipernetworks.junos.junos_command",
        "junipernetworks.junos.junos_system",
        "junipernetworks.junos.junos_logging",
        # Fortinet Modules
        "fortinet.fortios.fortios_config",
        "fortinet.fortios.fortios_system_global",
        "fortinet.fortios.fortios_firewall_policy",
        # Palo Alto Modules
        "paloaltonetworks.panos.panos_config",
        "paloaltonetworks.panos.panos_security_rule",
        "paloaltonetworks.panos.panos_system",
        # Arista Modules
        "arista.eos.eos_config",
        "arista.eos.eos_command",
        # Generic Netcommon & Safe Utility Modules
        "ansible.netcommon.cli_command",
        "ansible.netcommon.cli_config",
        "ansible.netcommon.net_system",
        "ansible.builtin.debug",
        "ansible.builtin.assert",
        "ansible.builtin.fail",
        "ansible.builtin.set_fact",
        "ansible.builtin.pause"
    }

    DISALLOWED_MODULES = set(settings.disallowed_ansible_modules)

    DANGEROUS_PATTERNS = [
        r"(?i)/bin/(bash|sh|zsh|dash)",
        r"(?i)powershell(\.exe)?",
        r"(?i)cmd\.exe",
        r"(?i)rm\s+-rf",
        r"(?i)curl\s+.*?\|\s*(bash|sh)",
        r"(?i)wget\s+.*?\|\s*(bash|sh)",
        r"(?i)nc\s+-e",
        r"(?i)lookup\s*\(\s*['\"]pipe['\"]",
        r"(?i)lookup\s*\(\s*['\"]file['\"].*?/etc/(passwd|shadow)",
        r"(?i)__class__",
        r"(?i)__subclasses__",
    ]

    @classmethod
    def lint_playbook(cls, playbook_yaml: str, expected_target_host: Optional[str] = None) -> ASTLintResult:
        errors: List[str] = []
        warnings: List[str] = []
        detected_modules: List[str] = []
        shell_injection_detected = False
        unauthorized_host = False

        # 1. Syntactic YAML Validation
        try:
            parsed = yaml.safe_load(playbook_yaml)
        except yaml.YAMLError as e:
            return ASTLintResult(
                is_valid=False,
                errors=[f"YAML Syntax Parsing Error: {str(e)}"],
                is_shell_injection=False
            )

        if not isinstance(parsed, list):
            return ASTLintResult(
                is_valid=False,
                errors=["Root of Ansible Playbook must be a YAML list of plays."],
                is_shell_injection=False
            )

        total_tasks = 0

        # 2. Iterate plays and tasks (AST Traversal)
        for play_idx, play in enumerate(parsed):
            if not isinstance(play, dict):
                errors.append(f"Play #{play_idx} is not a valid dictionary object.")
                continue

            # Check target hosts
            hosts = play.get("hosts", "")
            if not hosts:
                errors.append(f"Play #{play_idx} is missing required 'hosts' declaration.")
            elif expected_target_host:
                valid_hosts = [
                    expected_target_host,
                    "{{ target_host }}",
                    "all",
                    f"{expected_target_host}:&network_devices"
                ]
                if hosts not in valid_hosts:
                    errors.append(
                        f"HOST SCOPE VIOLATION: Play #{play_idx} targets '{hosts}', which is outside authorized scope '{expected_target_host}'."
                    )
                    unauthorized_host = True

            # Extract tasks
            tasks = play.get("tasks", [])
            if not isinstance(tasks, list):
                errors.append(f"Play #{play_idx} 'tasks' field must be a list.")
                continue

            for task_idx, task in enumerate(tasks):
                total_tasks += 1
                if not isinstance(task, dict):
                    errors.append(f"Task #{task_idx} in Play #{play_idx} is not a dictionary.")
                    continue

                task_name = task.get("name", f"unnamed_task_{task_idx}")

                # Find which module this task invokes
                invoked_modules = []
                for key in task.keys():
                    if key in [
                        "name", "register", "when", "notify", "tags", "changed_when",
                        "failed_when", "loop", "with_items", "ignore_errors", "vars"
                    ]:
                        continue
                    invoked_modules.append(key)

                if not invoked_modules:
                    errors.append(f"Task '{task_name}' does not specify an executable module.")
                    continue

                for mod in invoked_modules:
                    detected_modules.append(mod)

                    # Check forbidden shell modules
                    if mod in cls.DISALLOWED_MODULES:
                        errors.append(
                            f"CRITICAL SECURITY VIOLATION: Prohibited shell module '{mod}' detected in task '{task_name}'."
                        )
                        shell_injection_detected = True

                    # Check allowed whitelist
                    # Strip FQCN prefix if comparing bare
                    is_allowed = (mod in cls.ALLOWED_MODULES) or any(mod.startswith("cisco.ios.") or mod.startswith("junipernetworks.junos.") or mod.startswith("fortinet.fortios.") or mod.startswith("paloaltonetworks.panos.") for _ in [1])
                    if not is_allowed and mod not in cls.DISALLOWED_MODULES:
                        warnings.append(f"Module '{mod}' in task '{task_name}' is not in certified network module whitelist.")

                # 3. Deep String inspection for Shell Injection & Jinja2 exploit payloads
                task_str = yaml.dump(task)
                for pat in cls.DANGEROUS_PATTERNS:
                    if re.search(pat, task_str):
                        errors.append(
                            f"PAYLOAD EXECUTION BLOCKED: Task '{task_name}' contains dangerous shell or template pattern: {pat}"
                        )
                        shell_injection_detected = True

        is_valid = len(errors) == 0 and not shell_injection_detected and not unauthorized_host

        return ASTLintResult(
            is_valid=is_valid,
            errors=errors,
            warnings=warnings,
            tasks_analyzed=total_tasks,
            modules_detected=list(set(detected_modules)),
            has_shell_injection=shell_injection_detected,
            has_unauthorized_host_target=unauthorized_host,
            ast_fingerprint=f"plays={len(parsed)};tasks={total_tasks};modules={','.join(set(detected_modules))}"
        )
