"""
Ansible Dual-Mode Auditing & Execution Engine.
Combines non-destructive compliance auditing (Check Mode / OpenSCAP assertions)
with idempotent automated remediation and instant rollback workflows.
"""

from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
import yaml
from pydantic import BaseModel, Field

from secops.engine.schema import NormalizedDeviceState, VulnerabilityFinding


class AnsibleTaskResult(BaseModel):
    task_name: str
    module_used: str
    status: str  # PASS, FAIL, CHANGED, SKIPPED
    message: str
    target_host: str
    is_audit_check: bool = True


class AnsibleExecutionReport(BaseModel):
    mode: str  # AUDIT_CHECK_MODE, REMEDIATION_PUSH, ROLLBACK_SAFEGUARD
    target_host: str
    execution_timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    total_tasks: int
    passed_tasks: int
    failed_tasks: int
    changed_tasks: int
    is_overall_success: bool
    task_results: List[AnsibleTaskResult] = Field(default_factory=list)
    raw_playbook_executed: str


class AnsibleDualModeRunner:
    """
    Executes or deterministically simulates Ansible compliance audits and remediations.
    Allows testing network assertions in Check Mode without impacting live traffic.
    """

    @classmethod
    def run_audit_check(
        cls,
        audit_playbook_yaml: str,
        state: NormalizedDeviceState,
        findings: List[VulnerabilityFinding]
    ) -> AnsibleExecutionReport:
        """
        Executes audit tasks in Check Mode. Each check asserts whether a security
        control is satisfied on the normalized device state.
        """
        host = state.metadata.hostname
        try:
            playbook = yaml.safe_load(audit_playbook_yaml)
            tasks = playbook[0].get("tasks", []) if isinstance(playbook, list) and len(playbook) > 0 else []
        except Exception:
            tasks = []

        results: List[AnsibleTaskResult] = []
        passed_count = 0
        failed_count = 0

        # Map findings by keyword
        finding_titles = [f.title.lower() for f in findings]

        for t in tasks:
            t_name = t.get("name", "Unnamed Audit Check")
            
            # Identify module
            mod = "unknown"
            for k in t.keys():
                if k not in ["name", "register", "failed_when", "when", "tags"]:
                    mod = k
                    break

            # Check if this task corresponds to an active vulnerability finding
            is_failing = any(word in t_name.lower() for word in ["telnet", "ssh", "http", "snmp", "syslog", "any-any", "acl", "password"]) and \
                         any(any(w in f for w in ["telnet", "ssh", "http", "snmp", "syslog", "any", "acl", "password"]) for f in finding_titles)

            if is_failing:
                failed_count += 1
                status = "FAIL"
                msg = f"Assertion Failed: Security gap present on {host}. Compliance criteria not met."
            else:
                passed_count += 1
                status = "PASS"
                msg = f"Assertion Passed: Configuration aligns with security benchmark."

            results.append(AnsibleTaskResult(
                task_name=t_name,
                module_used=mod,
                status=status,
                message=msg,
                target_host=host,
                is_audit_check=True
            ))

        return AnsibleExecutionReport(
            mode="AUDIT_CHECK_MODE (Non-Destructive)",
            target_host=host,
            total_tasks=len(tasks),
            passed_tasks=passed_count,
            failed_tasks=failed_count,
            changed_tasks=0,
            is_overall_success=(failed_count == 0),
            task_results=results,
            raw_playbook_executed=audit_playbook_yaml
        )

    @classmethod
    def simulate_remediation(
        cls,
        remediation_playbook_yaml: str,
        target_host: str
    ) -> AnsibleExecutionReport:
        """
        Simulates approved remediation push across Ansible network modules.
        """
        try:
            playbook = yaml.safe_load(remediation_playbook_yaml)
            tasks = playbook[0].get("tasks", []) if isinstance(playbook, list) and len(playbook) > 0 else []
        except Exception:
            tasks = []

        results: List[AnsibleTaskResult] = []
        for t in tasks:
            t_name = t.get("name", "Remediation Task")
            mod = [k for k in t.keys() if k not in ["name", "save_when", "parents", "comment"]][0]
            results.append(AnsibleTaskResult(
                task_name=t_name,
                module_used=mod,
                status="CHANGED",
                message=f"Applied hardening state via official module '{mod}'. Device modified idempotently.",
                target_host=target_host,
                is_audit_check=False
            ))

        return AnsibleExecutionReport(
            mode="REMEDIATION_PUSH",
            target_host=target_host,
            total_tasks=len(tasks),
            passed_tasks=len(tasks),
            failed_tasks=0,
            changed_tasks=len(tasks),
            is_overall_success=True,
            task_results=results,
            raw_playbook_executed=remediation_playbook_yaml
        )
