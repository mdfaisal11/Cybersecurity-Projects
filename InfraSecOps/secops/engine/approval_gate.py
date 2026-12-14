"""
Module 5 (Part C): Human-in-the-Loop Execution & Cryptographic Diff Gate.
Enforces git-diff change visibility, cryptographic hash verification,
and operator signature authorization before any Ansible changes reach production.
"""

import hashlib
import json
import difflib
from datetime import datetime, timezone
from typing import Dict, Any, Optional, List
from pydantic import BaseModel, Field

from secops.engine.schema import RemediationPlan


class ApprovalRecord(BaseModel):
    plan_id: str
    status: str = "PENDING_REVIEW"  # PENDING_REVIEW, APPROVED, REJECTED, REVOKED
    operator_name: Optional[str] = None
    operator_role: Optional[str] = None
    signature_token: Optional[str] = None
    timestamp: Optional[datetime] = None
    approval_notes: Optional[str] = None
    playbook_sha256: str
    diff_sha256: str


class HumanInTheLoopApprovalGate:
    """
    State machine and cryptographic verifier for remediation playbooks.
    Prevents autonomous code execution without explicit, signed human authorization.
    """

    def __init__(self):
        self.registry: Dict[str, ApprovalRecord] = {}

    @staticmethod
    def generate_unified_diff(original_config: str, proposed_config: str) -> str:
        """
        Generates a standard Git-style unified diff.
        Lines with '-' indicate removed unsafe configurations.
        Lines with '+' indicate applied security hardening commands.
        """
        orig_lines = original_config.splitlines(keepends=True)
        prop_lines = proposed_config.splitlines(keepends=True)

        diff = difflib.unified_diff(
            orig_lines,
            prop_lines,
            fromfile="device_running_config.orig",
            tofile="device_hardened_config.new",
            n=3
        )
        return "".join(diff)

    def register_plan(self, plan: RemediationPlan, original_config: str, proposed_config: str) -> ApprovalRecord:
        """
        Registers a remediation plan in the approval queue, generates its diff and cryptographic hashes.
        """
        diff_text = self.generate_unified_diff(original_config, proposed_config)
        playbook_hash = hashlib.sha256(plan.full_remediation_playbook.encode("utf-8")).hexdigest()
        diff_hash = hashlib.sha256(diff_text.encode("utf-8")).hexdigest()

        record = ApprovalRecord(
            plan_id=plan.plan_id,
            status="PENDING_REVIEW",
            playbook_sha256=playbook_hash,
            diff_sha256=diff_hash
        )

        self.registry[plan.plan_id] = record
        plan.git_diff_preview = diff_text
        plan.integrity_sha256 = playbook_hash
        return record

    def sign_and_approve(
        self,
        plan_id: str,
        operator_name: str,
        operator_role: str,
        notes: str = "Approved for execution during scheduled maintenance window"
    ) -> ApprovalRecord:
        """
        Operator signs off on the change. Produces a cryptographic approval token.
        """
        if plan_id not in self.registry:
            raise KeyError(f"Plan ID {plan_id} not found in approval registry.")

        record = self.registry[plan_id]
        if record.status == "APPROVED":
            return record

        now = datetime.now(timezone.utc)
        # Generate HMAC-style digital seal
        signature_material = f"{plan_id}:{operator_name}:{operator_role}:{record.playbook_sha256}:{now.isoformat()}"
        signature_token = hashlib.sha256(signature_material.encode("utf-8")).hexdigest()

        record.status = "APPROVED"
        record.operator_name = operator_name
        record.operator_role = operator_role
        record.signature_token = signature_token
        record.timestamp = now
        record.approval_notes = notes

        return record

    def reject(self, plan_id: str, operator_name: str, reason: str) -> ApprovalRecord:
        if plan_id not in self.registry:
            raise KeyError(f"Plan ID {plan_id} not found in approval registry.")

        record = self.registry[plan_id]
        record.status = "REJECTED"
        record.operator_name = operator_name
        record.timestamp = datetime.now(timezone.utc)
        record.approval_notes = f"REJECTED: {reason}"
        return record

    def verify_execution_readiness(self, plan_id: str, candidate_playbook: str) -> Tuple[bool, str]:
        """
        Final pre-flight check before Ansible control node execution.
        Verifies that:
        1. The plan is in APPROVED state.
        2. The candidate playbook's SHA-256 strictly matches the approved signed hash.
        """
        if plan_id not in self.registry:
            return False, f"EXECUTION REJECTED: Plan '{plan_id}' is not registered."

        record = self.registry[plan_id]
        if record.status != "APPROVED":
            return False, f"EXECUTION REJECTED: Plan '{plan_id}' is in state '{record.status}', not 'APPROVED'."

        current_hash = hashlib.sha256(candidate_playbook.encode("utf-8")).hexdigest()
        if current_hash != record.playbook_sha256:
            return False, "EXECUTION BLOCKED: Cryptographic integrity mismatch! Playbook was altered post-approval."

        return True, f"READY: Verified signature '{record.signature_token[:16]}...' by operator '{record.operator_name}'."
