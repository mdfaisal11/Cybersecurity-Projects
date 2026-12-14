"""
Configuration Drift & Baseline Tracking Engine (ManageEngine NCM capability).
Compares device running-configurations against approved Gold Standard Baselines,
detects unauthorized configuration changes, and tracks configuration drift over time.
"""

import difflib
import hashlib
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field


class DriftItem(BaseModel):
    line_number: int
    change_type: str  # ADDED, REMOVED, MODIFIED
    content: str
    is_security_critical: bool
    explanation: str


class DriftAnalysisReport(BaseModel):
    baseline_id: str
    target_device: str
    baseline_hash: str
    current_hash: str
    analysis_timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    total_drift_lines: int
    critical_drift_count: int
    drift_score: str  # NO_DRIFT, LOW_DRIFT, MEDIUM_DRIFT, CRITICAL_DRIFT
    drift_percentage: float
    items: List[DriftItem] = Field(default_factory=list)
    unified_diff: str


class ConfigurationDriftEngine:
    """
    Tracks and analyzes configuration drift against established security baselines.
    Flags unauthorized changes to management lines, credentials, ACLs, and routing.
    """

    SECURITY_SENSITIVE_PATTERNS = [
        "transport input",
        "enable password",
        "enable secret",
        "username",
        "password",
        "snmp-server",
        "access-list",
        "permit",
        "deny",
        "ip http",
        "ip ssh",
        "crypto",
        "route",
        "spanning-tree",
        "logging host",
        "ntp server",
        "allowaccess",
        "firewall policy"
    ]

    @classmethod
    def analyze_drift(
        cls,
        baseline_config: str,
        current_config: str,
        baseline_id: str = "GOLD-BASELINE-01",
        device_id: str = "TARGET-DEVICE"
    ) -> DriftAnalysisReport:
        base_lines = [l.strip() for l in baseline_config.splitlines() if l.strip() and not l.strip().startswith("!")]
        curr_lines = [l.strip() for l in current_config.splitlines() if l.strip() and not l.strip().startswith("!")]

        base_hash = hashlib.sha256(baseline_config.encode()).hexdigest()
        curr_hash = hashlib.sha256(current_config.encode()).hexdigest()

        diff = list(difflib.unified_diff(
            base_lines,
            curr_lines,
            fromfile=f"baseline_{baseline_id}",
            tofile=f"running_{device_id}",
            lineterm=""
        ))

        drift_items: List[DriftItem] = []
        critical_count = 0

        line_num = 1
        for line in diff:
            if line.startswith("---") or line.startswith("+++") or line.startswith("@@"):
                continue

            change_type = None
            content = ""

            if line.startswith("+"):
                change_type = "ADDED (UNAUTHORIZED)"
                content = line[1:].strip()
            elif line.startswith("-"):
                change_type = "REMOVED (HARDENING MISSING)"
                content = line[1:].strip()

            if change_type and content:
                # Check if change touches security controls
                is_crit = any(pat in content.lower() for pat in cls.SECURITY_SENSITIVE_PATTERNS)
                if is_crit:
                    critical_count += 1
                    explanation = f"Critical security drift: Modifies security-sensitive directive '{content}'."
                else:
                    explanation = f"Operational drift: Line '{content}' differs from baseline."

                drift_items.append(DriftItem(
                    line_number=line_num,
                    change_type=change_type,
                    content=content,
                    is_security_critical=is_crit,
                    explanation=explanation
                ))
                line_num += 1

        total_drift = len(drift_items)
        max_lines = max(len(base_lines), len(curr_lines), 1)
        drift_pct = round((total_drift / max_lines) * 100, 2)

        if total_drift == 0:
            score = "NO_DRIFT"
        elif critical_count > 0 or drift_pct > 25:
            score = "CRITICAL_DRIFT"
        elif drift_pct > 10:
            score = "MEDIUM_DRIFT"
        else:
            score = "LOW_DRIFT"

        return DriftAnalysisReport(
            baseline_id=baseline_id,
            target_device=device_id,
            baseline_hash=base_hash,
            current_hash=curr_hash,
            total_drift_lines=total_drift,
            critical_drift_count=critical_count,
            drift_score=score,
            drift_percentage=drift_pct,
            items=drift_items,
            unified_diff="\n".join(diff)
        )
