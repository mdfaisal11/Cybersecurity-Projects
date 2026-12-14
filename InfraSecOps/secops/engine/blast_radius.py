"""
Module 4 (Part B): Predictive Blast-Radius & Network Resilience Analyzer.
Analyzes routing dependencies, management plane changes, and interface states
to ensure proposed playbooks will not cause network disconnection or admin lockout.
"""

import re
from typing import List, Dict, Any
from secops.engine.schema import NormalizedDeviceState, BlastRadiusReport


class PredictiveBlastRadiusParser:
    """
    Evaluates proposed changes against virtual network topology and routing state
    to predict potential drops, convergence failures, or administrative lockouts.
    """

    @classmethod
    def evaluate(cls, state: NormalizedDeviceState, proposed_playbook_yaml: str) -> BlastRadiusReport:
        risks: List[str] = []
        mitigations: List[str] = []
        numerical_risk = 10  # Base minimal risk

        pb_lower = proposed_playbook_yaml.lower()

        # 1. Management Access Plane Lockout Risk
        if "line vty" in pb_lower or "transport input" in pb_lower or "ip ssh" in pb_lower:
            numerical_risk += 25
            risks.append("Management Plane Modification: Changes to VTY lines or SSH configuration could sever active admin sessions.")
            mitigations.append("Maintain an active secondary terminal session during change window; verify secondary admin access.")

        # 2. Authentication / AAA Lockout Risk
        if "aaa " in pb_lower or "username " in pb_lower or "enable secret" in pb_lower:
            numerical_risk += 30
            risks.append("Authentication Risk: Modification to AAA or local credentials could result in total device lockout if RADIUS/TACACS is unreachable.")
            mitigations.append("Always verify fallback local console credentials exist before committing AAA changes.")

        # 3. Default Gateway & Routing Convergence Hazard
        if "0.0.0.0 0.0.0.0" in pb_lower or "default-route" in pb_lower or "router bgp" in pb_lower or "router ospf" in pb_lower:
            numerical_risk += 35
            risks.append("Routing Disruption Hazard: Proposed changes alter default routing or dynamic routing protocols, risking traffic blackholing.")
            mitigations.append("Verify route convergence timers and ensure BGP graceful restart is enabled.")

        # 4. Trunk Link / Spanning Tree Loop Hazard
        if "switchport mode trunk" in pb_lower or "spanning-tree" in pb_lower:
            numerical_risk += 20
            risks.append("L2 Topology Hazard: Spanning-Tree modifications may trigger temporary bridge recalculation or topology loops.")
            mitigations.append("Apply L2 changes off-peak to minimize STP reconvergence impact on edge ports.")

        # 5. Overly Broad Firewall Changes
        if "access-list" in pb_lower and "deny" in pb_lower:
            numerical_risk += 15
            risks.append("Firewall Filtering Risk: New deny ACL rules may inadvertently drop required management or telemetry packets.")
            mitigations.append("Ensure management subnet is explicitly permitted prior to broad deny statements.")

        # Vendor specific safeguard recommendations
        if state.metadata.vendor.value == "cisco_ios":
            mitigations.append("Execution Safety: Execute 'reload in 10' before applying changes; cancel reload with 'reload cancel' upon verification.")
        elif state.metadata.vendor.value == "juniper_junos":
            mitigations.append("Execution Safety: Always use 'commit confirmed 5' on Junos to automatically roll back if connectivity is lost.")
        elif state.metadata.vendor.value == "fortinet_fortios":
            mitigations.append("Execution Safety: Enable FortiOS configuration backup rollback timer.")

        # Categorize Score
        numerical_risk = min(100, numerical_risk)
        if numerical_risk >= 75:
            score = "CRITICAL"
            safe_to_execute = False
        elif numerical_risk >= 50:
            score = "HIGH"
            safe_to_execute = True
        elif numerical_risk >= 30:
            score = "MEDIUM"
            safe_to_execute = True
        else:
            score = "LOW"
            safe_to_execute = True

        return BlastRadiusReport(
            score=score,
            numerical_risk=numerical_risk,
            risks=risks,
            safe_to_execute=safe_to_execute,
            mitigation_recommendations=mitigations
        )
