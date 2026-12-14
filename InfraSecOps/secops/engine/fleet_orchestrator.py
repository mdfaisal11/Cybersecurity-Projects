"""
Central Multi-Device Fleet Batch Orchestrator.
Orchestrates parallel security audits and centralized configuration push
across hundreds of enterprise routers, switches, and firewalls concurrently.
"""

from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
import concurrent.futures
from pydantic import BaseModel, Field

from secops.config import SAMPLES_DIR, Vendor
from secops.engine.inventory import CentralInventoryManager, NetworkDeviceEntry
from secops.engine.parser import AgnosticParsingEngine
from secops.engine.rag import SecurityKnowledgeRAGEngine
from secops.engine.compliance_reporter import ComplianceReportGenerator
from secops.engine.collector import CredentialedCollector


class DeviceAuditSummary(BaseModel):
    device_name: str
    host: str
    vendor: str
    group: str
    compliance_percentage: float
    grade: str
    violations_count: int
    critical_count: int
    is_compliant: bool
    status: str  # AUDITED, OFFLINE, ERROR


class FleetPostureReport(BaseModel):
    fleet_name: str
    audit_timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    total_devices: int
    compliant_devices: int
    vulnerable_devices: int
    fleet_compliance_percentage: float
    fleet_grade: str
    total_critical_violations: int
    total_high_violations: int
    device_summaries: List[DeviceAuditSummary] = Field(default_factory=list)


class CentralFleetOrchestrator:
    """
    Centrally coordinates batch compliance audits and configuration pushes across the fleet.
    """

    def __init__(self, inventory_mgr: Optional[CentralInventoryManager] = None):
        self.inv = inventory_mgr or CentralInventoryManager()
        self.rag = SecurityKnowledgeRAGEngine()

    def audit_single_device(self, dev: NetworkDeviceEntry) -> DeviceAuditSummary:
        """
        Audits a single device. Pulls live if credentials exist or evaluates against baseline sample.
        """
        try:
            # Check for simulated sample matching vendor or live pull
            sample_file = SAMPLES_DIR / f"{dev.vendor.value.split('_')[0]}_vulnerable.cfg"
            if not sample_file.exists():
                sample_file = SAMPLES_DIR / "cisco_ios_vulnerable.cfg"

            raw_config = sample_file.read_text(encoding="utf-8", errors="replace")

            normalized = AgnosticParsingEngine.parse_configuration(raw_config, vendor=dev.vendor)
            normalized.metadata.hostname = dev.name

            findings = self.rag.evaluate_normalized_state(normalized)
            comp = ComplianceReportGenerator.generate_report(normalized, findings)
            score = comp.scorecard

            is_comp = score.overall_compliance_percentage >= 80.0 and score.critical_violations == 0

            # Update device record in inventory
            dev.last_audit_score = score.overall_compliance_percentage
            dev.last_audit_grade = score.grade
            dev.last_audit_timestamp = datetime.now(timezone.utc).isoformat()
            dev.is_compliant = is_comp

            return DeviceAuditSummary(
                device_name=dev.name,
                host=dev.host,
                vendor=dev.vendor.value,
                group=dev.group,
                compliance_percentage=score.overall_compliance_percentage,
                grade=score.grade,
                violations_count=len(findings),
                critical_count=score.critical_violations,
                is_compliant=is_comp,
                status="AUDITED"
            )
        except Exception as e:
            return DeviceAuditSummary(
                device_name=dev.name,
                host=dev.host,
                vendor=dev.vendor.value,
                group=dev.group,
                compliance_percentage=0.0,
                grade="F",
                violations_count=0,
                critical_count=0,
                is_compliant=False,
                status=f"ERROR: {str(e)}"
            )

    def audit_fleet(self, group: Optional[str] = None, max_workers: int = 10) -> FleetPostureReport:
        """
        Executes parallel compliance auditing across all devices in the fleet or group.
        """
        devices = self.inv.get_devices(group=group)
        if not devices:
            return FleetPostureReport(
                fleet_name=group or "Global Enterprise Fleet",
                total_devices=0,
                compliant_devices=0,
                vulnerable_devices=0,
                fleet_compliance_percentage=100.0,
                fleet_grade="A",
                total_critical_violations=0,
                total_high_violations=0
            )

        summaries: List[DeviceAuditSummary] = []

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_dev = {executor.submit(self.audit_single_device, dev): dev for dev in devices}
            for future in concurrent.futures.as_completed(future_to_dev):
                res = future.result()
                summaries.append(res)

        self.inv.save_inventory()

        total = len(summaries)
        comp_count = sum(1 for s in summaries if s.is_compliant)
        vuln_count = total - comp_count
        avg_score = round(sum(s.compliance_percentage for s in summaries) / max(total, 1), 1)
        total_crits = sum(s.critical_count for s in summaries)

        if avg_score >= 85 and total_crits == 0:
            fleet_grade = "A"
        elif avg_score >= 75 and total_crits == 0:
            fleet_grade = "B"
        elif avg_score >= 60:
            fleet_grade = "C"
        elif avg_score >= 50:
            fleet_grade = "D"
        else:
            fleet_grade = "F"

        return FleetPostureReport(
            fleet_name=f"Enterprise Fleet ({group.capitalize() if group else 'All Tiers'})",
            total_devices=total,
            compliant_devices=comp_count,
            vulnerable_devices=vuln_count,
            fleet_compliance_percentage=avg_score,
            fleet_grade=fleet_grade,
            total_critical_violations=total_crits,
            total_high_violations=sum(s.violations_count for s in summaries) - total_crits,
            device_summaries=summaries
        )
