"""
Module: Automated Scheduled Audits & Continuous Compliance Monitoring Engine.
Runs background periodic fleet audits, records compliance drift history,
and dispatches webhook/SIEM alerts upon security degradation or critical CVE detection.
"""

import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Any
from pydantic import BaseModel, Field
import urllib.request
import urllib.error

from secops.config import DATA_DIR
from secops.engine.inventory import CentralInventoryManager
from secops.engine.fleet_orchestrator import CentralFleetOrchestrator, FleetPostureReport


class HistoricalAuditRecord(BaseModel):
    run_id: str
    timestamp: str
    total_devices: int
    compliant_devices: int
    vulnerable_devices: int
    fleet_compliance_percentage: float
    fleet_grade: str
    total_critical_violations: int
    total_high_violations: int
    alert_triggered: bool = False
    alert_message: Optional[str] = None
    target_group: Optional[str] = "all"


class SchedulerConfig(BaseModel):
    is_running: bool = False
    interval_minutes: int = 60
    alert_threshold: float = 80.0
    webhook_url: Optional[str] = None
    target_group: Optional[str] = None
    last_run_timestamp: Optional[str] = None
    next_run_timestamp: Optional[str] = None
    total_runs_completed: int = 0


class ContinuousAuditScheduler:
    """
    Background Continuous Audit Scheduler.
    Executes automated batch compliance evaluations, logs drift history,
    and alerts SecOps teams via Webhook / Syslog integration.
    """

    HISTORY_FILE = DATA_DIR / "audit_history.json"
    CONFIG_FILE = DATA_DIR / "scheduler_config.json"

    def __init__(self, inventory_mgr: Optional[CentralInventoryManager] = None):
        self.inv = inventory_mgr or CentralInventoryManager()
        self.orchestrator = CentralFleetOrchestrator(inventory_mgr=self.inv)
        self.config = SchedulerConfig()
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self.history: List[HistoricalAuditRecord] = []
        self._load_state()

    def _load_state(self):
        """Loads saved scheduler configuration and historical logs."""
        if self.CONFIG_FILE.exists():
            try:
                with open(self.CONFIG_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.config = SchedulerConfig(**data)
                    self.config.is_running = False  # Always start idle on startup until explicitly commanded
            except Exception:
                pass

        if self.HISTORY_FILE.exists():
            try:
                with open(self.HISTORY_FILE, "r", encoding="utf-8") as f:
                    records = json.load(f)
                    self.history = [HistoricalAuditRecord(**r) for r in records]
            except Exception:
                self.history = []

    def _save_history(self):
        """Persists audit history to disk."""
        self.HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(self.HISTORY_FILE, "w", encoding="utf-8") as f:
            json.dump([h.model_dump() for h in self.history[-50:]], f, indent=2)

    def _save_config(self):
        """Persists scheduler configuration to disk."""
        self.CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(self.CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(self.config.model_dump(), f, indent=2)

    def start(self):
        """Starts the background continuous audit scheduler thread."""
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self.config.is_running = True
        self._thread = threading.Thread(target=self._scheduler_loop, daemon=True, name="SecOpsAuditScheduler")
        self._thread.start()
        self._save_config()

    def stop(self):
        """Stops the scheduler thread."""
        self._stop_event.set()
        self.config.is_running = False
        self.config.next_run_timestamp = None
        self._save_config()

    def configure(
        self,
        interval_minutes: Optional[int] = None,
        alert_threshold: Optional[float] = None,
        webhook_url: Optional[str] = None,
        target_group: Optional[str] = None
    ) -> SchedulerConfig:
        """Updates scheduler parameters."""
        if interval_minutes is not None and interval_minutes > 0:
            self.config.interval_minutes = interval_minutes
        if alert_threshold is not None and 0.0 <= alert_threshold <= 100.0:
            self.config.alert_threshold = alert_threshold
        if webhook_url is not None:
            self.config.webhook_url = webhook_url if webhook_url.strip() else None
        if target_group is not None:
            self.config.target_group = target_group if target_group.strip() else None

        self._save_config()
        return self.config

    def _scheduler_loop(self):
        """Internal background polling loop."""
        while not self._stop_event.is_set():
            # Execute audit run
            self.execute_scheduled_audit()

            # Sleep in 1-second intervals so we can respond quickly to stop requests
            sleep_seconds = max(10, self.config.interval_minutes * 60)
            next_ts = time.time() + sleep_seconds
            self.config.next_run_timestamp = datetime.fromtimestamp(next_ts, tz=timezone.utc).isoformat()
            self._save_config()

            for _ in range(sleep_seconds):
                if self._stop_event.is_set():
                    break
                time.sleep(1)

    def execute_scheduled_audit(self) -> HistoricalAuditRecord:
        """
        Executes a single fleet audit cycle, records history, and dispatches alerts.
        Can be called manually or by the background scheduler.
        """
        report: FleetPostureReport = self.orchestrator.audit_fleet(group=self.config.target_group)

        # Check alert conditions
        alert_triggered = False
        alert_reason = None

        if report.fleet_compliance_percentage < self.config.alert_threshold:
            alert_triggered = True
            alert_reason = (
                f"Fleet compliance score ({report.fleet_compliance_percentage:.1f}%) "
                f"fell below required threshold ({self.config.alert_threshold:.1f}%)."
            )
        elif report.total_critical_violations > 0:
            alert_triggered = True
            alert_reason = f"Detected {report.total_critical_violations} CRITICAL security violations across fleet."

        record = HistoricalAuditRecord(
            run_id=f"RUN-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}",
            timestamp=datetime.now(timezone.utc).isoformat(),
            total_devices=report.total_devices,
            compliant_devices=report.compliant_devices,
            vulnerable_devices=report.vulnerable_devices,
            fleet_compliance_percentage=report.fleet_compliance_percentage,
            fleet_grade=report.fleet_grade,
            total_critical_violations=report.total_critical_violations,
            total_high_violations=report.total_high_violations,
            alert_triggered=alert_triggered,
            alert_message=alert_reason,
            target_group=self.config.target_group or "all"
        )

        self.history.append(record)
        self.config.last_run_timestamp = record.timestamp
        self.config.total_runs_completed += 1
        self._save_history()
        self._save_config()

        # Send Webhook alert if configured
        if alert_triggered and self.config.webhook_url:
            self._dispatch_webhook_alert(record)

        return record

    def _dispatch_webhook_alert(self, record: HistoricalAuditRecord):
        """Sends asynchronous alert payload to corporate Webhook URL."""
        try:
            payload = json.dumps({
                "alert": "NetworkSecOps Compliance Violation",
                "severity": "CRITICAL" if record.total_critical_violations > 0 else "WARNING",
                "run_id": record.run_id,
                "timestamp": record.timestamp,
                "fleet_compliance_percentage": record.fleet_compliance_percentage,
                "grade": record.fleet_grade,
                "critical_violations": record.total_critical_violations,
                "reason": record.alert_message
            }).encode("utf-8")

            req = urllib.request.Request(
                self.config.webhook_url,
                data=payload,
                headers={"Content-Type": "application/json", "User-Agent": "NetworkSecOps-AuditScheduler/2.0"},
                method="POST"
            )
            # Short timeout to avoid blocking
            with urllib.request.urlopen(req, timeout=5) as resp:
                pass
        except Exception:
            # Non-blocking error handling for external webhook failures
            pass

    def get_status(self) -> Dict[str, Any]:
        """Returns current operational status."""
        return {
            "config": self.config.model_dump(),
            "history_count": len(self.history),
            "recent_records": [r.model_dump() for r in self.history[-10:]]
        }
