"""
AutoDefend SIEM — Log Retention & Storage Lifecycle Engine
Enforces hot/warm/cold log retention policies, monitors database disk footprint,
and performs automated compliance archival and purging.
"""

import os
from datetime import datetime, timezone, timedelta
import database

DB_FILE = "autodefend.db"


def get_storage_metrics():
    """Calculate database size, record counts, and disk utilization."""
    size_bytes = 0
    if os.path.exists(DB_FILE):
        size_bytes = os.path.getsize(DB_FILE)

    size_mb = round(size_bytes / (1024 * 1024), 2)
    stats = database.get_event_stats()

    return {
        "db_size_mb": size_mb,
        "total_security_events": stats.get("total", 0),
        "total_fim_events": stats.get("fim_count", 0),
        "total_object_audits": stats.get("object_access_count", 0),
        "active_cases": stats.get("open_cases", 0),
        "storage_status": "OPTIMAL" if size_mb < 500 else "ELEVATED" if size_mb < 2000 else "PURGE_RECOMMENDED"
    }


def execute_retention_enforcement():
    """Runs automated purge according to defined retention policies."""
    policies = database.get_retention_policies()
    purged_summary = {}

    for _, row in policies.iterrows():
        log_type = row["log_type"]
        days = int(row["retention_days"])
        if log_type == "Security Events":
            count = database.purge_expired_logs(days)
            purged_summary[log_type] = count

    return purged_summary
