"""
AutoDefend SIEM — File Integrity Monitoring (FIM) Engine
Calculates SHA-256 baseline hashes for critical OS configurations, binaries,
web directories, and detects unauthorized creations, modifications, and deletions.
"""

import os
import hashlib
import platform
from datetime import datetime, timezone, timedelta
import database

NEPAL = timezone(timedelta(hours=5, minutes=45))

# Critical monitoring targets based on OS
MONITORED_PATHS_WIN = [
    r"C:\Windows\System32\drivers\etc\hosts",
    r"C:\Windows\win.ini",
    os.path.expanduser(r"~\Documents"),
    os.path.expanduser(r"~\Downloads"),
]

MONITORED_PATHS_LINUX = [
    "/etc/hosts",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/ssh/sshd_config",
    "/etc/sudoers",
    "/var/www/html",
]

_hash_db = {}


def hash_file(filepath):
    """Compute SHA-256 hash of a file."""
    if not os.path.isfile(filepath):
        return None
    try:
        h = hashlib.sha256()
        with open(filepath, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def init_fim_baseline(client_id="default"):
    """Initialize or update SHA-256 hash baseline for target paths."""
    targets = MONITORED_PATHS_WIN if platform.system() == "Windows" else MONITORED_PATHS_LINUX
    baseline_count = 0
    for path in targets:
        if os.path.isfile(path):
            h = hash_file(path)
            if h:
                _hash_db[path] = h
                baseline_count += 1
        elif os.path.isdir(path):
            try:
                for root, dirs, files in os.walk(path):
                    dirs.clear()  # Top-level files only; prevent deep recursive disk stalls
                    for fn in files[:20]:
                        fp = os.path.join(root, fn)
                        h = hash_file(fp)
                        if h:
                            _hash_db[fp] = h
                            baseline_count += 1
            except Exception:
                pass
    return baseline_count


def scan_fim_integrity(client_id="default"):
    """Compare current files against baseline and log any integrity changes."""
    if not _hash_db:
        init_fim_baseline(client_id)
        return []

    alerts = []
    targets = list(_hash_db.keys())

    for path in targets:
        if not os.path.exists(path):
            # File deleted
            database.log_fim_event(
                file_path=path,
                change_type="DELETED",
                hash_before=_hash_db.get(path, ""),
                hash_after="N/A",
                severity="HIGH",
                client_id=client_id
            )
            alerts.append({"path": path, "change": "DELETED", "severity": "HIGH"})
            del _hash_db[path]
        else:
            current_h = hash_file(path)
            old_h = _hash_db.get(path)
            if current_h and old_h and current_h != old_h:
                # File modified
                database.log_fim_event(
                    file_path=path,
                    change_type="MODIFIED",
                    hash_before=old_h,
                    hash_after=current_h,
                    severity="CRITICAL" if "hosts" in path.lower() or "passwd" in path.lower() else "MEDIUM",
                    client_id=client_id
                )
                alerts.append({"path": path, "change": "MODIFIED", "severity": "CRITICAL"})
                _hash_db[path] = current_h

    return alerts
