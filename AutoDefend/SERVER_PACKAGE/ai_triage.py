"""AutoDefend SIEM — Plain-English triage + risk scoring (extended)"""
from datetime import datetime, timezone, timedelta

NEPAL = timezone(timedelta(hours=5, minutes=45))
NPT = "NPT"


def now_npt(): return datetime.now(NEPAL)


BH = {"weekdays": [0, 1, 2, 3, 4], "start": 9, "end": 18}


def is_business_hours(dt=None):
    if dt is None: dt = now_npt()
    if dt.tzinfo is None: dt = dt.replace(tzinfo=NEPAL)
    dt = dt.astimezone(NEPAL)
    return dt.weekday() in BH["weekdays"] and BH["start"] <= dt.hour < BH["end"]


def behavior_multiplier(ts):
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None: dt = dt.replace(tzinfo=timezone.utc)
        return 1.0 if is_business_hours(dt) else 1.5
    except Exception:
        return 1.0


TRANSLATIONS = {
    "BRUTE_FORCE": (
        "Brute Force Attack Detected",
        "An attacker made repeated automated login attempts in a short window, indicating a password guessing attack.",
        "High risk of account compromise and unauthorized access.",
        "Block the source IP immediately, reset the targeted account password, and review authentication logs."
    ),
    "FAILED_LOGIN": (
        "Failed Login Attempt",
        "A login attempt was rejected, typically due to incorrect credentials.",
        "Low if isolated. High if repeated from the same IP.",
        "Monitor for repeated failures. Investigate if attempts are from unusual locations."
    ),
    "LOGIN_SUCCESS": (
        "Successful Login",
        "A user authenticated successfully to the system.",
        "Informational — verify origin is expected.",
        "Confirm login came from a trusted device and expected location."
    ),
    "SUCCESSFUL_LOGIN": (
        "Successful Login",
        "A user authenticated successfully to the system.",
        "Informational — verify origin is expected.",
        "Confirm login came from a trusted device and expected location."
    ),
    "PORT_SCAN": (
        "Network Port Scan Detected",
        "A remote host probed multiple ports in rapid succession — classic network reconnaissance behavior preceding an attack.",
        "High — reconnaissance activity typically precedes exploitation.",
        "Block the source IP and review network perimeter rules."
    ),
    "SUSPICIOUS_PROCESS": (
        "Hacking Tool Detected",
        "A process commonly associated with attackers or penetration testing tools is running on the endpoint.",
        "Critical if unauthorized — may indicate active compromise.",
        "Kill the process, isolate the host, and investigate how it was launched."
    ),
    "SUSPICIOUS_CONNECTION": (
        "Suspicious Outbound Connection",
        "An outbound connection was made to a port commonly used by malware for Command & Control communication.",
        "High — possible C2 beaconing or data exfiltration.",
        "Isolate the host, inspect all running processes, and review DNS and proxy logs."
    ),
    "SPECIAL_PRIVILEGE": (
        "Special Privilege Assigned",
        "A user or process was granted elevated administrator or special privileges.",
        "Informational unless unexpected.",
        "Confirm the privilege escalation was authorized by IT."
    ),
    "ACCOUNT_LOCKOUT": (
        "Account Locked Out",
        "Windows locked a user account after too many failed login attempts.",
        "Medium — may indicate a brute force attempt or misconfigured service.",
        "Verify with the user directly. Unlock if legitimate. Investigate source if suspicious."
    ),
    "RANSOMWARE_MASS_ENCRYPTION": (
        "Ransomware Mass File Encryption",
        "A process is rapidly modifying a large number of files — classic ransomware encryption behavior.",
        "CRITICAL — imminent data loss. Act immediately.",
        "Kill the process NOW, disconnect the host from the network, restore from offline backup."
    ),
    "RANSOMWARE_PROCESS": (
        "Known Ransomware Process Running",
        "A binary matching known ransomware signatures is executing on the endpoint.",
        "CRITICAL — active ransomware infection.",
        "Terminate process immediately, isolate host, preserve forensic evidence, restore from backup."
    ),
    "RANSOMWARE_NOTE": (
        "Ransom Note Detected",
        "A ransom demand text file was created on disk — ransomware has already executed.",
        "CRITICAL — encryption may already be complete.",
        "Isolate host immediately, do NOT pay ransom, restore from last clean backup."
    ),
    "RANSOMWARE_EXTENSION": (
        "Ransomware File Extension Found",
        "Files have been renamed with extensions associated with ransomware encryption.",
        "CRITICAL — data is being or has been encrypted.",
        "Isolate host, identify affected shares, restore from backup."
    ),
    "RANSOMWARE_SHADOW_DELETE": (
        "Shadow Copy Deletion Attempt",
        "A process is attempting to delete Windows Volume Shadow Copies, preventing recovery — a hallmark of ransomware.",
        "CRITICAL — recovery inhibition in progress.",
        "Kill the process immediately, use offline backups only."
    ),
    "SHADOW_IT_DETECTED": (
        "Unauthorized SaaS Service Detected",
        "Network activity to a non-approved cloud service or SaaS application was detected.",
        "Low to Medium — data exposure risk depending on service.",
        "Review with user's manager. Add to approved list or block via proxy policy."
    ),
    "DEFENSE_ACTION": (
        "Automated Defense Action Taken",
        "AutoDefend SIEM automatically responded to a threat event.",
        "Containment — verify the action was correct.",
        "Review the blocked IP or killed process in the Blocklist / Cases pages."
    ),
    "WINDOWS_EVENT": (
        "Windows Security Event",
        "A Windows Security audit event was recorded.",
        "Informational — review in context of surrounding events.",
        "Cross-reference with other events from the same host and timeframe."
    ),
    "VULNERABILITY": (
        "Vulnerability Detected",
        "A known CVE vulnerability affects software on this host.",
        "Medium to High depending on CVSS score and exploitability.",
        "Apply vendor patch or upgrade the affected package immediately."
    ),
    "FIM_CHANGE": (
        "File Integrity Change Detected",
        "A monitored file has been modified since the last baseline snapshot.",
        "Low to High — depends on which file changed.",
        "Verify the change was authorized. If unexpected, investigate for compromise."
    ),
    "GENERIC": (
        "Security Event",
        "A generic security-relevant event was recorded.",
        "Informational.",
        "Review raw event details."
    ),
}

# Base severity weights
SEV_WEIGHTS = {
    "CRITICAL": 90,
    "HIGH": 68,
    "MEDIUM": 42,
    "LOW": 18,
    "INFO": 5,
}

# Event type bonuses
EVENT_BONUS = {
    "RANSOMWARE_MASS_ENCRYPTION": 12,
    "RANSOMWARE_PROCESS": 12,
    "RANSOMWARE_NOTE": 10,
    "RANSOMWARE_EXTENSION": 10,
    "RANSOMWARE_SHADOW_DELETE": 12,
    "BRUTE_FORCE": 8,
    "SUSPICIOUS_PROCESS": 6,
    "PORT_SCAN": 4,
    "SUSPICIOUS_CONNECTION": 6,
    "ACCOUNT_LOCKOUT": 4,
}

# Threat intel hit bonus
INTEL_BONUS = 10

# After-hours penalty
AFTER_HOURS_BONUS = 12


def plain_english(event_type, message="", severity="LOW"):
    t = TRANSLATIONS.get(event_type)
    if not t:
        return {
            "title": event_type.replace("_", " ").title(),
            "summary": message or "No additional context available.",
            "impact": f"{severity} severity event.",
            "action": "Review the raw event details and correlate with other activity.",
        }
    return {"title": t[0], "summary": t[1], "impact": t[2], "action": t[3]}


def risk_score(event_type, severity, ts, has_intel_hit=False, after_hrs=False):
    base = SEV_WEIGHTS.get(severity, 18)
    bonus = EVENT_BONUS.get(event_type, 0)
    intel = INTEL_BONUS if has_intel_hit else 0
    ah = AFTER_HOURS_BONUS if after_hrs else 0
    mult = behavior_multiplier(ts)
    raw = (base + bonus + intel + ah) * mult
    return min(100, int(raw))


def enrich_event(event):
    etype = event.get("event_type", "GENERIC")
    sev = event.get("severity", "LOW")
    ts = event.get("timestamp", now_npt().isoformat())

    pe = plain_english(etype, event.get("message", ""), sev)
    event["ai_title"]   = pe["title"]
    event["ai_summary"] = pe["summary"]
    event["ai_impact"]  = pe["impact"]
    event["ai_action"]  = pe["action"]

    # Determine after-hours flag
    after_hrs = False
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        after_hrs = not is_business_hours(dt)
        event["after_hours"] = after_hrs
    except Exception:
        event["after_hours"] = False

    # Intel hit flag
    has_intel = bool(event.get("threat_intel_matches"))

    event["risk_score"] = risk_score(etype, sev, ts, has_intel, after_hrs)
    return event