"""
AutoDefend SIEM — Enterprise Database Layer
Multi-Tenancy, Event Storage, Correlation, File Integrity Monitoring (FIM),
Object Access Auditing, Asset Inventory, Cases, Rules, and Retention Policies.
"""

import sqlite3
import json
import os
import hashlib
import re
import secrets
from datetime import datetime, timezone, timedelta
import pandas as pd

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "autodefend.db")


def hash_password(password: str) -> str:
    """Secure salted SHA-256 password hasher for AutoDefend multi-tenant authentication."""
    salt = "autodefend_siem_secure_salt_2026"
    return hashlib.sha256((salt + str(password)).encode("utf-8")).hexdigest()


def is_office_filter_active(office_id):
    """Checks if an office-specific filter is active (excludes global/all scope)."""
    if not office_id:
        return False
    off = str(office_id).strip().upper()
    return off not in ("ALL", "GLOBAL", "ENTERPRISE NETWORK", "DEFAULT", "*", "ALL OFFICES (ENTERPRISE GLOBAL FLEET)")


def authenticate_user(username, password):
    """Authenticate user credentials and return user info with office scope."""
    if not username or not password:
        return False, None, "Username and password are required."
    conn = get_conn()
    try:
        user = conn.execute("SELECT * FROM users WHERE LOWER(username) = LOWER(?)", (username.strip(),)).fetchone()
        if not user:
            return False, None, "Invalid username or password."
        
        pwd_hash = hash_password(password)
        if user["password_hash"] != pwd_hash:
            return False, None, "Invalid username or password."
        
        # Record last login timestamp
        conn.execute("UPDATE users SET last_login = ? WHERE id = ?", (datetime.utcnow().isoformat(), user["id"]))
        conn.commit()
        
        user_dict = dict(user)
        user_dict.pop("password_hash", None)
        return True, user_dict, "Login successful."
    except Exception as e:
        return False, None, str(e)
    finally:
        conn.close()


def register_user(username, password, full_name="", email="", office_id="", office_name="", role="client"):
    """Register a new office tenant and client user account."""
    if not username or not password or not office_id:
        return False, "Username, password, and Office ID are required."
    
    clean_u = username.strip()
    clean_off = office_id.strip().upper().replace(" ", "-")
    clean_off_name = office_name.strip() or f"{clean_off} Network"
    
    conn = get_conn()
    try:
        existing = conn.execute("SELECT id, office_id FROM users WHERE LOWER(username) = LOWER(?)", (clean_u,)).fetchone()
        if existing:
            # If the user is already registered for this tenant, update the password and credentials
            if str(existing["office_id"]).upper() == clean_off or str(existing[1]).upper() == clean_off:
                pwd_hash = hash_password(password)
                conn.execute("UPDATE users SET password_hash=?, full_name=?, email=? WHERE id=?", (pwd_hash, full_name or clean_u, email, existing["id"]))
                conn.commit()
                return True, f"User '{clean_u}' updated successfully for office '{clean_off}'."
            else:
                # Suffix username for this specific tenant to prevent unique constraint collisions
                clean_u = f"{clean_u}_{clean_off.lower()}"
        
        # Ensure tenant exists in tenants table
        conn.execute("""
            INSERT OR IGNORE INTO tenants (id, name, industry, contact_email, status)
            VALUES (?, ?, 'Corporate Office', ?, 'Active')
        """, (clean_off, clean_off_name, email or f"{clean_u}@autodefend.com"))
        
        pwd_hash = hash_password(password)
        conn.execute("""
            INSERT INTO users (username, password_hash, full_name, email, role, office_id, office_name)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (clean_u, pwd_hash, full_name or clean_u, email, role, clean_off, clean_off_name))
        conn.commit()
        return True, f"Office '{clean_off}' and user '{clean_u}' registered successfully!"
    except Exception as e:
        return False, str(e)
    finally:
        conn.close()


def tenant_exists(tenant_id):
    """Checks if a tenant code already exists in tenants, users, or assets."""
    if not tenant_id:
        return False
    cid = str(tenant_id).strip().upper().replace(" ", "-")
    if cid in ("ALL", "GLOBAL", "ENTERPRISE NETWORK", "DEFAULT", "*", "ALL OFFICES (ENTERPRISE GLOBAL FLEET)"):
        return True
    conn = get_conn()
    try:
        row = conn.execute("SELECT id FROM tenants WHERE UPPER(id) = ?", (cid,)).fetchone()
        if row:
            return True
        row2 = conn.execute("SELECT id FROM users WHERE UPPER(office_id) = ? OR UPPER(username) = ?", (cid, cid)).fetchone()
        if row2:
            return True
        row3 = conn.execute("SELECT id FROM assets WHERE UPPER(client_id) = ?", (cid,)).fetchone()
        if row3:
            return True
        return False
    except Exception:
        return False
    finally:
        conn.close()


def ensure_tenant_exists(tenant_id, tenant_name=""):
    """Ensures an office/tenant exists in the tenants table so it is instantly tracked."""
    if not tenant_id:
        return
    cid = str(tenant_id).strip().upper().replace(" ", "-")
    if cid in ("ALL", "GLOBAL", "ENTERPRISE NETWORK", "DEFAULT", "*", "ALL OFFICES (ENTERPRISE GLOBAL FLEET)"):
        return
    name = str(tenant_name).strip() if tenant_name else f"{cid} Office Fleet"
    conn = get_conn()
    try:
        conn.execute("""
            INSERT OR IGNORE INTO tenants (id, name, industry, contact_email, status)
            VALUES (?, ?, 'Corporate Office', ?, 'Active')
        """, (cid, name, f"{cid.lower()}@autodefend.com"))
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


def get_all_offices():
    """Returns list of all active tenant offices for admin switching and registration."""
    conn = get_conn()
    try:
        rows = conn.execute("SELECT id, name, industry FROM tenants WHERE id NOT IN ('GLOBAL') ORDER BY id").fetchall()
        offices = []
        seen = set()
        for r in rows:
            offices.append({
                "id": r["id"],
                "name": r["name"],
                "industry": r["industry"]
            })
            seen.add(r["id"])

        # Also dynamically discover any client_id from assets, security_events, and users
        extra_queries = [
            "SELECT DISTINCT client_id FROM assets WHERE client_id NOT IN ('default', 'GLOBAL', 'ALL', '')",
            "SELECT DISTINCT client_id FROM security_events WHERE client_id NOT IN ('default', 'GLOBAL', 'ALL', '')",
            "SELECT DISTINCT office_id FROM users WHERE office_id NOT IN ('default', 'GLOBAL', 'ALL', '')"
        ]
        for q in extra_queries:
            try:
                for row in conn.execute(q).fetchall():
                    raw_cid = row[0]
                    if raw_cid:
                        cid = str(raw_cid).strip().upper().replace(" ", "-")
                        if cid and cid not in seen and cid not in ("DEFAULT", "GLOBAL", "ALL", "ENTERPRISE NETWORK"):
                            offices.append({
                                "id": cid,
                                "name": f"{cid} Office Fleet",
                                "industry": "Corporate Office"
                            })
                            seen.add(cid)
            except Exception:
                pass

        offices.sort(key=lambda x: x["id"])
        return offices
    except Exception:
        return []
    finally:
        conn.close()


def create_user_session(user_dict, duration_hours=72):
    """Creates a persistent web session token for a logged-in user in SQLite."""
    token = secrets.token_hex(24)
    conn = get_conn()
    try:
        expires_at = (datetime.utcnow() + timedelta(hours=duration_hours)).isoformat()
        conn.execute("""
            INSERT OR REPLACE INTO user_sessions (token, user_id, username, office_id, office_name, role, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            token,
            user_dict.get("id", 0),
            user_dict.get("username", ""),
            user_dict.get("office_id", "ALL"),
            user_dict.get("office_name", ""),
            user_dict.get("role", "client"),
            expires_at
        ))
        conn.commit()
        return token
    except Exception:
        return ""
    finally:
        conn.close()


def get_user_from_session(token):
    """Validates session token and returns the user dict if valid and unexpired."""
    if not token:
        return None
    conn = get_conn()
    try:
        now_iso = datetime.utcnow().isoformat()
        row = conn.execute("""
            SELECT * FROM user_sessions WHERE token = ? AND expires_at > ?
        """, (str(token).strip(), now_iso)).fetchone()
        if not row:
            return None
        # Retrieve full user profile
        u_row = conn.execute("SELECT id, username, full_name, email, role, office_id, office_name FROM users WHERE id = ?", (row["user_id"],)).fetchone()
        if u_row:
            return dict(u_row)
        return {
            "id": row["user_id"],
            "username": row["username"],
            "full_name": row["username"],
            "email": "",
            "office_id": row["office_id"],
            "office_name": row["office_name"],
            "role": row["role"]
        }
    except Exception:
        return None
    finally:
        conn.close()


def delete_user_session(token):
    """Deletes session token on logout."""
    if not token:
        return
    conn = get_conn()
    try:
        conn.execute("DELETE FROM user_sessions WHERE token = ?", (str(token).strip(),))
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


def reset_all_data(keep_admin=True):
    """
    Cleanses all security telemetry, cases, assets, notifications, and audits,
    returning the SIEM to a pristine clean-slate state for real connections.
    """
    conn = get_conn()
    try:
        conn.execute("DELETE FROM security_events")
        conn.execute("DELETE FROM fim_events")
        conn.execute("DELETE FROM object_access_events")
        conn.execute("DELETE FROM correlated_incidents")
        conn.execute("DELETE FROM cases")
        conn.execute("DELETE FROM case_comments")
        conn.execute("DELETE FROM assets")
        conn.execute("DELETE FROM vulnerabilities")
        conn.execute("DELETE FROM sca_results")
        conn.execute("DELETE FROM audit_log")
        conn.execute("DELETE FROM notifications")
        conn.execute("DELETE FROM blocked_ips")
        conn.execute("DELETE FROM host_isolations")
        conn.execute("DELETE FROM containment_actions")
        conn.execute("DELETE FROM decommissioned_devices")
        conn.execute("DELETE FROM user_sessions")
        conn.execute("DELETE FROM sqlite_sequence WHERE name IN ('security_events', 'cases', 'case_comments', 'containment_actions', 'notifications', 'audit_log', 'fim_events', 'object_access_events', 'correlated_incidents', 'host_isolations')")

        # Clear out old/auto-generated/unmapped rules and re-seed pristine 65 enterprise rules
        conn.execute("DELETE FROM detection_rules")
        _seed_detection_rules(conn.cursor())
        conn.execute("UPDATE correlation_rules SET hits = 0")

        # Clean out past dummy tenants, keeping only GLOBAL scope so user can create fresh offices
        conn.execute("DELETE FROM tenants WHERE id NOT IN ('GLOBAL')")
        conn.execute("INSERT OR REPLACE INTO tenants (id, name, industry, contact_email) VALUES ('GLOBAL', 'All Offices (Enterprise Global Fleet)', 'Global Enterprise', 'admin@autodefend.com')")

        # Seed admin and analyst accounts
        if keep_admin:
            admin_pwd = hash_password("admin123")
            analyst_pwd = hash_password("analyst123")
            conn.execute("""
                INSERT OR REPLACE INTO users (id, username, password_hash, full_name, email, role, office_id, office_name)
                VALUES (1, 'admin', ?, 'Enterprise SOC Director', 'admin@autodefend.com', 'admin', 'ALL', 'Enterprise Global Fleet')
            """, (admin_pwd,))
            conn.execute("""
                INSERT OR IGNORE INTO users (id, username, password_hash, full_name, email, role, office_id, office_name)
                VALUES (2, 'analyst', ?, 'Lead Security Analyst', 'analyst@autodefend.com', 'analyst', 'ALL', 'IT-Operations')
            """, (analyst_pwd,))
        else:
            conn.execute("DELETE FROM users")

        conn.commit()
        audit("System", "Database Cleansed", "autodefend.db", "Reset database to clean enterprise baseline state")
        return True, "All telemetry, cases, assets, client offices, and logs wiped successfully. SIEM is now in pristine state."
    except Exception as e:
        return False, str(e)
    finally:
        conn.close()


def clear_dashboard_telemetry(client_id=None):
    """
    Clears security events, alerts, FIM logs, object logs, incidents, cases, blocks, and containment logs,
    resetting all dashboard counters to 0 while keeping monitored online workstations active.
    """
    conn = get_conn()
    try:
        conn.execute("DELETE FROM security_events")
        conn.execute("DELETE FROM fim_events")
        conn.execute("DELETE FROM object_access_events")
        conn.execute("DELETE FROM correlated_incidents")
        conn.execute("DELETE FROM cases")
        conn.execute("DELETE FROM case_comments")
        conn.execute("DELETE FROM containment_actions")
        conn.execute("DELETE FROM blocked_ips")
        conn.execute("DELETE FROM host_isolations")
        conn.execute("DELETE FROM notifications")
        conn.execute("UPDATE detection_rules SET hit_count = 0")
        conn.execute("UPDATE correlation_rules SET hits = 0")
        conn.commit()
        audit("Analyst", "Cleared Dashboard Telemetry", str(client_id or 'Global'), "Reset all logs, cases, blocks, and metrics to 0")
        return True, "All dashboard logs, metrics, cases, and alerts reset to 0."
    except Exception as e:
        return False, str(e)
    finally:
        conn.close()


def resolve_workstation_threats(hostname="ALL"):
    """
    Marks all recent threats on this workstation (or all workstations if 'ALL') as Contained/Resolved,
    re-charging its Security Battery Health back to 100%.
    """
    clean_h = str(hostname or "ALL").split(":")[-1].strip().upper()
    conn = get_conn()
    try:
        if clean_h in ("ALL", "GLOBAL", "ENTERPRISE", "FLEET", "NONE", ""):
            conn.execute("""
                UPDATE security_events 
                SET status = 'Resolved' 
                WHERE severity IN ('CRITICAL', 'HIGH')
            """)
        else:
            conn.execute("""
                UPDATE security_events 
                SET status = 'Resolved' 
                WHERE UPPER(host) = ? AND severity IN ('CRITICAL', 'HIGH')
            """, (clean_h,))
        conn.commit()
        audit("EDR Active Defense", "Threats Neutralized & Battery Recharged", clean_h, "Restored battery health and posture to 100%")
        return True
    except Exception as e:
        print(f"[DB] Error resolving threats on {clean_h}: {e}")
        return False
    finally:
        conn.close()


def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=60.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=60000")
    return conn



def init_db():
    conn = get_conn()
    c = conn.cursor()

    # ── 1. Tenants / Clients (Multi-Tenancy) ──────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS tenants (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            industry TEXT DEFAULT 'General',
            contact_email TEXT DEFAULT '',
            status TEXT DEFAULT 'Active',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # ── 2. Security Events (Core Log Repository) ─────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id TEXT DEFAULT 'default',
            timestamp TEXT NOT NULL,
            source_ip TEXT, dest_ip TEXT, dest_port INTEGER,
            event_type TEXT, severity TEXT, message TEXT,
            host TEXT, user TEXT, raw_log TEXT,
            status TEXT DEFAULT 'New',
            assigned_to TEXT DEFAULT '',
            threat_intel TEXT, ueba_score INTEGER DEFAULT 0,
            ai_title TEXT, ai_summary TEXT, ai_impact TEXT, ai_action TEXT,
            risk_score INTEGER DEFAULT 0, after_hours INTEGER DEFAULT 0,
            mitre_id TEXT, mitre_tactic TEXT,
            case_id INTEGER DEFAULT NULL,
            tags TEXT DEFAULT '',
            false_positive INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # ── 3. File Integrity Monitoring (FIM) ───────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS fim_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id TEXT DEFAULT 'default',
            timestamp TEXT NOT NULL,
            file_path TEXT NOT NULL,
            change_type TEXT NOT NULL,
            hash_before TEXT DEFAULT '',
            hash_after TEXT DEFAULT '',
            user TEXT DEFAULT 'SYSTEM',
            host TEXT DEFAULT 'LOCAL',
            severity TEXT DEFAULT 'MEDIUM',
            status TEXT DEFAULT 'New',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # ── 4. Object Access Auditing ─────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS object_access_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id TEXT DEFAULT 'default',
            timestamp TEXT NOT NULL,
            object_name TEXT NOT NULL,
            object_type TEXT DEFAULT 'File/Share',
            access_mask TEXT DEFAULT 'Read/Execute',
            user TEXT NOT NULL,
            host TEXT NOT NULL,
            process_name TEXT DEFAULT '',
            result TEXT DEFAULT 'Success',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # ── 5. Event Correlation Engine ──────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS correlation_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT DEFAULT '',
            severity TEXT DEFAULT 'HIGH',
            time_window_seconds INTEGER DEFAULT 300,
            rule_logic TEXT NOT NULL,
            mitre_id TEXT DEFAULT '',
            enabled INTEGER DEFAULT 1,
            hits INTEGER DEFAULT 0
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS correlated_incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id TEXT DEFAULT 'default',
            title TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            severity TEXT DEFAULT 'HIGH',
            correlated_events_count INTEGER DEFAULT 0,
            event_ids TEXT DEFAULT '',
            summary TEXT DEFAULT '',
            mitre_id TEXT DEFAULT '',
            status TEXT DEFAULT 'Open',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # ── 6. Log Collectors & Sources Health ────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS collectors (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            collector_type TEXT NOT NULL,
            client_id TEXT DEFAULT 'default',
            ip_address TEXT DEFAULT '',
            status TEXT DEFAULT 'Online',
            eps INTEGER DEFAULT 0,
            last_heartbeat TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # ── 7. Retention Policies ─────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS retention_policies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            log_type TEXT NOT NULL UNIQUE,
            retention_days INTEGER DEFAULT 90,
            archive_enabled INTEGER DEFAULT 1,
            cold_storage_path TEXT DEFAULT 'archives/'
        )
    """)

    # ── 8. Blocked IPs (IPS Active Containment) ───────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS blocked_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id TEXT DEFAULT 'default',
            ip TEXT UNIQUE, reason TEXT,
            blocked_at TEXT, unblock_at TEXT, active INTEGER DEFAULT 1
        )
    """)

    # ── 9. Cases (Incident Management) ────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id TEXT DEFAULT 'default',
            title TEXT NOT NULL,
            description TEXT DEFAULT '',
            severity TEXT DEFAULT 'MEDIUM',
            status TEXT DEFAULT 'Open',
            assigned_to TEXT DEFAULT 'Unassigned',
            priority INTEGER DEFAULT 3,
            sla_hours INTEGER DEFAULT 24,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            closed_at TEXT DEFAULT NULL,
            tags TEXT DEFAULT '',
            mitre_id TEXT DEFAULT '',
            source_events TEXT DEFAULT '[]'
        )
    """)

    # ── 10. Case Comments ─────────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS case_comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            author TEXT DEFAULT 'Analyst',
            body TEXT NOT NULL,
            comment_type TEXT DEFAULT 'note',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # ── 11. Assets Inventory ──────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id TEXT DEFAULT 'default',
            hostname TEXT NOT NULL,
            ip_address TEXT DEFAULT '',
            asset_type TEXT DEFAULT 'Workstation',
            os TEXT DEFAULT 'Unknown',
            owner TEXT DEFAULT '',
            department TEXT DEFAULT '',
            criticality TEXT DEFAULT 'LOW',
            risk_score INTEGER DEFAULT 0,
            last_seen TEXT DEFAULT CURRENT_TIMESTAMP,
            tags TEXT DEFAULT '',
            notes TEXT DEFAULT '',
            UNIQUE(client_id, hostname)
        )
    """)

    # ── 12. Detection Rules (Sigma-like) ──────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS detection_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT DEFAULT '',
            rule_type TEXT DEFAULT 'keyword',
            condition TEXT NOT NULL,
            severity TEXT DEFAULT 'MEDIUM',
            event_type TEXT DEFAULT 'GENERIC',
            enabled INTEGER DEFAULT 1,
            hit_count INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            author TEXT DEFAULT 'System'
        )
    """)

    # ── 13. Audit Log ─────────────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT DEFAULT 'System',
            action TEXT NOT NULL,
            target TEXT DEFAULT '',
            detail TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # ── 14. Notifications ─────────────────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            body TEXT DEFAULT '',
            severity TEXT DEFAULT 'INFO',
            read INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # ── 15. Whitelisted & Protected IPs / Subnets ─────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS whitelisted_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_or_subnet TEXT UNIQUE NOT NULL,
            description TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # ── 16. Multi-Tenant Users & RBAC ────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            full_name TEXT DEFAULT '',
            email TEXT DEFAULT '',
            role TEXT DEFAULT 'client',
            office_id TEXT NOT NULL,
            office_name TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            last_login TEXT DEFAULT ''
        )
    """)

    # ── 17. Vulnerability Detection & CVE Management ─────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id TEXT DEFAULT 'default',
            host TEXT NOT NULL,
            cve_id TEXT NOT NULL,
            software TEXT NOT NULL,
            installed_version TEXT DEFAULT '',
            fixed_version TEXT DEFAULT '',
            cvss_score REAL DEFAULT 0.0,
            severity TEXT DEFAULT 'HIGH',
            title TEXT NOT NULL,
            description TEXT DEFAULT '',
            remediation TEXT DEFAULT '',
            status TEXT DEFAULT 'Vulnerable',
            detected_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(client_id, host, cve_id)
        )
    """)

    # ── 18. Security Configuration Assessment (SCA / CIS) ────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS sca_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id TEXT DEFAULT 'default',
            host TEXT NOT NULL,
            check_id TEXT NOT NULL,
            policy_name TEXT DEFAULT 'CIS Benchmark',
            category TEXT DEFAULT 'General',
            title TEXT NOT NULL,
            severity TEXT DEFAULT 'MEDIUM',
            status TEXT NOT NULL,
            description TEXT DEFAULT '',
            rationale TEXT DEFAULT '',
            remediation_cmd TEXT DEFAULT '',
            audit_note TEXT DEFAULT '',
            scanned_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(client_id, host, check_id)
        )
    """)

    # ── 19. Persistent Web Sessions ──────────────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS user_sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER,
            username TEXT NOT NULL,
            office_id TEXT NOT NULL,
            office_name TEXT DEFAULT '',
            role TEXT DEFAULT 'client',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            expires_at TEXT NOT NULL
        )
    """)

    # ── 20. Active Threat Containments & Kill Actions ─────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS containment_actions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id TEXT DEFAULT 'default',
            host TEXT NOT NULL,
            action_type TEXT NOT NULL,
            target TEXT NOT NULL,
            threat_name TEXT DEFAULT '',
            mitre_id TEXT DEFAULT '',
            details TEXT DEFAULT '',
            status TEXT DEFAULT 'Active',
            timestamp TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # ── 21. Host Network Quarantine & Isolations ──────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS host_isolations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id TEXT DEFAULT 'default',
            host TEXT NOT NULL UNIQUE,
            ip TEXT NOT NULL,
            reason TEXT NOT NULL,
            isolated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            status TEXT DEFAULT 'Isolated'
        )
    """)

    # ── 22. Decommissioned & Removed Endpoints ────────────────────
    c.execute("""
        CREATE TABLE IF NOT EXISTS decommissioned_devices (
            hostname TEXT PRIMARY KEY,
            reason TEXT DEFAULT 'Decommissioned by SOC Analyst',
            removed_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # ── MIGRATIONS FOR EXISTING DATABASES ─────────────────────────
    # Ensure client_id exists on security_events, blocked_ips, cases, assets
    _migrate_column(c, "security_events", "client_id", "TEXT DEFAULT 'default'")
    _migrate_column(c, "security_events", "assigned_to", "TEXT DEFAULT ''")
    _migrate_column(c, "security_events", "case_id", "INTEGER DEFAULT NULL")
    _migrate_column(c, "security_events", "tags", "TEXT DEFAULT ''")
    _migrate_column(c, "security_events", "false_positive", "INTEGER DEFAULT 0")
    _migrate_column(c, "blocked_ips", "client_id", "TEXT DEFAULT 'default'")
    _migrate_column(c, "cases", "client_id", "TEXT DEFAULT 'default'")
    _migrate_column(c, "assets", "client_id", "TEXT DEFAULT 'default'")
    _migrate_column(c, "detection_rules", "category", "TEXT DEFAULT 'General'")
    _migrate_column(c, "detection_rules", "mitre_id", "TEXT DEFAULT ''")
    _migrate_column(c, "detection_rules", "action", "TEXT DEFAULT 'EDR Kill + Alert'")
    _migrate_column(c, "detection_rules", "auto_generated", "INTEGER DEFAULT 0")

    # Indices
    c.execute("CREATE INDEX IF NOT EXISTS idx_sev ON security_events(severity)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_ts ON security_events(timestamp)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_ip ON security_events(source_ip)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_host ON security_events(host)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_client ON security_events(client_id)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_fim_ts ON fim_events(timestamp)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_obj_ts ON object_access_events(timestamp)")

    # Ensure default protected infrastructure whitelist (SIEM server, client VM, LAN)
    default_whitelists = [
        ("127.0.0.1", "Localhost Loopback"),
        ("::1", "IPv6 Loopback"),
        ("192.168.236.129", "AutoDefend SIEM Server (Primary)"),
        ("192.168.236.137", "Monitored Client Workstation"),
        ("192.168.236.0/24", "Corporate Office LAN Subnet"),
    ]
    for wl_ip, wl_desc in default_whitelists:
        c.execute("INSERT OR IGNORE INTO whitelisted_ips (ip_or_subnet, description) VALUES (?,?)", (wl_ip, wl_desc))

    # Automatically unblock client and server IPs if accidentally blocked in past runs
    c.execute("UPDATE blocked_ips SET active=0 WHERE ip IN ('192.168.236.137', '192.168.236.129', '127.0.0.1', 'localhost', '::1')")

    # Multi-tenant Offices (Tenants Table) - permanently purge legacy default test tenants including CCRCCOLLEGE, TBCCOLLEGE, ENTERPRISE-OFFICE
    c.execute("DELETE FROM tenants WHERE id IN ('client_apex', 'client_metro', 'client_fintech', 'default', 'DEFAULT', 'OFFICE1', 'ENTERPRISE-OFFICE', 'TBCCOLLEGE', 'CCRCCOLLEGE')")
    c.execute("DELETE FROM users WHERE office_id IN ('OFFICE1', 'ENTERPRISE-OFFICE', 'TBCCOLLEGE', 'CCRCCOLLEGE', 'DEFAULT') AND role != 'admin'")
    c.execute("DELETE FROM assets WHERE client_id IN ('OFFICE1', 'ENTERPRISE-OFFICE', 'TBCCOLLEGE', 'CCRCCOLLEGE', 'DEFAULT') OR hostname LIKE '%office1%' OR hostname LIKE '%mdpc%'")
    c.execute("DELETE FROM host_isolations WHERE client_id IN ('OFFICE1', 'ENTERPRISE-OFFICE', 'TBCCOLLEGE', 'CCRCCOLLEGE', 'DEFAULT') OR host LIKE '%office1%'")
    c.execute("INSERT OR REPLACE INTO tenants (id, name, industry, contact_email) VALUES ('GLOBAL', 'All Offices (Enterprise Global Fleet)', 'Global Enterprise', 'admin@autodefend.com')")

    # Seed Default Users & RBAC Accounts
    default_users = [
        ("admin", hash_password("admin123"), "Enterprise SOC Director", "admin@autodefend.com", "admin", "ALL", "Enterprise Global Fleet"),
        ("analyst", hash_password("analyst123"), "Lead Security Analyst", "analyst@autodefend.com", "analyst", "ALL", "IT Operations"),
    ]
    for u, p_h, fn, em, r, off, off_name in default_users:
        c.execute("""
            INSERT OR IGNORE INTO users (username, password_hash, full_name, email, role, office_id, office_name)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (u, p_h, fn, em, r, off, off_name))

    # Cleanse server hostnames from client assets and sanitize existing telemetry:
    c.execute("DELETE FROM assets WHERE hostname IN ('MDPC', 'SOC-SERVER-01', 'LOCAL', '127.0.0.1')")
    c.execute("UPDATE security_events SET host='SOC-SERVER-01' WHERE host='MDPC' AND (source_ip IN ('127.0.0.1', 'LOCAL') OR source_ip IS NULL)")
    c.execute("UPDATE security_events SET host='SOC-SERVER-01' WHERE host LIKE '%faisal%' OR host='LOCAL' OR host IS NULL")
    c.execute("UPDATE security_events SET user='soc_analyst' WHERE user LIKE '%faisal%' OR user IS NULL OR user=''")
    c.execute("UPDATE fim_events SET host='SOC-SERVER-01' WHERE host LIKE '%faisal%'")
    c.execute("UPDATE object_access_events SET host='SOC-SERVER-01' WHERE host LIKE '%faisal%'")

    # Seed Default Correlation Rules if empty
    c.execute("SELECT COUNT(*) FROM correlation_rules")
    if c.fetchone()[0] == 0:
        _seed_correlation_rules(c)

    # Seed Default Detection Rules across All Real-World Attack Categories
    _seed_detection_rules(c)

    # Seed Default Retention Policies if empty
    c.execute("SELECT COUNT(*) FROM retention_policies")
    if c.fetchone()[0] == 0:
        c.execute("INSERT OR IGNORE INTO retention_policies (log_type, retention_days, archive_enabled) VALUES ('Security Events', 90, 1)")
        c.execute("INSERT OR IGNORE INTO retention_policies (log_type, retention_days, archive_enabled) VALUES ('FIM Integrity Logs', 180, 1)")
        c.execute("INSERT OR IGNORE INTO retention_policies (log_type, retention_days, archive_enabled) VALUES ('Object Access Audits', 365, 1)")
        c.execute("INSERT OR IGNORE INTO retention_policies (log_type, retention_days, archive_enabled) VALUES ('Compliance Reports', 730, 1)")

    # Seed Default Collectors if empty
    c.execute("SELECT COUNT(*) FROM collectors")
    if c.fetchone()[0] == 0:
        c.execute("INSERT OR IGNORE INTO collectors (id, name, collector_type, client_id, ip_address, status, eps) VALUES ('col_syslog_01', 'Perimeter Syslog Gateway', 'Syslog UDP/514', 'default', '192.168.1.1', 'Online', 45)")
        c.execute("INSERT OR IGNORE INTO collectors (id, name, collector_type, client_id, ip_address, status, eps) VALUES ('col_agent_win', 'Windows EDR Telemetry', 'AutoDefend Agent', 'default', '127.0.0.1', 'Online', 28)")
        c.execute("INSERT OR IGNORE INTO collectors (id, name, collector_type, client_id, ip_address, status, eps) VALUES ('col_web_waf', 'Nginx/Apache WAF Pipeline', 'Log Forwarder', 'client_fintech', '10.0.0.15', 'Online', 65)")
        c.execute("INSERT OR IGNORE INTO collectors (id, name, collector_type, client_id, ip_address, status, eps) VALUES ('col_cloud_aws', 'AWS CloudTrail Sensor', 'Cloud Connector', 'client_apex', '172.31.0.1', 'Online', 18)")

    conn.commit()
    conn.close()


def _migrate_column(cursor, table, column, definition):
    try:
        cols = {row[1] for row in cursor.execute(f"PRAGMA table_info({table})")}
        if column not in cols:
            cursor.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
    except Exception:
        pass


def _seed_correlation_rules(c):
    rules = [
        ("Credential Compromise Sequence", "Brute force failures followed by immediate login success from same IP", "CRITICAL", 300, "FAILED_LOGIN -> LOGIN_SUCCESS", "T1110"),
        ("Reconnaissance to Exploit Sequence", "Port scan followed by Web Application Exploit (SQLi/XSS)", "CRITICAL", 600, "PORT_SCAN -> SQL_INJECTION/XSS", "T1190"),
        ("Ransomware Execution Sequence", "Volume Shadow deletion followed by mass file integrity changes", "CRITICAL", 180, "RANSOMWARE_SHADOW_DELETE -> FIM_CHANGE", "T1486"),
        ("Privilege Escalation & Evasion", "Special privilege assignment followed by Windows Event log clearing", "CRITICAL", 300, "SPECIAL_PRIVILEGE -> EVENT_LOG_CLEARED", "T1070"),
        ("Data Exfiltration Sequence", "High-volume Object Access followed by suspicious outbound C2 socket", "HIGH", 600, "OBJECT_ACCESS -> SUSPICIOUS_CONNECTION", "T1071"),
    ]
    for name, desc, sev, window, logic, mitre in rules:
        c.execute("""INSERT INTO correlation_rules (name, description, severity, time_window_seconds, rule_logic, mitre_id)
                     VALUES (?,?,?,?,?,?)""", (name, desc, sev, window, logic, mitre))


def _seed_detection_rules(c):
    rules = [
        # 1. Malware & Ransomware Extortion
        ("Ransomware Outbreak & Shadow Deletion", "Detects mass encryption, volume shadow copy deletion, or extortion notes", "regex", r"vssadmin.*delete\s+shadows|wmic\s+shadowcopy\s+delete|wbadmin\s+delete\s+catalog|\.(locked|crypto|wannacry|enc|lockbit)|readme_restore", "CRITICAL", "RANSOMWARE", "Malware & Extortion", "T1486", "EDR Kill + Firewall Block"),
        ("Ransomware Canary Alert & Mass Encryption", "Detects high-frequency file modification of decoy canary files", "regex", r"canary_file_modified|mass_file_encryption|cryptor_activity", "CRITICAL", "RANSOMWARE_MASS_ENCRYPTION", "Malware & Extortion", "T1486", "EDR Kill + Firewall Block"),
        ("Virus & Worm Lateral Propagation", "Detects self-replicating worm spreading across SMB admin shares or autorun", "regex", r"\\\\[^\\]+\\(admin\$|c\$)|psexec|autorun\.inf|smbexec", "CRITICAL", "WORM_PROPAGATION", "Malware & Extortion", "T1021.002", "EDR Kill + Firewall Block"),
        ("Trojan Process Masquerading", "Detects disguised executables, fake system services, and suspicious DLL execution", "regex", r"\\temp\\svchost\.exe|rundll32.*\.dll.*(start|init)|lsasss\.exe|csrsss\.exe", "CRITICAL", "TROJAN", "Malware & Extortion", "T1036", "EDR Kill + Firewall Block"),
        ("Spyware & Keylogger Activity", "Detects keyboard hook interception and browser credential store access", "regex", r"setwindowshookex|getasynckeystate|keylogger|login\s+data.*sqlite|key4\.db", "HIGH", "SPYWARE_KEYLOGGER", "Malware & Extortion", "T1056.001", "EDR Kill + Firewall Block"),
        ("Adware & Unauthorized Cryptominer", "Detects unauthorized cryptocurrency mining loops and ad injectors", "regex", r"xmrig|stratum\+tcp|minergate|cryptonight|coinhive|adware\.inject", "HIGH", "CRYPTOMINER_ADWARE", "Malware & Extortion", "T1496", "EDR Kill + Firewall Block"),
        ("Destructive Wiper Malware", "Detects raw physical disk write and irreversible data wiping commands", "regex", r"\\\\.\\physicaldrive0|hermeticwiper|whispergate|caddywiper|diskpart.*/s.*clean|format\s+[c-z]:.*/fs:ntfs", "CRITICAL", "WIPER_DESTRUCTIVE", "Malware & Extortion", "T1561", "EDR Kill + Firewall Block"),
        ("Windows Defender Antivirus Threat Detection", "Ingests and neutralizes real-time detections from Microsoft Defender (Trojan, Worm, Virus, Ransomware, RAT, Exploit)", "regex", r"Windows Defender Alert|Trojan:|Ransom:|VirTool:|Backdoor:|Exploit:|HackTool:|PUA:|PUP:|Win32/|Win64/", "CRITICAL", "DEFENDER_MALWARE_DETECTED", "Malware & Extortion", "T1204.002", "EDR Kill + Firewall Block"),
        ("Rootkit & Kernel Driver Tampering", "Detects loading of unsigned or malicious kernel drivers and rootkits", "regex", r"gmer|rootkit|kavremover|aswbidsh|procexp\.sys.*driver|sc\s+create.*type=\s*kernel", "CRITICAL", "ROOTKIT_DETECTED", "Malware & Extortion", "T1014", "EDR Kill + Firewall Block"),

        # 2. Remote Access Trojans (RATs) & Infostealers
        ("Infostealer Malware Execution", "Detects infostealers harvesting credentials, cookies, and tokens (RedLine, Vidar, Lumma, Stealc, AgentTesla, FormBook)", "regex", r"\b(redline|vidar|lumma|stealc|agenttesla|formbook|snakekeylogger|ducktail|raccoonstealer|infostealer)(\.exe)?\b", "CRITICAL", "INFOSTEALER_DETECTED", "Malware & Extortion", "T1555", "EDR Kill + Firewall Block"),
        ("Remote Access Trojan (RAT) Activity", "Detects active RAT clients (AsyncRAT, Quasar, Remcos, NjRAT, DarkComet, Warzone, Netwire)", "regex", r"\b(asyncrat|quasarrat|quasar|remcos|njrat|darkcomet|warzone|netwire|gh0st|poisonivy)(\.exe)?\b", "CRITICAL", "RAT_DETECTED", "Malware & Extortion", "T1219", "EDR Kill + Firewall Block"),
        ("Browser Password & Crypto Wallet Theft", "Detects unauthorized dumping of browser passwords, cookies, or cryptocurrency wallets", "regex", r"(wallet\.dat|metamask.*extension|exodus\.wallet|atomicwallet|brave.*login\s+data)", "CRITICAL", "BROWSER_STEALER", "Malware & Extortion", "T1555.003", "EDR Kill + Firewall Block"),

        # 3. Phishing & Social Engineering
        ("Phishing Credential Harvesting", "Detects deceptive login URLs and credential harvesting portals", "regex", r"fake_login|credential_harvest|phish_alert|account-verify-login\.|paypal-security-update", "HIGH", "PHISHING", "Phishing & Social Engineering", "T1566.002", "EDR Kill + Firewall Block"),
        ("Spear Phishing Malicious Macro", "Detects weaponized Office attachments with enabled macro payloads (.xlsm, .docm, .hta)", "regex", r"(\.xlsm|\.docm|\.hta|\.iso|\.vhd).*(macro|vba|enablecontent|autoopen)", "CRITICAL", "SPEAR_PHISHING", "Phishing & Social Engineering", "T1566.001", "EDR Kill + Firewall Block"),
        ("Executive Whaling Impersonation", "Detects urgent wire transfer requests targeting CEOs and CFOs", "regex", r"(ceo|cfo|executive|chairman).*(urgent\s+wire|secret\s+acquisition|confidential\s+payment)", "CRITICAL", "WHALING", "Phishing & Social Engineering", "T1566", "EDR Kill + Firewall Block"),
        ("Pretexting & Malicious USB Baiting", "Detects rogue USB autorun execution and Rubber Ducky payloads", "regex", r"usb_drop_payload|rubber_ducky|badusb|removabledisk.*autorun|payload\.bin.*usb", "HIGH", "PRETEXTING_BAITING", "Phishing & Social Engineering", "T1091", "EDR Kill + Firewall Block"),
        ("Business Email Compromise (BEC)", "Detects fraudulent banking detail modifications and wire redirects", "regex", r"urgent\s+invoice\s+payment|updated\s+banking\s+details|wire\s+transfer\s+instructions", "CRITICAL", "BUSINESS_EMAIL_COMPROMISE", "Phishing & Social Engineering", "T1566", "EDR Kill + Firewall Block"),
        ("Reverse Proxy & MFA Phishing", "Detects Evilginx, Modlishka, or Muraena reverse proxy credential interception", "regex", r"evilginx|modlishka|muraena|mfa_token_intercept", "CRITICAL", "PHISHING", "Phishing & Social Engineering", "T1556", "EDR Kill + Firewall Block"),

        # 4. Network & Volumetric Attacks
        ("Port Scan & Network Reconnaissance", "Detects network probing and port reconnaissance sweeps", "keyword", "event_type=PORT_SCAN", "HIGH", "PORT_SCAN", "Network & Traffic Overload", "T1046", "EDR Kill + Firewall Block"),
        ("Denial of Service (DoS) Flood", "Detects high-frequency volumetric traffic spikes from a single host (SYN/UDP flood, Slowloris)", "regex", r"syn_flood|udp_flood|ping_of_death|icmp_flood|high_volume_spike|slowloris", "HIGH", "DOS_FLOOD", "Network & Traffic Overload", "T1498", "EDR Kill + Firewall Block"),
        ("Distributed Denial of Service (DDoS)", "Detects multi-source botnet traffic inundation and amplification (Mirai, NTP/DNS amp)", "regex", r"mirai_botnet|http_flood_distributed|multi_source_udp_spike|dns_amplification", "CRITICAL", "DDOS_BOTNET", "Network & Traffic Overload", "T1498.001", "EDR Kill + Firewall Block"),
        ("Adversary-in-the-Middle (MitM) & ARP Poisoning", "Detects ARP cache manipulation, duplicate MACs, and SSL stripping", "regex", r"arp\s+poisoning|arp_cache_poison|duplicate\s+ip\s+address.*mac|ssl_strip|bettercap|arpspoof", "CRITICAL", "MITM_EAVESDROPPING", "Network & Traffic Overload", "T1557", "EDR Kill + Firewall Block"),
        ("SYN Flood & Connection Starvation", "Detects half-open TCP SYN floods saturating server connection tables", "regex", r"syn_flood|tcp_syn_sweep|syn_ack_storm", "CRITICAL", "DOS_FLOOD", "Network & Traffic Overload", "T1498", "EDR Kill + Firewall Block"),

        # 5. Web Exploits & OWASP Top 10 Application Attacks
        ("SQL Injection (SQLi) Attack", "Detects UNION SELECT, boolean tautologies, and database enumeration", "regex", r"\bUNION\s+SELECT\b|\bSELECT\s+.+\s+FROM\b|\bOR\s+['\"]?1['\"]?\s*=\s*['\"]?1|xp_cmdshell|WAITFOR\s+DELAY", "CRITICAL", "SQL_INJECTION", "Web & Vulnerability Exploitation", "T1190", "EDR Kill + Firewall Block"),
        ("Cross-Site Scripting (XSS) Injection", "Detects script injection, DOM manipulation, and cookie exfiltration", "regex", r"<script[^>]*>|javascript:|onerror\s*=|onload\s*=|document\.cookie|<iframe", "HIGH", "XSS_ATTACK", "Web & Vulnerability Exploitation", "T1190", "EDR Kill + Firewall Block"),
        ("Path Traversal & Local File Inclusion", "Detects directory traversal escapes (../) and unauthorized file reads (/etc/passwd, win.ini)", "regex", r"(?:(?:\.\.[/\\])+|%(?:2e|252e){2}(?:%(?:2f|5c|252f|255c)|[/\\])|\.\.%2f|\.\.%5c|/etc/(?:passwd|shadow)|system32)", "CRITICAL", "PATH_TRAVERSAL", "Web & Vulnerability Exploitation", "T1190", "EDR Kill + Firewall Block"),
        ("OS Command Injection Attack", "Detects command injection chaining (whoami, dir, cat /etc/passwd)", "regex", r"(;\s*cat\s+/etc/passwd|;\s*whoami|;\s*dir|\|\s*ipconfig|\|\s*whoami|`whoami`|\$\(whoami\))", "CRITICAL", "WEB_ATTACK_CMD_INJECTION", "Web & Vulnerability Exploitation", "T1059", "EDR Kill + Firewall Block"),
        ("Server-Side Template Injection (SSTI)", "Detects template injection syntax in Jinja2, Twig, Freemarker, and Velocity", "regex", r"(\{\{.*(config|request|os|popen|read).*\}\}|\$\{.*(T\(|getClass).*\}|<%=.*Runtime.*%>)", "CRITICAL", "SSTI_ATTACK", "Web & Vulnerability Exploitation", "T1190", "EDR Kill + Firewall Block"),
        ("XML External Entity (XXE) Injection", "Detects XML external entity injection attacks probing local system files or internal network", "regex", r"(<!ENTITY\s+\S+\s+SYSTEM\s+['\"](file|http|ftp)://|<!DOCTYPE.*SYSTEM)", "CRITICAL", "XXE_ATTACK", "Web & Vulnerability Exploitation", "T1190", "EDR Kill + Firewall Block"),
        ("Insecure Deserialization RCE", "Detects deserialization payloads (Ysoserial, Java ObjectInputStream, Python pickle)", "regex", r"(rO0AB|ysoserial|cos\nsystem|BinaryFormatter|readObject\(\)|ObjectInputStream)", "CRITICAL", "DESERIALIZATION_RCE", "Web & Vulnerability Exploitation", "T1190", "EDR Kill + Firewall Block"),
        ("Zero-Day & Remote Code Execution (RCE)", "Detects JNDI injection (Log4j), Spring4Shell, and deserialization RCE", "regex", r"\$\{jndi:(ldap|rmi|dns)://|log4j|spring4shell|/human\.aspx.*moveit|cve-202[0-9]-[0-9]+", "CRITICAL", "ZERO_DAY_EXPLOIT", "Web & Vulnerability Exploitation", "T1211", "EDR Kill + Firewall Block"),
        ("Session Hijacking & Token Replay", "Detects stolen session cookie reuse, fixation, and token manipulation", "regex", r"session_hijack|stolen_session_cookie|token_replay_attack|session_fixation|cookie_tampering", "HIGH", "SESSION_HIJACKING", "Web & Vulnerability Exploitation", "T1563", "EDR Kill + Firewall Block"),
        ("Web Shell Backdoor Execution", "Detects web shell access (cmd.jsp, shell.php, c99, China Chopper, b374k)", "regex", r"cmd\.jsp|shell\.php|c99\.php|r57\.php|b374k|eval\(base64_decode|china\s*chopper|<%@\s*page.*runtime", "CRITICAL", "WEB_SHELL", "Web & Vulnerability Exploitation", "T1505.003", "EDR Kill + Firewall Block"),
        ("Server-Side Request Forgery (SSRF)", "Detects cloud metadata service access (169.254.169.254) and internal port scanning", "regex", r"169\.254\.169\.254|metadata\.google\.internal|latest/meta-data|ssrf_detected", "HIGH", "SSRF_ATTACK", "Web & Vulnerability Exploitation", "T1552.005", "EDR Kill + Firewall Block"),
        ("Automated Web & Vulnerability Scanner", "Detects automated scanning tools (SQLMap, Nikto, Gobuster, Dirbuster, Nuclei, WPScan, Acunetix)", "regex", r"\b(sqlmap|nikto|gobuster|dirbuster|ffuf|nuclei|wpscan|acunetix|nessus|qualys|masscan)(\.exe)?\b", "HIGH", "VULN_SCANNER_DETECTED", "Web & Vulnerability Exploitation", "T1595.002", "EDR Kill + Firewall Block"),

        # 6. Credential Access & Identity Attacks
        ("Brute Force Password Guessing", "Detects rapid repeated authentication failures against enterprise accounts", "keyword", "event_type=BRUTE_FORCE", "CRITICAL", "BRUTE_FORCE", "Credential & Access Attacks", "T1110.001", "EDR Kill + Firewall Block"),
        ("Credential Stuffing Campaign", "Detects automated testing of leaked username and password combos", "regex", r"credential_stuffing|combo_list_attempt|automated_account_testing|bulk_login_check", "CRITICAL", "CREDENTIAL_STUFFING", "Credential & Access Attacks", "T1110.004", "EDR Kill + Firewall Block"),
        ("Password Spraying Attack", "Detects single password tested across multiple corporate accounts", "regex", r"password_spray|single_password_multi_user|spray_attack_detected|winter202|spring202", "HIGH", "PASSWORD_SPRAYING", "Credential & Access Attacks", "T1110.003", "EDR Kill + Firewall Block"),
        ("Credential Dumping: Mimikatz & LSASS", "Detects in-memory LSASS dumping, sekurlsa, and Mimikatz commands", "regex", r"\b(mimikatz|sekurlsa|lsadump|procdump.*lsass|comsvcs\.dll.*MiniDump|SafetyKatz|lazagne)\b", "CRITICAL", "MIMIKATZ_DETECTED", "Credential & Access Attacks", "T1003.001", "EDR Kill + Firewall Block"),
        ("SAM Database Registry Extraction", "Detects registry export of SAM/SYSTEM hives for offline cracking", "regex", r"reg\s+save\s+hklm\\(sam|system|security)|secretsdump", "CRITICAL", "SAM_REGISTRY_DUMP", "Credential & Access Attacks", "T1003.002", "EDR Kill + Firewall Block"),
        ("Active Directory DCSync & NTDS.dit Extraction", "Detects directory replication abuse and ntdsutil database copies", "regex", r"dcsync|ntdsutil.*ac\s+i\s+ntds|esentutl.*ntds\.dit|vssadmin.*create\s+shadow.*c:", "CRITICAL", "DCSYNC_ATTACK", "Credential & Access Attacks", "T1003.006", "EDR Kill + Firewall Block"),
        ("Kerberoasting & AS-REP Roasting", "Detects SPN service ticket requests with RC4 encryption for offline cracking", "regex", r"kerberoast|tgt_request_no_preauth|asreproast|invoke-kerberoast", "HIGH", "KERBEROASTING", "Credential & Access Attacks", "T1558.003", "EDR Kill + Firewall Block"),
        ("Golden & Silver Ticket Kerberos Forgery", "Detects forged Kerberos TGT/TGS tickets (Pass-the-Ticket, Golden Ticket, Silver Ticket)", "regex", r"(kerberos::golden|kerberos::ptt|ticket::grant|mimikatz.*sekurlsa::tickets)", "CRITICAL", "KERBEROS_FORGERY", "Credential & Access Attacks", "T1558.001", "EDR Kill + Firewall Block"),
        ("Zerologon Netlogon Exploit (CVE-2020-1472)", "Detects unauthenticated Netlogon RPC session hijacking to reset domain controller passwords", "regex", r"(zerologon|cve-2020-1472|netlogon.*computernamethatstarts)", "CRITICAL", "ZEROLOGON_ATTACK", "Credential & Access Attacks", "T1210", "EDR Kill + Firewall Block"),
        ("PetitPotam & NTLM Relay Coercion", "Detects MS-EFSR EfsRpcOpenFileRaw abuse and NTLM relay attacks", "regex", r"(petitpotam|efsrpc|ntlmrelayx|responder.*-A)", "CRITICAL", "NTLM_RELAY_ATTACK", "Credential & Access Attacks", "T1187", "EDR Kill + Firewall Block"),
        ("Browser Credential Vault Extraction", "Detects access to Chrome/Edge Login Data SQLite databases and DPAPI keys", "regex", r"login\s+data.*sqlite|web\s+data.*sqlite|cryptunprotectdata.*vault|vaultcli\.dll", "HIGH", "BROWSER_STEALER", "Credential & Access Attacks", "T1555.003", "EDR Kill + Firewall Block"),
        ("Insider Threat & Privilege Abuse", "Detects mass file reading, unauthorized repo cloning, and SeDebugPrivilege abuse", "regex", r"mass_file_download|unauthorized_data_export|sensitive_repo_clone|whoami\s+/priv.*sedebugprivilege", "CRITICAL", "INSIDER_THREAT", "Credential & Access Attacks", "T1078", "EDR Kill + Firewall Block"),
        ("Supply Chain & Package Poisoning", "Detects trojanized dependencies, malicious npm/pip scripts, and build tampering", "regex", r"supply_chain_poison|typosquat_package|trojanized_dependency|solarwinds_backdoor|sunburst", "CRITICAL", "SUPPLY_CHAIN_ATTACK", "Credential & Access Attacks", "T1195", "EDR Kill + Firewall Block"),

        # 7. Execution & Living Off The Land
        ("Malicious PowerShell & Script Obfuscation", "Detects download cradles, encoded commands, and AMSI bypass execution", "regex", r"(downloadstring|invoke-expression|\biex\b|-encodedcommand|\b-enc\b|frombase64string|net\.webclient|\bamsiutils\b)", "CRITICAL", "POWERSHELL_MALICIOUS", "Execution & Living Off The Land", "T1059.001", "EDR Kill + Firewall Block"),
        ("LOLBin System Binary Proxy Execution", "Detects living off the land binaries abused for payload retrieval (Certutil/Bitsadmin)", "regex", r"\b(certutil(\.exe)?\s+(-urlcache|-split)|bitsadmin(\.exe)?\s+/transfer)\b", "HIGH", "LOLBIN_EXECUTION", "Execution & Living Off The Land", "T1218", "EDR Kill + Firewall Block"),
        ("LOLBin Script Proxy Execution (Mshta/Regsvr32/Rundll32)", "Detects living off the land script and DLL execution proxies (Mshta, Regsvr32, Rundll32)", "regex", r"\b(mshta(\.exe)?\s+http|regsvr32(\.exe)?\s+/s\s+/n\s+/u|rundll32(\.exe)?\s+.*javascript:)\b", "CRITICAL", "LOLBIN_EXECUTION", "Execution & Living Off The Land", "T1218", "EDR Kill + Firewall Block"),
        ("MSBuild Inline Task Compilation Proxy", "Detects MSBuild compiling inline C# or XML tasks to execute unmanaged code", "regex", r"msbuild(\.exe)?\s+.*(\.csproj|\.xml)|task.*usertask.*codefragment", "CRITICAL", "MSBUILD_PROXY", "Execution & Living Off The Land", "T1127.001", "EDR Kill + Firewall Block"),
        ("WMI / WMIC Remote Command Spawning", "Detects WMIC process creation and remote execution across endpoints", "regex", r"wmic(\.exe)?\s+(/node:.*process\s+call\s+create|process\s+call\s+create)|invoke-wmimethod", "HIGH", "WMI_EXECUTION", "Execution & Living Off The Land", "T1047", "EDR Kill + Firewall Block"),
        ("Windows Script Host (CScript/WScript) Malicious Execution", "Detects VBScript and JScript malicious script drops executed via WScript or CScript", "regex", r"\b(wscript(\.exe)?\s+.*(\.vbs|\.js)|\bcscript(\.exe)?\s+.*(\.vbs|\.js))\b", "HIGH", "SCRIPT_EXECUTION", "Execution & Living Off The Land", "T1059.005", "EDR Kill + Firewall Block"),
        ("Suspicious Interactive Command Shell Spawning", "Detects rogue cmd.exe spawning from web servers, office macros, or sql processes", "regex", r"(w3wp\.exe.*cmd\.exe|sqlservr\.exe.*cmd\.exe|excel\.exe.*cmd\.exe|winword\.exe.*cmd\.exe)", "CRITICAL", "SUSPICIOUS_PROCESS", "Execution & Living Off The Land", "T1059.003", "EDR Kill + Firewall Block"),
        ("PowerShell Downgrade & Transcription Tampering", "Detects PowerShell version 2 downgrade attacks and transcription log evasion", "regex", r"powershell.*(-version\s+2|-v\s+2)|EnableScriptBlockLogging.*=.*0", "HIGH", "POWERSHELL_DOWNGRADE", "Execution & Living Off The Land", "T1562.001", "EDR Kill + Firewall Block"),

        # 8. Persistence & Backdoors
        ("Scheduled Task & Job Persistence", "Detects unauthorized task scheduler backdoors created for reboot persistence", "regex", r"\bschtasks(\.exe)?\s+/create\b", "HIGH", "PERSISTENCE_SCHEDULED_TASK", "Persistence & Backdoors", "T1053.005", "EDR Kill + Firewall Block"),
        ("Windows Registry Run Keys & Startup Persistence", "Detects unauthorized autorun registry entries and Startup folder modifications", "regex", r"(CurrentVersion\\Run|CurrentVersion\\RunOnce|\bStartup\\.*\.lnk)", "HIGH", "PERSISTENCE_REGISTRY", "Persistence & Backdoors", "T1547.001", "EDR Kill + Firewall Block"),
        ("Rogue Windows Service Installation", "Detects unauthorized Windows services created via sc.exe or PowerShell", "regex", r"\b(sc(\.exe)?\s+create|New-Service)\b", "CRITICAL", "PERSISTENCE_SERVICE", "Persistence & Backdoors", "T1543.003", "EDR Kill + Firewall Block"),
        ("Rogue Local Admin Account Creation", "Detects creation of hidden local admin accounts and group membership escalation", "regex", r"\b(net\s+user\s+[a-zA-Z0-9_\-\.]+\s+.*\s+/add|net\s+localgroup\s+(administrators|admin)\s+.*\s+/add)\b", "CRITICAL", "ACCOUNT_TAMPERING", "Persistence & Backdoors", "T1136.001", "EDR Kill + Firewall Block"),
        ("Accessibility Features Sticky Keys Backdoor", "Detects replacement of sethc.exe or utilman.exe with cmd.exe for unauthenticated backdoor access", "regex", r"(sethc(\.exe)?.*cmd\.exe|utilman(\.exe)?.*cmd\.exe|osk\.exe.*cmd\.exe)", "CRITICAL", "ACCESSIBILITY_BACKDOOR", "Persistence & Backdoors", "T1546.008", "EDR Kill + Firewall Block"),
        ("WMI Event Subscription Backdoor", "Detects __EventFilter, CommandLineEventConsumer, and WMI persistence mechanisms", "regex", r"(__eventfilter|commandlineeventconsumer|__filtertoconsumerbinding)", "CRITICAL", "WMI_PERSISTENCE", "Persistence & Backdoors", "T1546.003", "EDR Kill + Firewall Block"),
        ("Winlogon Helper & Userinit Registry Backdoor", "Detects tampering with Winlogon Notify or Userinit keys to run malicious binaries on logon", "regex", r"winlogon\\(userinit|shell|notify)", "CRITICAL", "WINLOGON_BACKDOOR", "Persistence & Backdoors", "T1547.004", "EDR Kill + Firewall Block"),

        # 9. Privilege Escalation & Exploits
        ("UAC Bypass via Fodhelper & Eventvwr", "Detects User Account Control bypass techniques exploiting high-integrity registry delegates", "regex", r"fodhelper(\.exe)?|eventvwr(\.exe)?.*mscfile|sdclt(\.exe)?|slui(\.exe)?", "CRITICAL", "UAC_BYPASS", "Privilege Escalation & Exploits", "T1548.002", "EDR Kill + Firewall Block"),
        ("Token Impersonation & Potato Exploits", "Detects JuicyPotato, SweetPotato, GodPotato, RoguePotato, RottenPotato token elevation", "regex", r"whoami\s+/priv.*sedebugprivilege|rottenpotato|juicypotato|sweetpotato|godpotato|badpotato", "CRITICAL", "TOKEN_ELEVATION", "Privilege Escalation & Exploits", "T1134.001", "EDR Kill + Firewall Block"),
        ("PrintNightmare Spooler Privilege Escalation", "Detects Print Spooler driver loading exploits (CVE-2021-1675 / CVE-2021-34527)", "regex", r"printnightmare|spoolsv\.exe.*addprinterdriverex|spoolsv\.exe.*\.dll", "CRITICAL", "SPOOLER_EXPLOIT", "Privilege Escalation & Exploits", "T1068", "EDR Kill + Firewall Block"),
        ("AlwaysInstallElevated Registry Installer Abuse", "Detects exploitation of AlwaysInstallElevated registry keys via malicious .msi payloads", "regex", r"alwaysinstallelevated|msiexec(\.exe)?\s+/q\s+/i.*\.msi", "HIGH", "ELEVATED_INSTALLER", "Privilege Escalation & Exploits", "T1548.002", "EDR Kill + Firewall Block"),

        # 10. Defense Evasion & Anti-Forensics
        ("Defense Evasion: Clear Windows Event Logs", "Detects event log wiping via wevtutil or PowerShell to cover tracks", "regex", r"\b(wevtutil\s+cl\s+(security|system|application)|Clear-EventLog)\b", "CRITICAL", "EVENT_LOG_CLEARED", "Defense Evasion & Anti-Forensics", "T1070.001", "EDR Kill + Firewall Block"),
        ("Defense Evasion: Disable Windows Defender Antivirus", "Detects disabling real-time antivirus monitoring or stopping Defender service", "regex", r"(Set-MpPreference\s+-DisableRealtimeMonitoring|Stop-Service\s+windefend|sc\s+config\s+windefend\s+start=\s*disabled)", "CRITICAL", "DEFENDER_TAMPERING", "Defense Evasion & Anti-Forensics", "T1562.001", "EDR Kill + Firewall Block"),
        ("Defense Evasion: Disable Windows Firewall", "Detects perimeter or host firewall state changes via netsh", "regex", r"netsh\s+advfirewall\s+set.*state\s+off", "CRITICAL", "FIREWALL_TAMPERING", "Defense Evasion & Anti-Forensics", "T1562.004", "EDR Kill + Firewall Block"),
        ("AMSI & ETW Memory Patching / Bypass", "Detects runtime AMSI and Event Tracing for Windows (ETW) memory patching", "regex", r"amsiutils|amsiinitfailed|patching\s+amsi|bypass\s+amsi|etweventwrite", "CRITICAL", "AMSI_BYPASS", "Defense Evasion & Anti-Forensics", "T1562.001", "EDR Kill + Firewall Block"),
        ("Process Injection & Memory Hollowing", "Detects CreateRemoteThread, process hollowing, and cross-process memory writing", "regex", r"createremotethread|virtualallocex|writeprocessmemory|processhollowing", "CRITICAL", "PROCESS_INJECTION", "Defense Evasion & Anti-Forensics", "T1055", "EDR Kill + Firewall Block"),
        ("Timestomping Indicator Removal", "Detects modifying file creation, last access, and modification timestamps to fool forensics", "regex", r"(timestomp|\.creationtime\s*=|\.lastwritetime\s*=)", "HIGH", "TIMESTOMP_DETECTED", "Defense Evasion & Anti-Forensics", "T1070.006", "EDR Kill + Firewall Block"),
        ("Event Log Service Tampering via MiniNT", "Detects creating the MiniNT registry key to disable Windows Event Log Service", "regex", r"control\\minint|minint\\safeboot", "CRITICAL", "EVENT_LOG_TAMPER", "Defense Evasion & Anti-Forensics", "T1562.002", "EDR Kill + Firewall Block"),

        # 11. Lateral Movement & Spreading
        ("PsExec Remote Execution across LAN", "Detects PsExec or SMB-based remote service creation for lateral traversal", "regex", r"psexec(\.exe)?\s+(-s|\s+\\\\[^\\]+)|psexesvc\.exe", "CRITICAL", "PSEXEC_LATERAL", "Lateral Movement & Spreading", "T1021.002", "EDR Kill + Firewall Block"),
        ("Remote PowerShell (WinRM) Lateral Movement", "Detects Enter-PSSession and Invoke-Command targeting internal endpoints", "regex", r"(enter-pssession|invoke-command\s+-computername|wsman:\\)", "HIGH", "WINRM_LATERAL", "Lateral Movement & Spreading", "T1021.006", "EDR Kill + Firewall Block"),
        ("RDP Session Hijacking & Remote Desktop Abuse", "Detects tscon session takeover and unauthorized RDP port forwards", "regex", r"(tscon\s+\d+\s+/dest:|mstsc(\.exe)?\s+/shadow:)", "HIGH", "RDP_HIJACKING", "Lateral Movement & Spreading", "T1563.002", "EDR Kill + Firewall Block"),
        ("Pass-the-Hash & Remote SMB Session Movement", "Detects over-the-wire NTLM hash reuse without cracking cleartext passwords", "regex", r"(sekurlsa::pth|pass-the-hash|smbclient\s+-u.*-p\s+aad3b435b51404eeaad3b435b51404ee)", "CRITICAL", "PASS_THE_HASH", "Lateral Movement & Spreading", "T1550.002", "EDR Kill + Firewall Block"),

        # 12. Command & Control (C2) & Covert Channels
        ("Reverse Shell & Interactive C2 Listener", "Detects Netcat reverse shells, cmd/powershell redirection to remote socket", "regex", r"\b(nc(\.exe)?\s+(-e|-c)|ncat(\.exe)?\s+(-e|-c)|netcat.*-e|powershell.*tcpclient.*getstream)\b", "CRITICAL", "REVERSE_SHELL", "Command & Control (C2)", "T1059", "EDR Kill + Firewall Block"),
        ("Suspicious C2 Beacon Port Communication", "Detects outbound connections to standard C2 listener ports (4444, 5555, 31337, 9001)", "regex", r"c2_beacon|c2_port=(4444|5555|31337|9001|6666|1337)", "CRITICAL", "C2_BEACONING", "Command & Control (C2)", "T1071", "EDR Kill + Firewall Block"),
        ("Metasploit / Cobalt Strike Stager Beacon", "Detects in-memory Cobalt Strike beacon, Meterpreter stagers, and Sliver C2", "regex", r"\b(cobaltstrike|cobalt\s+strike|meterpreter|msfvenom|sliver-client)\b", "CRITICAL", "METERPRETER_BEACON", "Command & Control (C2)", "T1071.001", "EDR Kill + Firewall Block"),
        ("Modern C2 Frameworks (Havoc/Mythic/Covenant)", "Detects modern offensive command and control frameworks", "regex", r"\b(havoc|mythic|covenant|empire|poshc2|brute\s*ratel|koadic)\b", "CRITICAL", "C2_FRAMEWORK", "Command & Control (C2)", "T1071.001", "EDR Kill + Firewall Block"),
        ("Covert Tunneling & Proxying (Chisel/Ngrok/Cloudflared)", "Detects unauthorized reverse tunnels and port forwarders", "regex", r"\b(chisel(\.exe)?\s+(client|server)|ngrok(\.exe)?\s+(tcp|http)|cloudflared(\.exe)?\s+tunnel|frpc(\.exe)?|ligolo|plink(\.exe)?\s+.*-r)\b", "CRITICAL", "COVERT_TUNNEL", "Command & Control (C2)", "T1572", "EDR Kill + Firewall Block"),
        ("DNS Tunneling & Covert Exfiltration", "Detects dnscat2, iodine, and high-frequency TXT record DNS tunneling", "regex", r"dnscat2|iodine|dns2tcp|tunneling.*txt\s+query", "HIGH", "DNS_TUNNELING", "Command & Control (C2)", "T1071.004", "EDR Kill + Firewall Block"),
        ("Rogue Remote Access Software (AnyDesk/TeamViewer/VNC)", "Detects unauthorized remote screen and control software used for persistent backdoors", "regex", r"\b(anydesk(\.exe)?|teamviewer(\.exe)?|tightvnc|vncserver|winvnc)(\.exe)?\b", "HIGH", "UNAUTHORIZED_REMOTE_ACCESS", "Command & Control (C2)", "T1219", "EDR Kill + Firewall Block"),

        # 13. Collection, Clipboard & Snooping
        ("Clipboard Stealer & Keylogger Snooping", "Detects clipboard content monitoring and keystroke capture", "regex", r"(clipboard\.gettext|getclipboarddata|hook_keyboard|logkeys)", "HIGH", "CLIPBOARD_THEFT", "Collection", "T1115", "EDR Kill + Firewall Block"),
        ("Screen Capture & Video Surveillance", "Detects unauthorized background screenshotting or webcam access", "regex", r"(capturescreen|getdesktopwindow.*bitblt|webcam.*capture|dxgi.*duplication)", "HIGH", "SCREEN_CAPTURE", "Collection", "T1113", "EDR Kill + Firewall Block"),

        # 14. Exfiltration & Data Theft
        ("Data Exfiltration to Cloud Storage", "Detects unauthorized file staging and upload to cloud lockers (Mega, Dropbox, Anonfiles)", "regex", r"(mega\.nz|mega\.io|transfer\.sh|file\.io|anonfiles|gofile\.io|rclone\s+copy|pastebin\.com/raw)", "CRITICAL", "DATA_EXFILTRATION", "Exfiltration & Data Theft", "T1567.002", "EDR Kill + Firewall Block"),
        ("Data Exfiltration via Discord & Telegram Webhooks", "Detects malicious bots exfiltrating stolen data or tokens via Discord/Telegram webhooks", "regex", r"(api\.telegram\.org/bot|discord(app)?\.com/api/webhooks)", "CRITICAL", "WEBHOOK_EXFILTRATION", "Exfiltration & Data Theft", "T1567.002", "EDR Kill + Firewall Block"),
        ("Encrypted Archive Staging & Compression", "Detects staging corporate data into password-encrypted 7z or RAR archives before theft", "regex", r"(7z(\.exe)?\s+a\s+.*-p|rar(\.exe)?\s+a\s+.*-hp|tar(\.exe)?\s+-czf.*pass)", "HIGH", "ENCRYPTED_ARCHIVE_STAGING", "Exfiltration & Data Theft", "T1560.001", "EDR Kill + Firewall Block"),

        # 15. Discovery & Reconnaissance
        ("Active Directory & Account Enumeration", "Detects reconnaissance commands probing domain users and admin groups", "regex", r"\b(net\s+user\s+/domain|net\s+group\s+\"domain\s+admins\"|nltest\s+/dclist:|dsquery\s+user)\b", "HIGH", "DISCOVERY_ACCOUNT", "Discovery & Reconnaissance", "T1087.002", "EDR Kill + Firewall Block"),
        ("Security Software Enumeration & Defense Discovery", "Detects queries checking for installed antivirus, EDR sensors, and firewall status", "regex", r"\b(tasklist\s+/fi.*imagename|sc\s+query\s+windefend|netsh\s+advfirewall\s+show|fltmc\s+filters)\b", "HIGH", "DISCOVERY_SECURITY_SOFTWARE", "Discovery & Reconnaissance", "T1518.001", "EDR Kill + Firewall Block"),
        ("Network Share & Domain Trust Probing", "Detects enumeration of reachable network shares and inter-domain trusts", "regex", r"\b(net\s+view|net\s+share|nltest\s+/domain_trusts)\b", "HIGH", "DISCOVERY_SHARE", "Discovery & Reconnaissance", "T1135", "EDR Kill + Firewall Block"),
        ("BloodHound & SharpHound AD Graph Enumeration", "Detects BloodHound and SharpHound graphing domain attack paths", "regex", r"\b(sharphound|bloodhound|invoke-bloodhound)(\.exe)?\b", "CRITICAL", "BLOODHOUND_DISCOVERY", "Discovery & Reconnaissance", "T1087.002", "EDR Kill + Firewall Block"),
    ]
    existing_rules = {row[0]: row[1] for row in c.execute("SELECT name, id FROM detection_rules").fetchall()}
    for r in rules:
        name, desc, rtype, cond, sev, etype, cat, mitre, act = r
        if name in existing_rules:
            c.execute("""UPDATE detection_rules
                         SET description=?, rule_type=?, condition=?, severity=?, event_type=?, category=?, mitre_id=?, action=?, enabled=1
                         WHERE id=?""", (desc, rtype, cond, sev, etype, cat, mitre, act, existing_rules[name]))
        else:
            c.execute("""INSERT INTO detection_rules (name, description, rule_type, condition, severity, event_type, category, mitre_id, action, enabled)
                         VALUES (?,?,?,?,?,?,?,?,?,1)""", (name, desc, rtype, cond, sev, etype, cat, mitre, act))

    # Guarantee all existing detection rules enforce EDR Kill + Firewall Block
    c.execute("UPDATE detection_rules SET action = 'EDR Kill + Firewall Block' WHERE action IN ('Alert Only', 'Firewall Block', 'EDR Kill + Alert', 'Alert Only (Passive Monitor)')")


# ── Multi-Tenancy Helpers ─────────────────────────────────────
def get_tenants():
    conn = get_conn()
    df = pd.read_sql_query("SELECT * FROM tenants ORDER BY name ASC", conn)
    conn.close()
    return df


def add_tenant(tenant_id, name, industry="General", contact_email=""):
    if not tenant_id:
        return False, "Tenant ID is required."
    clean_id = str(tenant_id).strip().upper().replace(" ", "-")
    clean_name = str(name).strip() if name else f"{clean_id} Office Fleet"
    clean_email = str(contact_email).strip() if contact_email else f"{clean_id.lower()}@autodefend.com"
    conn = get_conn()
    try:
        conn.execute("""
            INSERT OR REPLACE INTO tenants (id, name, industry, contact_email, status)
            VALUES (?, ?, ?, ?, 'Active')
        """, (clean_id, clean_name, industry, clean_email))
        conn.commit()
        audit("Admin", "Office Created", clean_id, f"Registered new enterprise office scope: {clean_name}")
        return True, f"Office '{clean_name}' ({clean_id}) registered successfully!"
    except Exception as e:
        return False, str(e)
    finally:
        conn.close()


def delete_tenant(tenant_id):
    """Permanently deletes an office tenant from the database, along with its assets and events."""
    if not tenant_id:
        return False, "Tenant ID is required."
    clean_id = str(tenant_id).strip().upper()
    if clean_id in ("GLOBAL", "ALL", "*"):
        return False, "Cannot delete global fleet scope."
    conn = get_conn()
    try:
        conn.execute("DELETE FROM tenants WHERE UPPER(id) = ?", (clean_id,))
        conn.execute("DELETE FROM assets WHERE UPPER(client_id) = ?", (clean_id,))
        conn.execute("DELETE FROM security_events WHERE UPPER(client_id) = ?", (clean_id,))
        conn.execute("DELETE FROM users WHERE UPPER(office_id) = ? AND role != 'admin'", (clean_id,))
        conn.commit()
        audit("Admin", "Office Deleted", clean_id, f"Permanently removed office tenant {clean_id}")
        return True, f"Office '{clean_id}' successfully removed from database."
    except Exception as e:
        return False, str(e)
    finally:
        conn.close()


# ── Events ────────────────────────────────────────────────────
def log_event(e):
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        INSERT INTO security_events
        (client_id, timestamp, source_ip, dest_ip, dest_port, event_type, severity,
         message, host, user, raw_log, status, threat_intel, ueba_score,
         ai_title, ai_summary, ai_impact, ai_action, risk_score, after_hours,
         mitre_id, mitre_tactic, tags)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, (
        e.get("client_id", "default") or "default",
        e.get("timestamp", datetime.utcnow().isoformat()),
        e.get("source_ip"), e.get("dest_ip"), e.get("dest_port"),
        e.get("event_type"), e.get("severity", "LOW"), e.get("message"),
        e.get("host"), e.get("user"), e.get("raw_log"),
        e.get("status", "New"),
        str(e.get("threat_intel_matches", [])),
        int(e.get("ueba_user_score", 0)),
        e.get("ai_title"), e.get("ai_summary"),
        e.get("ai_impact"), e.get("ai_action"),
        int(e.get("risk_score", 0)),
        1 if e.get("after_hours") else 0,
        e.get("mitre_id"), e.get("mitre_tactic"),
        e.get("tags", ""),
    ))
    conn.commit()
    conn.close()


insert_event = log_event


def get_events(limit=20000, severity=None, status=None, hours=None, client_id=None, host=None):
    conn = get_conn()
    q = "SELECT * FROM security_events WHERE 1=1"
    p = []
    clean_h = None
    if host:
        h_str = str(host).strip()
        if not any(token in h_str.lower() for token in ("all", "fleet", "enterprise", "none", "entire")):
            clean_h = h_str.split(":")[-1].strip() if ":" in h_str else h_str

    if clean_h:
        q += " AND (UPPER(host) = UPPER(?) OR UPPER(host) LIKE UPPER(?))"
        p.extend([clean_h, f"{clean_h}.%"])
    elif is_office_filter_active(client_id):
        clean_off = str(client_id).strip().upper()
        off_core = clean_off.replace("-OFFICE", "").replace("OFFICE", "").strip()
        q += " AND (UPPER(client_id) = ? OR UPPER(client_id) LIKE ? OR UPPER(host) LIKE ?)"
        p.extend([clean_off, f"{clean_off}%", f"%{off_core if off_core else clean_off}%"])

    if severity:
        q += " AND severity=?"; p.append(severity)
    if status:
        q += " AND status=?"; p.append(status)
    if hours:
        cutoff = (datetime.utcnow() - timedelta(hours=hours)).isoformat()
        q += " AND timestamp >= ?"; p.append(cutoff)
    q += " ORDER BY timestamp DESC LIMIT ?"; p.append(limit)
    df = pd.read_sql_query(q, conn, params=p)
    conn.close()
    return df


def update_status(event_id, status):
    conn = get_conn()
    conn.execute("UPDATE security_events SET status=? WHERE id=?", (status, event_id))
    conn.commit()
    conn.close()
    audit("Analyst", f"Status -> {status}", f"Event #{event_id}")


def update_assigned(event_id, analyst):
    conn = get_conn()
    conn.execute("UPDATE security_events SET assigned_to=? WHERE id=?", (analyst, event_id))
    conn.commit()
    conn.close()
    audit("Analyst", f"Assigned -> {analyst}", f"Event #{event_id}")


def mark_false_positive(event_id):
    conn = get_conn()
    conn.execute("UPDATE security_events SET false_positive=1, status='Closed' WHERE id=?", (event_id,))
    conn.commit()
    conn.close()
    audit("Analyst", "Marked False Positive", f"Event #{event_id}")


# ── File Integrity Monitoring (FIM) ───────────────────────────
def log_fim_event(file_path, change_type, hash_before="", hash_after="", user="SYSTEM", host="LOCAL", severity="MEDIUM", client_id="default"):
    conn = get_conn()
    conn.execute("""
        INSERT INTO fim_events (client_id, timestamp, file_path, change_type, hash_before, hash_after, user, host, severity)
        VALUES (?,?,?,?,?,?,?,?,?)
    """, (client_id, datetime.utcnow().isoformat(), file_path, change_type, hash_before, hash_after, user, host, severity))
    conn.commit()
    conn.close()


def get_fim_events(limit=500, client_id=None):
    conn = get_conn()
    q = "SELECT * FROM fim_events WHERE 1=1"
    p = []
    if client_id and client_id not in ("all", "default", "Enterprise Network"):
        q += " AND client_id=?"; p.append(client_id)
    q += " ORDER BY timestamp DESC LIMIT ?"; p.append(limit)
    df = pd.read_sql_query(q, conn, params=p)
    conn.close()
    return df


# ── Object Access Auditing ────────────────────────────────────
def log_object_access(object_name, object_type, access_mask, user, host, process_name="", result="Success", client_id="default"):
    conn = get_conn()
    conn.execute("""
        INSERT INTO object_access_events (client_id, timestamp, object_name, object_type, access_mask, user, host, process_name, result)
        VALUES (?,?,?,?,?,?,?,?,?)
    """, (client_id, datetime.utcnow().isoformat(), object_name, object_type, access_mask, user, host, process_name, result))
    conn.commit()
    conn.close()


def get_object_access_events(limit=500, client_id=None):
    conn = get_conn()
    q = "SELECT * FROM object_access_events WHERE 1=1"
    p = []
    if client_id and client_id not in ("all", "default", "Enterprise Network"):
        q += " AND client_id=?"; p.append(client_id)
    q += " ORDER BY timestamp DESC LIMIT ?"; p.append(limit)
    df = pd.read_sql_query(q, conn, params=p)
    conn.close()
    return df


# ── Event Correlation Engine ──────────────────────────────────
def get_correlation_rules():
    conn = get_conn()
    df = pd.read_sql_query("SELECT * FROM correlation_rules ORDER BY id ASC", conn)
    conn.close()
    return df


def log_correlated_incident(title, rule_name, severity, event_ids, summary="", mitre_id="", client_id="default"):
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        INSERT INTO correlated_incidents (client_id, title, rule_name, severity, correlated_events_count, event_ids, summary, mitre_id)
        VALUES (?,?,?,?,?,?,?,?)
    """, (client_id, title, rule_name, severity, len(event_ids), str(event_ids), summary, mitre_id))
    inc_id = c.lastrowid
    conn.commit()
    conn.close()
    return inc_id


def get_correlated_incidents(client_id=None):
    conn = get_conn()
    q = "SELECT * FROM correlated_incidents WHERE 1=1"
    p = []
    if client_id and client_id not in ("all", "default", "Enterprise Network"):
        q += " AND client_id=?"; p.append(client_id)
    q += " ORDER BY created_at DESC"
    df = pd.read_sql_query(q, conn, params=p)
    conn.close()
    return df


# ── Log Collectors & Retention ────────────────────────────────
def get_collectors(client_id=None):
    conn = get_conn()
    q = "SELECT * FROM collectors WHERE 1=1"
    p = []
    if client_id and client_id not in ("all", "default", "Enterprise Network"):
        q += " AND client_id=?"; p.append(client_id)
    df = pd.read_sql_query(q, conn, params=p)
    conn.close()
    return df


def get_retention_policies():
    conn = get_conn()
    df = pd.read_sql_query("SELECT * FROM retention_policies ORDER BY retention_days ASC", conn)
    conn.close()
    return df


def update_retention_policy(policy_id, retention_days, archive_enabled):
    conn = get_conn()
    conn.execute("UPDATE retention_policies SET retention_days=?, archive_enabled=? WHERE id=?",
                 (retention_days, int(archive_enabled), policy_id))
    conn.commit()
    conn.close()


def purge_expired_logs(days=90):
    conn = get_conn()
    cutoff = (datetime.utcnow() - timedelta(days=days)).isoformat()
    c = conn.cursor()
    c.execute("DELETE FROM security_events WHERE timestamp < ?", (cutoff,))
    count = c.rowcount
    conn.commit()
    conn.close()
    audit("System", "Log Retention Purge", f"Purged {count} events older than {days} days")
    return count


# ── Blocked IPs ───────────────────────────────────────────────
def block_ip(ip, reason, duration_hours=24, client_id="default"):
    conn = get_conn()
    unblock = (datetime.utcnow() + timedelta(hours=duration_hours)).isoformat()
    conn.execute("""INSERT OR REPLACE INTO blocked_ips
                 (client_id, ip, reason, blocked_at, unblock_at, active)
                 VALUES (?,?,?,?,?,1)""",
                 (client_id, ip, reason, datetime.utcnow().isoformat(), unblock))
    conn.commit()
    conn.close()
    audit("System", "IP Blocked", ip, reason)


def get_blocked_ips(client_id=None):
    conn = get_conn()
    q = "SELECT * FROM blocked_ips WHERE active=1"
    p = []
    if is_office_filter_active(client_id):
        clean_off = str(client_id).strip().upper()
        q += " AND (UPPER(client_id) = ? OR UPPER(client_id) LIKE ?)"
        p.extend([clean_off, f"{clean_off}%"])
    q += " ORDER BY blocked_at DESC"
    df = pd.read_sql_query(q, conn, params=p)
    conn.close()
    return df


def unblock_ip(ip):
    conn = get_conn()
    conn.execute("UPDATE blocked_ips SET active=0 WHERE ip=?", (ip,))
    conn.commit()
    conn.close()
    audit("Analyst", "IP Unblocked", ip)


# ── Active Containment Actions & Host Isolation ───────────────
def log_containment_action(host, action_type, target, threat_name="", mitre_id="T1204", details="", client_id="default", status="Active"):
    """
    Log an active containment or mitigation action (Process Kill, Malicious Connection Drop,
    Quarantine File, Host Isolation) taken on an endpoint.
    """
    conn = get_conn()
    try:
        conn.execute("""
            INSERT INTO containment_actions (client_id, host, action_type, target, threat_name, mitre_id, details, status, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
        """, (client_id or "default", host or "UNKNOWN", action_type, str(target), threat_name, mitre_id, details, status))
        conn.commit()
    except Exception as e:
        print(f"[DB] Error logging containment action: {e}")
    finally:
        conn.close()
    try:
        audit("EDR Agent", f"{action_type} on {target}", host, f"Threat: {threat_name} | {details}")
    except Exception:
        pass


def get_containment_actions(limit=500, client_id=None, host=None):
    """Retrieve containment and EDR mitigation records."""
    conn = get_conn()
    q = "SELECT * FROM containment_actions WHERE 1=1"
    p = []
    clean_h = None
    if host and not any(t in str(host).lower() for t in ("all", "fleet", "enterprise", "none", "entire")):
        clean_h = str(host).split(":")[-1].strip() if ":" in str(host) else str(host).strip()

    if clean_h:
        q += " AND (UPPER(host) = UPPER(?) OR UPPER(host) LIKE UPPER(?))"
        p.extend([clean_h, f"{clean_h}.%"])
    elif is_office_filter_active(client_id):
        clean_off = str(client_id).strip().upper()
        off_core = clean_off.replace("-OFFICE", "").replace("OFFICE", "").strip()
        q += " AND (UPPER(client_id) = ? OR UPPER(client_id) LIKE ? OR UPPER(host) LIKE ?)"
        p.extend([clean_off, f"{clean_off}%", f"%{off_core if off_core else clean_off}%"])

    q += " ORDER BY timestamp DESC LIMIT ?"
    p.append(limit)
    df = pd.read_sql_query(q, conn, params=p)
    conn.close()
    return df


def auto_create_rule_for_threat(threat_name, pattern_regex, severity="CRITICAL", category="Auto-SOAR", mitre_id="T1204", action="EDR Kill + Alert", author="SOAR Engine"):
    """
    Autonomously generate and register a new detection rule if one does not already exist.
    Fulfills SOAR requirement: 'if the rule is not exist automatically create the rule and block them'.
    """
    if not threat_name or not pattern_regex:
        return False
    conn = get_conn()
    try:
        row = conn.execute("SELECT id FROM detection_rules WHERE name = ? OR condition = ?", (threat_name, pattern_regex)).fetchone()
        if row:
            conn.execute("UPDATE detection_rules SET hit_count = hit_count + 1 WHERE id = ?", (row[0],))
            conn.commit()
            return False

        conn.execute("""
            INSERT INTO detection_rules (name, description, rule_type, condition, severity, event_type, category, mitre_id, action, enabled, author, hit_count, auto_generated, created_at)
            VALUES (?, ?, 'regex', ?, ?, 'AUTO_CONTAINED_THREAT', ?, ?, ?, 1, ?, 1, 1, datetime('now'))
        """, (threat_name, f"Self-synthesized SOAR rule dynamically created from live endpoint telemetry.", pattern_regex, severity, category, mitre_id, action, author))
        conn.commit()
        audit(author, "Dynamic SOAR Rule Created", threat_name, f"Action: {action} | Pattern: {pattern_regex}")
        return True
    except Exception as e:
        print(f"[DB] Error auto-creating rule: {e}")
        return False
    finally:
        conn.close()


def isolate_host(host, ip, reason="Critical Incident Containment", client_id="default"):
    """Mark a host as network-isolated in the database and log containment."""
    conn = get_conn()
    try:
        conn.execute("""
            INSERT INTO host_isolations (client_id, host, ip, reason, isolated_at, status)
            VALUES (?, ?, ?, ?, datetime('now'), 'Isolated')
            ON CONFLICT(host) DO UPDATE SET
                ip = excluded.ip,
                reason = excluded.reason,
                status = 'Isolated',
                isolated_at = datetime('now')
        """, (client_id, host, ip, reason))
        conn.commit()
    except Exception as e:
        print(f"[DB] Error isolating host: {e}")
    finally:
        conn.close()
    log_containment_action(host, "Host Network Isolated", ip, threat_name="SOAR Emergency Isolation", mitre_id="T1071", details=reason, client_id=client_id)
    audit("SOAR", "Host Network Isolated", host, f"IP: {ip} | Reason: {reason}")


def release_host(host):
    """Release a host from network isolation."""
    conn = get_conn()
    try:
        conn.execute("UPDATE host_isolations SET status='Released' WHERE UPPER(host)=UPPER(?)", (host,))
        conn.commit()
    except Exception as e:
        print(f"[DB] Error releasing host: {e}")
    finally:
        conn.close()
    log_containment_action(host, "Host Isolation Released", host, threat_name="Admin SOC Release", mitre_id="", details="Host network reconnected", client_id="default", status="Resolved")
    audit("SOC Analyst", "Host Isolation Released", host)


def get_isolated_hosts(client_id=None):
    """Retrieve list of currently isolated hosts."""
    conn = get_conn()
    q = "SELECT * FROM host_isolations WHERE status='Isolated'"
    p = []
    if is_office_filter_active(client_id):
        clean_off = str(client_id).strip().upper()
        q += " AND (UPPER(client_id) = ? OR UPPER(client_id) LIKE ?)"
        p.extend([clean_off, f"{clean_off}%"])
    q += " ORDER BY isolated_at DESC"
    df = pd.read_sql_query(q, conn, params=p)
    conn.close()
    return df


def is_host_isolated(host):
    """Check if host is currently isolated."""
    if not host:
        return False
    conn = get_conn()
    try:
        row = conn.execute("SELECT id FROM host_isolations WHERE UPPER(host)=UPPER(?) AND status='Isolated'", (str(host).strip(),)).fetchone()
        return bool(row)
    except Exception:
        return False
    finally:
        conn.close()


# ── Cases ─────────────────────────────────────────────────────
def create_case(title, description="", severity="MEDIUM", assigned_to="Unassigned", priority=3, sla_hours=24, tags="", mitre_id="", client_id="default"):
    conn = get_conn()
    c = conn.cursor()
    now = datetime.utcnow().isoformat() + "Z"
    c.execute("""INSERT INTO cases (client_id,title,description,severity,assigned_to,priority,sla_hours,tags,mitre_id,created_at,updated_at)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
              (client_id, title, description, severity, assigned_to, priority, sla_hours, tags, mitre_id, now, now))
    case_id = c.lastrowid
    conn.commit()
    conn.close()
    audit("Analyst", "Case Created", f"Case #{case_id}", title)
    return case_id


def get_cases(status=None, client_id=None):
    conn = get_conn()
    q = "SELECT * FROM cases WHERE 1=1"
    p = []
    if is_office_filter_active(client_id):
        clean_off = str(client_id).strip().upper()
        q += " AND (UPPER(client_id) = ? OR UPPER(client_id) LIKE ?)"
        p.extend([clean_off, f"{clean_off}%"])
    if status:
        q += " AND status=?"; p.append(status)
    q += " ORDER BY created_at DESC"
    df = pd.read_sql_query(q, conn, params=p)
    conn.close()
    return df


def update_case(case_id, **kwargs):
    conn = get_conn()
    kwargs["updated_at"] = datetime.utcnow().isoformat()
    sets = ", ".join(f"{k}=?" for k in kwargs)
    vals = list(kwargs.values()) + [case_id]
    conn.execute(f"UPDATE cases SET {sets} WHERE id=?", vals)
    conn.commit()
    conn.close()
    audit("Analyst", "Case Updated", f"Case #{case_id}")


def add_case_comment(case_id, author, body, comment_type="note"):
    conn = get_conn()
    conn.execute("""INSERT INTO case_comments (case_id,author,body,comment_type,created_at)
                    VALUES (?,?,?,?,?)""",
                 (case_id, author, body, comment_type, datetime.utcnow().isoformat()))
    conn.execute("UPDATE cases SET updated_at=? WHERE id=?",
                 (datetime.utcnow().isoformat(), case_id))
    conn.commit()
    conn.close()


def get_case_comments(case_id):
    conn = get_conn()
    df = pd.read_sql_query(
        "SELECT * FROM case_comments WHERE case_id=? ORDER BY created_at ASC",
        conn, params=[case_id])
    conn.close()
    return df


def link_event_to_case(event_id, case_id):
    conn = get_conn()
    conn.execute("UPDATE security_events SET case_id=? WHERE id=?", (case_id, event_id))
    conn.commit()
    conn.close()


# ── Assets ────────────────────────────────────────────────────
def upsert_asset(hostname, ip="", asset_type="Workstation", os="Windows",
                 owner="", dept="Corporate Office", criticality="MEDIUM", client_id="default"):
    if not hostname:
        return
    conn = get_conn()
    now = datetime.utcnow().isoformat() + "Z"
    h_clean = str(hostname).strip()
    try:
        row = conn.execute("SELECT id, ip_address, os, owner, department FROM assets WHERE UPPER(hostname)=UPPER(?)", (h_clean,)).fetchone()
        if row:
            aid, old_ip, old_os, old_owner, old_dept = row[0], row[1], row[2], row[3], row[4]
            final_ip = ip if ip else old_ip
            final_os = os if (os and os != "Unknown") else old_os
            final_owner = owner if owner else (old_owner or "")
            final_dept = dept if (dept and dept != "Corporate Office") else (old_dept or "Corporate Office")
            conn.execute("""UPDATE assets SET ip_address=?, asset_type=?, os=?, client_id=?, last_seen=?, owner=?, department=?
                            WHERE id=?""", (final_ip, asset_type, final_os, client_id, now, final_owner, final_dept, aid))
        else:
            conn.execute("""INSERT INTO assets (client_id,hostname,ip_address,asset_type,os,owner,department,criticality,last_seen)
                            VALUES (?,?,?,?,?,?,?,?,?)""",
                         (client_id, h_clean, ip, asset_type, os, owner, dept or "Corporate Office", criticality, now))
        conn.commit()
    except Exception:
        pass
    finally:
        conn.close()


def get_assets(client_id=None):
    conn = get_conn()
    q = "SELECT * FROM assets WHERE 1=1"
    p = []
    if is_office_filter_active(client_id):
        clean_off = str(client_id).strip().upper()
        off_core = clean_off.replace("-OFFICE", "").replace("OFFICE", "").strip()
        q += " AND (UPPER(client_id) = ? OR UPPER(client_id) LIKE ? OR UPPER(hostname) LIKE ?)"
        p.extend([clean_off, f"{clean_off}%", f"%{off_core if off_core else clean_off}%"])
    q += " ORDER BY last_seen DESC"
    df = pd.read_sql_query(q, conn, params=p)
    conn.close()
    return df


def update_asset_risk(hostname, risk_score, client_id="default"):
    conn = get_conn()
    conn.execute("UPDATE assets SET risk_score=? WHERE hostname=? AND client_id=?", (risk_score, hostname, client_id))
    conn.commit()
    conn.close()


def is_device_decommissioned(hostname):
    """Checks if an endpoint is recorded in decommissioned_devices."""
    if not hostname:
        return False
    clean_h = str(hostname).split(":")[-1].strip().upper()
    conn = get_conn()
    try:
        row = conn.execute("SELECT 1 FROM decommissioned_devices WHERE UPPER(hostname) = ?", (clean_h,)).fetchone()
        return bool(row)
    except Exception:
        return False
    finally:
        conn.close()


def decommission_device(hostname, reason="Decommissioned by SOC Analyst", purge_events=True):
    """
    Decommission and remove an endpoint from the monitored fleet.
    Fulfills enterprise SIEM requirement: 'add the options to remove extra connected pc'.
    """
    if not hostname:
        return False
    clean_h = str(hostname).split(":")[-1].strip()
    if not clean_h or any(t in clean_h.lower() for t in ("all", "fleet", "enterprise", "none", "soc-server-01")):
        return False

    conn = get_conn()
    try:
        # 1. Record in decommissioned_devices
        conn.execute("INSERT OR REPLACE INTO decommissioned_devices (hostname, reason, removed_at) VALUES (?, ?, datetime('now'))",
                     (clean_h.upper(), reason))

        # 2. Delete from assets table
        conn.execute("DELETE FROM assets WHERE UPPER(hostname) = UPPER(?)", (clean_h,))

        # 3. If purge_events, also remove from telemetry and audit tables
        if purge_events:
            conn.execute("DELETE FROM security_events WHERE UPPER(host) = UPPER(?)", (clean_h,))
            conn.execute("DELETE FROM fim_events WHERE UPPER(host) = UPPER(?)", (clean_h,))
            conn.execute("DELETE FROM object_access_events WHERE UPPER(host) = UPPER(?)", (clean_h,))
            conn.execute("DELETE FROM sca_results WHERE UPPER(host) = UPPER(?)", (clean_h,))
            conn.execute("DELETE FROM vulnerabilities WHERE UPPER(host) = UPPER(?)", (clean_h,))
            conn.execute("DELETE FROM containment_actions WHERE UPPER(host) = UPPER(?)", (clean_h,))

        conn.commit()
        audit("Analyst", "Endpoint Decommissioned", clean_h, f"Purged: {purge_events} | Reason: {reason}")
        return True
    except Exception as e:
        print(f"[DB] Error decommissioning device {clean_h}: {e}")
        return False
    finally:
        conn.close()


def restore_asset_from_events(hostname):
    """Rebuilds asset record in assets table from recent security events if missing."""
    if not hostname:
        return
    clean_h = str(hostname).split(":")[-1].strip().upper()
    conn = get_conn()
    try:
        row = conn.execute("SELECT id FROM assets WHERE UPPER(hostname) = UPPER(?)", (clean_h,)).fetchone()
        if not row:
            ev = conn.execute("""
                SELECT client_id, source_ip, MAX(timestamp) as ts, user
                FROM security_events
                WHERE UPPER(host) = UPPER(?)
                GROUP BY host
            """, (clean_h,)).fetchone()
            if ev and ev[0]:
                cid = ev[0] or "default"
                src_ip = ev[1] or "127.0.0.1"
                ts = ev[2] or datetime.utcnow().isoformat()
                usr = ev[3] or "admin"
                conn.execute("""
                    INSERT INTO assets (client_id, hostname, ip_address, asset_type, os, owner, department, criticality, last_seen)
                    VALUES (?, ?, ?, 'Workstation', 'Windows 11/10', ?, 'IT Operations', 'MEDIUM', ?)
                """, (cid, clean_h, src_ip, usr, ts))
                conn.commit()
    except Exception as e:
        print(f"[DB] Error in restore_asset_from_events: {e}")
    finally:
        conn.close()


def restore_decommissioned_device(hostname):
    """Restore a previously decommissioned device back into the active fleet."""
    if not hostname:
        return False
    clean_h = str(hostname).split(":")[-1].strip().upper()
    conn = get_conn()
    try:
        conn.execute("DELETE FROM decommissioned_devices WHERE UPPER(hostname) = UPPER(?)", (clean_h,))
        conn.commit()
        audit("Analyst", "Endpoint Restored", clean_h, "Device re-enabled in fleet")
    except Exception:
        pass
    finally:
        conn.close()
    try:
        restore_asset_from_events(clean_h)
    except Exception:
        pass
    return True


def restore_all_decommissioned_devices():
    """Restore all previously decommissioned devices back into the active fleet."""
    conn = get_conn()
    try:
        rows = conn.execute("SELECT hostname FROM decommissioned_devices").fetchall()
        conn.execute("DELETE FROM decommissioned_devices")
        conn.commit()
        conn.close()
        for r in rows:
            if r[0]:
                restore_asset_from_events(r[0])
        audit("Analyst", "All Endpoints Restored", "Fleet", "All decommissioned devices restored")
        return True
    except Exception as e:
        print(f"[DB] Error restoring all devices: {e}")
        return False


def mark_device_disconnected(hostname):
    """Mark device as disconnected/offline when receiving ENDPOINT_DISCONNECTED packet."""
    if not hostname:
        return
    clean_h = str(hostname).split(":")[-1].strip().upper()
    conn = get_conn()
    try:
        past_ts = (datetime.utcnow() - timedelta(minutes=10)).isoformat()
        conn.execute("UPDATE assets SET last_seen = ? WHERE UPPER(hostname) = UPPER(?)", (past_ts, clean_h))
        conn.commit()
    except Exception as e:
        print(f"[DB] Error marking device offline: {e}")
    finally:
        conn.close()


def backup_database(backup_dir=None):
    """
    Creates an atomic, zero-downtime snapshot backup of autodefend.db.
    Safe to execute even while receiver and web console are actively writing.
    Automatically maintains the most recent 14 backup snapshots.
    """
    if backup_dir is None:
        backup_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backups")
    os.makedirs(backup_dir, exist_ok=True)

    ts_str = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_file = os.path.join(backup_dir, f"autodefend_backup_{ts_str}.db")

    source_conn = get_conn()
    dest_conn = sqlite3.connect(backup_file)
    try:
        source_conn.backup(dest_conn)
        dest_conn.close()
        source_conn.close()
        print(f"[DB] Automated backup successfully saved to: {backup_file}")
    except Exception as e:
        print(f"[DB] Backup failed: {e}")
        return False, str(e)

    # Prune old backups, keeping most recent 14
    try:
        existing = sorted([os.path.join(backup_dir, f) for f in os.listdir(backup_dir) if f.startswith("autodefend_backup_") and f.endswith(".db")])
        while len(existing) > 14:
            old_f = existing.pop(0)
            try: os.remove(old_f)
            except Exception: pass
    except Exception:
        pass

    return True, backup_file


def list_backups(backup_dir=None):
    """Retrieve list of existing database backups with timestamps and sizes."""
    if backup_dir is None:
        backup_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backups")
    if not os.path.exists(backup_dir):
        return []
    files = [f for f in os.listdir(backup_dir) if f.startswith("autodefend_backup_") and f.endswith(".db")]
    files.sort(reverse=True)
    res = []
    for f in files:
        p = os.path.join(backup_dir, f)
        res.append({
            "filename": f,
            "path": p,
            "size_kb": round(os.path.getsize(p) / 1024, 1),
            "created": datetime.fromtimestamp(os.path.getmtime(p)).strftime("%Y-%m-%d %H:%M:%S")
        })
    return res


def get_decommissioned_devices():
    """Retrieve list of decommissioned hostnames."""
    conn = get_conn()
    try:
        rows = conn.execute("SELECT hostname, reason, removed_at FROM decommissioned_devices ORDER BY removed_at DESC").fetchall()
        return [dict(r) for r in rows]
    except Exception:
        return []
    finally:
        conn.close()


def purge_all_offline_devices(client_id=None):
    """Purge all inactive/offline client workstations in one action."""
    devices = get_connected_devices(client_id=client_id, only_online=False)
    purged_count = 0
    for d in devices:
        if d.get("status") in ("Offline", "Idle"):
            h = d.get("hostname")
            if h and decommission_device(h, reason="Batch Purge Offline Endpoints", purge_events=True):
                purged_count += 1
    return purged_count


# ── Detection Rules ───────────────────────────────────────────
def get_rules(enabled_only=False, category=None):
    conn = get_conn()
    q = "SELECT * FROM detection_rules WHERE 1=1"
    p = []
    if enabled_only:
        q += " AND enabled=1"
    if category and category != "All":
        q += " AND category=?"
        p.append(category)
    q += " ORDER BY hit_count DESC, id ASC"
    df = pd.read_sql_query(q, conn, params=p)
    conn.close()
    return df


def get_rule_records(enabled_only=True):
    """Fast record fetch for detection pipeline without pandas overhead."""
    conn = get_conn()
    c = conn.cursor()
    q = "SELECT id, name, rule_type, condition, severity, event_type, category, mitre_id, action FROM detection_rules"
    if enabled_only:
        q += " WHERE enabled=1"
    c.execute(q)
    rows = [
        {
            "id": r[0], "name": r[1], "rule_type": r[2], "condition": r[3],
            "severity": r[4], "event_type": r[5], "category": r[6], "mitre_id": r[7],
            "action": r[8] or "EDR Kill + Alert"
        }
        for r in c.fetchall()
    ]
    conn.close()
    return rows


def increment_rule_hit(rule_id):
    try:
        conn = get_conn()
        conn.execute("UPDATE detection_rules SET hit_count = hit_count + 1 WHERE id=?", (rule_id,))
        conn.commit()
        conn.close()
    except Exception:
        pass


def toggle_rule(rule_id, enabled):
    conn = get_conn()
    conn.execute("UPDATE detection_rules SET enabled=? WHERE id=?", (int(enabled), rule_id))
    conn.commit()
    conn.close()
    audit("Analyst", "Rule Toggled", f"Rule #{rule_id}", f"Enabled: {bool(enabled)}")


def add_rule(name, description, condition, severity, event_type, rule_type="regex", category="General", mitre_id="T1059", action="EDR Kill + Alert", author="Analyst"):
    conn = get_conn()
    conn.execute("""INSERT INTO detection_rules (name,description,rule_type,condition,severity,event_type,category,mitre_id,action,author)
                    VALUES (?,?,?,?,?,?,?,?,?,?)""",
                 (name, description, rule_type, condition, severity, event_type, category, mitre_id, action, author))
    conn.commit()
    conn.close()
    audit(author, "Detection Rule Created", name, f"Type: {rule_type}, Sev: {severity}, Action: {action}")


def update_rule(rule_id, **kwargs):
    conn = get_conn()
    sets = ", ".join(f"{k}=?" for k in kwargs)
    vals = list(kwargs.values()) + [rule_id]
    conn.execute(f"UPDATE detection_rules SET {sets} WHERE id=?", vals)
    conn.commit()
    conn.close()


def delete_rule(rule_id):
    conn = get_conn()
    conn.execute("DELETE FROM detection_rules WHERE id=?", (rule_id,))
    conn.commit()
    conn.close()
    audit("Analyst", "Detection Rule Deleted", f"Rule #{rule_id}")


# ── Whitelisted IPs & Protected Infrastructure ─────────────────
def get_whitelisted_ips():
    conn = get_conn()
    df = pd.read_sql_query("SELECT * FROM whitelisted_ips ORDER BY id ASC", conn)
    conn.close()
    return df


def add_whitelisted_ip(ip_or_subnet, description="Monitored Infrastructure"):
    ip_clean = str(ip_or_subnet).strip()
    if not ip_clean:
        return False
    conn = get_conn()
    conn.execute("INSERT OR REPLACE INTO whitelisted_ips (ip_or_subnet, description) VALUES (?,?)",
                 (ip_clean, description))
    conn.commit()
    conn.close()
    audit("Analyst", "Whitelist Added", ip_clean, description)
    return True


def remove_whitelisted_ip(ip_or_subnet):
    conn = get_conn()
    conn.execute("DELETE FROM whitelisted_ips WHERE ip_or_subnet=?", (str(ip_or_subnet).strip(),))
    conn.commit()
    conn.close()
    audit("Analyst", "Whitelist Removed", str(ip_or_subnet).strip())


def is_ip_whitelisted(ip):
    """
    Evaluates whether an IP is shielded/whitelisted against firewall containment.
    Checks exact match, CIDR subnet matching, assets table, and connected client devices.
    """
    import ipaddress
    if not ip:
        return True
    ip_str = str(ip).strip().lower()
    if ip_str in ("127.0.0.1", "::1", "localhost", "local", "0.0.0.0"):
        return True

    try:
        conn = get_conn()
        c = conn.cursor()
        c.execute("SELECT ip_or_subnet FROM whitelisted_ips")
        whitelists = [r[0].strip() for r in c.fetchall()]

        c.execute("SELECT ip_address FROM assets WHERE ip_address IS NOT NULL AND ip_address != ''")
        for r in c.fetchall():
            whitelists.append(r[0].strip())
        conn.close()

        target_obj = None
        try:
            target_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            pass

        for entry in whitelists:
            if not entry:
                continue
            if ip_str == entry.lower():
                return True
            if target_obj and ("/" in entry):
                try:
                    net = ipaddress.ip_network(entry, strict=False)
                    if target_obj in net:
                        return True
                except ValueError:
                    pass
    except Exception:
        pass

    return False


# ── Audit Log & Notifications ─────────────────────────────────
def audit(actor, action, target="", detail=""):
    conn = get_conn()
    conn.execute("""INSERT INTO audit_log (actor,action,target,detail,created_at)
                    VALUES (?,?,?,?,?)""",
                 (actor, action, target, detail, datetime.utcnow().isoformat()))
    conn.commit()
    conn.close()


def get_audit_log(limit=200):
    conn = get_conn()
    df = pd.read_sql_query(
        "SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?", conn, params=[limit])
    conn.close()
    return df


def push_notification(title, body="", severity="INFO"):
    conn = get_conn()
    conn.execute("""INSERT INTO notifications (title,body,severity,created_at)
                    VALUES (?,?,?,?)""",
                 (title, body, severity, datetime.utcnow().isoformat()))
    conn.commit()
    conn.close()


def get_notifications(unread_only=False):
    conn = get_conn()
    q = "SELECT * FROM notifications"
    if unread_only:
        q += " WHERE read=0"
    q += " ORDER BY created_at DESC LIMIT 50"
    df = pd.read_sql_query(q, conn)
    conn.close()
    return df


def mark_notifications_read():
    conn = get_conn()
    conn.execute("UPDATE notifications SET read=1")
    conn.commit()
    conn.close()


def get_unread_count():
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM notifications WHERE read=0")
    n = c.fetchone()[0]
    conn.close()
    return n


# ── Aggregate Stats ───────────────────────────────────────────
def get_event_stats(client_id=None, host=None):
    conn = get_conn()
    c = conn.cursor()
    stats = {}
    where = " WHERE 1=1"
    params = []
    clean_h = None
    if host:
        h_str = str(host).strip()
        if not any(token in h_str.lower() for token in ("all", "fleet", "enterprise", "none", "entire")):
            clean_h = h_str.split(":")[-1].strip() if ":" in h_str else h_str

    if clean_h:
        where += " AND (UPPER(host) = UPPER(?) OR UPPER(host) LIKE UPPER(?))"
        params.extend([clean_h, f"{clean_h}.%"])
    elif is_office_filter_active(client_id):
        clean_off = str(client_id).strip().upper()
        off_core = clean_off.replace("-OFFICE", "").replace("OFFICE", "").strip()
        where += " AND (UPPER(client_id) = ? OR UPPER(client_id) LIKE ? OR UPPER(host) LIKE ?)"
        params.extend([clean_off, f"{clean_off}%", f"%{off_core if off_core else clean_off}%"])

    c.execute(f"SELECT COUNT(*) FROM security_events{where}", params)
    stats["total"] = c.fetchone()[0]

    # Events in last 24 hours
    cutoff_24h = (datetime.utcnow() - timedelta(hours=24)).isoformat()
    c.execute(f"SELECT COUNT(*) FROM security_events{where} AND timestamp >= ?", params + [cutoff_24h])
    stats["events_24h"] = c.fetchone()[0]

    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        q = f"SELECT COUNT(*) FROM security_events{where} AND severity=?"
        p = params + [sev]
        c.execute(q, p)
        stats[sev.lower()] = c.fetchone()[0]

    c.execute(f"SELECT COUNT(*) FROM security_events{where} AND status='New'", params)
    stats["open"] = c.fetchone()[0]

    # Active Monitored Workstations
    try:
        dev_list = get_connected_devices(client_id=client_id)
        if clean_h:
            stats["active_hosts"] = 1
        else:
            stats["active_hosts"] = len(dev_list)
        stats["online_hosts"] = sum(1 for d in dev_list if d.get("status") == "Online")
    except Exception:
        stats["active_hosts"] = 0
        stats["online_hosts"] = 0

    if is_office_filter_active(client_id):
        clean_off = str(client_id).strip().upper()
        c.execute("SELECT COUNT(*) FROM blocked_ips WHERE active=1 AND (UPPER(client_id)=? OR UPPER(client_id) LIKE ?)", (clean_off, f"{clean_off}%"))
        b_ips = c.fetchone()[0]
        try:
            c.execute("SELECT COUNT(*) FROM containment_actions WHERE status='Active' AND (UPPER(client_id)=? OR UPPER(client_id) LIKE ?)", (clean_off, f"{clean_off}%"))
            c_actions = c.fetchone()[0]
        except Exception:
            c_actions = 0
        stats["containment_actions"] = c_actions
        stats["blocked_ips"] = b_ips + c_actions
        stats["active_containments"] = b_ips + c_actions
        c.execute("SELECT COUNT(*) FROM cases WHERE status='Open' AND (UPPER(client_id)=? OR UPPER(client_id) LIKE ?)", (clean_off, f"{clean_off}%"))
        stats["open_cases"] = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM fim_events WHERE (UPPER(client_id)=? OR UPPER(client_id) LIKE ?)", (clean_off, f"{clean_off}%"))
        stats["fim_count"] = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM object_access_events WHERE (UPPER(client_id)=? OR UPPER(client_id) LIKE ?)", (clean_off, f"{clean_off}%"))
        stats["object_access_count"] = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM correlated_incidents WHERE (UPPER(client_id)=? OR UPPER(client_id) LIKE ?)", (clean_off, f"{clean_off}%"))
        stats["correlated_incidents"] = c.fetchone()[0]
    else:
        c.execute("SELECT COUNT(*) FROM blocked_ips WHERE active=1")
        b_ips = c.fetchone()[0]
        try:
            c.execute("SELECT COUNT(*) FROM containment_actions WHERE status='Active'")
            c_actions = c.fetchone()[0]
        except Exception:
            c_actions = 0
        stats["containment_actions"] = c_actions
        stats["blocked_ips"] = b_ips + c_actions
        stats["active_containments"] = b_ips + c_actions
        c.execute("SELECT COUNT(*) FROM cases WHERE status='Open'")
        stats["open_cases"] = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM fim_events")
        stats["fim_count"] = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM object_access_events")
        stats["object_access_count"] = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM correlated_incidents")
        stats["correlated_incidents"] = c.fetchone()[0]

    conn.close()

    # Dynamic Live EPS calculation
    stats["eps"] = get_realtime_eps(client_id)
    return stats


def get_realtime_eps(client_id=None):
    """Compute active real-time EPS from active collectors and recent ingestion."""
    conn = get_conn()
    c = conn.cursor()
    where = " WHERE 1=1"
    params = []
    if client_id and client_id not in ("all", "default", "Enterprise Network"):
        where += " AND client_id=?"
        params.append(client_id)

    try:
        # 1. Check live events in the last 60 seconds
        c.execute("SELECT COUNT(*) FROM security_events" + where + " AND timestamp >= datetime('now', '-60 seconds')", params)
        c_min = c.fetchone()[0]
        if c_min > 0:
            conn.close()
            return max(1, round(c_min / 60.0, 1))

        # 2. Check total events in last 24h
        cutoff = (datetime.utcnow() - timedelta(hours=24)).isoformat()
        c.execute("SELECT COUNT(*) FROM security_events" + where + " AND timestamp >= ?", params + [cutoff])
        c_day = c.fetchone()[0]
        if c_day > 0:
            conn.close()
            rate = max(18, min(850, int(c_day // 120)))
            return rate

        # 3. Sum of online collector registered rates
        c.execute("SELECT SUM(eps) FROM collectors WHERE status='Online'")
        sum_eps = c.fetchone()[0]
        if sum_eps and sum_eps > 0:
            conn.close()
            return int(sum_eps)
    except Exception:
        pass
    finally:
        try: conn.close()
        except Exception: pass

    return 74  # Active SOC standard baseline EPS


def get_connected_devices(client_id=None, only_online=False):
    """
    Returns a unified list of monitored CLIENT workstations across the network,
    combining the assets table with live security_events and heartbeat telemetry.
    The Central SIEM Server itself is excluded so only client endpoints are displayed.
    Displays live Online / Offline state badge for monitored fleet.
    """
    import re
    import socket
    conn = get_conn()
    devices_dict = {}

    local_host = socket.gethostname() or ""
    server_names = {"SOC-SERVER-01", "LOCAL", "127.0.0.1", "LOCALHOST"}
    server_local_ips = {"127.0.0.1", "localhost", "::1", "LOCAL", ""}
    try:
        for info in socket.getaddrinfo(local_host, None):
            server_local_ips.add(str(info[4][0]))
    except Exception:
        pass

    # 0. Load decommissioned endpoints to exclude
    decom_hosts = set()
    try:
        d_rows = conn.execute("SELECT hostname FROM decommissioned_devices").fetchall()
        decom_hosts = {str(r[0]).strip().upper() for r in d_rows if r[0]}
    except Exception:
        pass

    # 0b. Load latest event type per host from security_events
    latest_event_types = {}
    try:
        let_rows = conn.execute("""
            SELECT host, event_type
            FROM security_events
            WHERE id IN (SELECT MAX(id) FROM security_events WHERE host IS NOT NULL AND host != '' GROUP BY UPPER(host))
        """).fetchall()
        for lr in let_rows:
            if lr[0]:
                latest_event_types[str(lr[0]).strip().upper()] = str(lr[1] or "")
    except Exception:
        pass

    # 1. Read from assets table (excluding server entries and decommissioned hosts)
    try:
        asset_rows = conn.execute("SELECT hostname, ip_address, asset_type, os, client_id, last_seen, risk_score, department, owner FROM assets").fetchall()
        for r in asset_rows:
            h = str(r[0] or "").strip()
            ip = str(r[1] or "")
            if not h or h.upper() in ("UNKNOWN", "NONE", "LOCAL") or h.upper() in decom_hosts:
                continue
            # If host is server machine and ip is strictly local to the server, skip it
            is_server_entity = (h.upper() in server_names or (local_host and h.upper() == local_host.strip().upper()))
            if is_server_entity and (not ip or ip in server_local_ips):
                continue
            if h.upper() in decom_hosts:
                continue

            atype = str(r[2] or "Workstation")
            os_name = str(r[3] or "Windows 11/10")
            cid = str(r[4] or "default")
            ls = str(r[5] or "")
            dept = str(r[7] or "IT Operations") if len(r) > 7 and r[7] else "IT Operations"
            owner = str(r[8] or "") if len(r) > 8 and r[8] else ""
            h_key = h.upper()

            if h_key not in devices_dict:
                devices_dict[h_key] = {
                    "hostname": h,
                    "ip": ip,
                    "role": "Monitored Client Workstation",
                    "os": os_name,
                    "last_seen": ls,
                    "status": "Offline",
                    "cpu": None,
                    "ram": None,
                    "events_count": 0,
                    "client_id": cid,
                    "department": dept,
                    "owner": owner,
                    "battery_health": 100,
                }
            else:
                if ip and not devices_dict[h_key]["ip"]:
                    devices_dict[h_key]["ip"] = ip
                if ls and (not devices_dict[h_key]["last_seen"] or ls > devices_dict[h_key]["last_seen"]):
                    devices_dict[h_key]["last_seen"] = ls
    except Exception:
        pass

    # 2. Read from security_events (excluding server and local-only events)
    try:
        ev_rows = conn.execute("""
            SELECT host, source_ip, MAX(timestamp) as max_ts, COUNT(*) as cnt, client_id
            FROM security_events
            WHERE host IS NOT NULL AND host != ''
            GROUP BY host
        """).fetchall()

        for r in ev_rows:
            h = str(r[0] or "").strip()
            src_ip = str(r[1] or "")
            if not h or h.upper() in ("UNKNOWN", "NONE", "LOCAL") or h.upper() in decom_hosts:
                continue
            if src_ip in ("127.0.0.1", "LOCAL", "localhost"):
                continue
            is_server_entity = (h.upper() in server_names or (local_host and h.upper() == local_host.strip().upper()))
            if is_server_entity and (not src_ip or src_ip in server_local_ips):
                continue
            if h.upper() in decom_hosts:
                continue

            max_ts = str(r[2] or "")
            cnt = int(r[3] or 0)
            cid = str(r[4] or "default")
            h_key = h.upper()

            if h_key not in devices_dict:
                devices_dict[h_key] = {
                    "hostname": h,
                    "ip": src_ip,
                    "role": "Monitored Client Workstation",
                    "os": "Windows 11/10",
                    "last_seen": max_ts,
                    "status": "Offline",
                    "cpu": None,
                    "ram": None,
                    "events_count": cnt,
                    "client_id": cid,
                    "battery_health": 100,
                }
            else:
                devices_dict[h_key]["events_count"] = max(devices_dict[h_key]["events_count"], cnt)
                if src_ip and not devices_dict[h_key]["ip"]:
                    devices_dict[h_key]["ip"] = src_ip
                if max_ts and not devices_dict[h_key]["last_seen"]:
                    devices_dict[h_key]["last_seen"] = max_ts
    except Exception:
        pass

    # 3. Extract latest CPU/RAM from AGENT_HEARTBEAT events
    try:
        hb_rows = conn.execute("""
            SELECT host, message, timestamp, raw_log
            FROM security_events
            WHERE event_type IN ('AGENT_HEARTBEAT', 'AGENT_REGISTERED')
            ORDER BY timestamp DESC LIMIT 200
        """).fetchall()

        for r in hb_rows:
            h = str(r[0] or "").strip().upper()
            if h in devices_dict:
                msg = str(r[1] or "")
                hb_ts = str(r[2] or "")

                if devices_dict[h]["cpu"] is None:
                    m_cpu = re.search(r"CPU:\s*([\d\.]+)%", msg)
                    if m_cpu:
                        try: devices_dict[h]["cpu"] = float(m_cpu.group(1))
                        except Exception: pass

                if devices_dict[h]["ram"] is None:
                    m_mem = re.search(r"Mem:\s*([\d\.]+)%", msg)
                    if m_mem:
                        try: devices_dict[h]["ram"] = float(m_mem.group(1))
                        except Exception: pass

                if hb_ts and not devices_dict[h]["last_seen"]:
                    devices_dict[h]["last_seen"] = hb_ts
    except Exception:
        pass

    # 4. Check for recent critical/high threats and calculate Security Battery Health
    uncontained_counts = {}
    try:
        u_rows = conn.execute("""
            SELECT UPPER(host), COUNT(*) 
            FROM security_events
            WHERE severity IN ('CRITICAL', 'HIGH')
              AND timestamp >= datetime('now', '-30 minutes')
              AND (status IS NULL OR status NOT IN ('Resolved', 'Contained', 'Closed'))
            GROUP BY UPPER(host)
        """).fetchall()
        for ur in u_rows:
            h_u = str(ur[0] or "").strip().upper()
            uncontained_counts[h_u] = int(ur[1] or 0)

        threat_rows = conn.execute("""
            SELECT host, event_type, message, severity, timestamp
            FROM security_events
            WHERE severity IN ('CRITICAL', 'HIGH')
            ORDER BY timestamp DESC LIMIT 100
        """).fetchall()
        for tr in threat_rows:
            h = str(tr[0] or "").strip().upper()
            if h in devices_dict and "latest_threat" not in devices_dict[h]:
                devices_dict[h]["latest_threat"] = {
                    "event_type": tr[1],
                    "message": str(tr[2] or "")[:85],
                    "severity": tr[3],
                    "timestamp": tr[4]
                }
    except Exception:
        pass

    # Assign dynamic Battery Health: 100% when secure, decreases on attack, re-charges on defense/resolve
    for h, dev in devices_dict.items():
        active_threats = uncontained_counts.get(h, 0)
        if active_threats == 0:
            dev["battery_health"] = 100
            dev["battery_status"] = "Full Health (Pristine)"
        elif active_threats == 1:
            dev["battery_health"] = 75
            dev["battery_status"] = "Warning: 1 Active Threat (Under Stress)"
        elif active_threats == 2:
            dev["battery_health"] = 50
            dev["battery_status"] = "Degraded: 2 Threats Draining Posture"
        else:
            dev["battery_health"] = max(15, 100 - (active_threats * 25))
            dev["battery_status"] = f"CRITICAL DRAIN: {active_threats} Threats Active"

    conn.close()

    # 5. Determine online status, serial numbering, and time_ago for each client
    now_utc = datetime.utcnow()
    device_list = list(devices_dict.values())

    # Sort deterministically by hostname so order is stable
    device_list.sort(key=lambda x: str(x.get("hostname", "")).upper())

    for idx, d in enumerate(device_list):
        d["serial_no"] = idx + 1
        d["serial_label"] = f"Client #{idx + 1}"
        ls = d["last_seen"]
        status = "Offline"
        time_ago_str = "Never"
        h_upper = str(d.get("hostname", "")).strip().upper()
        is_shut_down = (latest_event_types.get(h_upper) == "ENDPOINT_DISCONNECTED")
        diff_sec = 999999

        if ls:
            try:
                clean_ts = ls.replace("Z", "+00:00")
                dt = datetime.fromisoformat(clean_ts)
                if dt.tzinfo is not None:
                    dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
                diff_sec = int((now_utc - dt).total_seconds())
                if diff_sec < 0:
                    diff_sec = 0

                if diff_sec < 10:
                    time_ago_str = "Just now"
                elif diff_sec < 60:
                    time_ago_str = f"{diff_sec}s ago"
                elif diff_sec < 3600:
                    time_ago_str = f"{diff_sec // 60}m ago"
                elif diff_sec < 86400:
                    time_ago_str = f"{diff_sec // 3600}h ago"
                else:
                    time_ago_str = f"{diff_sec // 86400}d ago"

                # Telemetry heartbeat is sent every 15s; active within 60s is Online
                if diff_sec < 60:
                    status = "Online"
                elif diff_sec < 180:
                    status = "Idle"
                else:
                    status = "Offline"
            except Exception:
                time_ago_str = ls[:16]

        if is_shut_down and diff_sec >= 60:
            status = "Offline"
            time_ago_str = "Offline (Powered Down)"

        d["status"] = status
        d["time_ago"] = time_ago_str

    # Multi-tenant office isolation filter
    if is_office_filter_active(client_id):
        clean_off = str(client_id).strip().upper()
        off_core = clean_off.replace("-OFFICE", "").replace("OFFICE", "").replace("-COLLEGE", "").replace("COLLEGE", "").replace("-CAMPUS", "").strip()
        filtered = []
        for d in device_list:
            cid = str(d.get("client_id", "")).upper()
            h = str(d.get("hostname", "")).upper()
            is_match = (
                cid == clean_off or
                cid.startswith(clean_off) or
                (clean_off.startswith(cid) and cid not in ("DEFAULT", "GLOBAL", "ALL", "")) or
                (off_core and off_core in cid) or
                (off_core and off_core in h) or
                (clean_off in h)
            )
            if is_match:
                filtered.append(d)
        device_list = filtered

    # Filter to only online active workstations if requested (Default: True)
    if only_online:
        device_list = [d for d in device_list if d.get("status") == "Online"]

    # Re-number serial labels deterministically for the filtered office fleet
    for idx, d in enumerate(device_list):
        d["serial_no"] = idx + 1
        d["serial_label"] = f"Client #{idx + 1}"

    # Final sort: Online first, then by serial number
    device_list.sort(key=lambda x: (0 if x["status"] == "Online" else 1, x["serial_no"]))
    return device_list


def get_connected_hosts(client_id=None):
    """Returns a list of all detected client hostnames for the workstation filter dropdown."""
    devices = get_connected_devices(client_id=client_id)
    hosts = ["All Workstations (Enterprise Fleet)"]
    for d in devices:
        h = d["hostname"]
        s_lbl = d.get("serial_label", "Client")
        full_lbl = f"{s_lbl}: {h}"
        if full_lbl not in hosts:
            hosts.append(full_lbl)
    return hosts


# ============================================================
# VULNERABILITY DETECTION & CVE INVENTORY
# ============================================================
def log_vulnerability(vuln: dict):
    """Insert or update a detected CVE vulnerability record."""
    conn = get_conn()
    try:
        conn.execute("""
            INSERT INTO vulnerabilities (
                client_id, host, cve_id, software, installed_version, fixed_version,
                cvss_score, severity, title, description, remediation, status, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
            ON CONFLICT(client_id, host, cve_id) DO UPDATE SET
                installed_version = excluded.installed_version,
                fixed_version = excluded.fixed_version,
                cvss_score = excluded.cvss_score,
                severity = excluded.severity,
                title = excluded.title,
                description = excluded.description,
                remediation = excluded.remediation,
                updated_at = datetime('now')
        """, (
            vuln.get("client_id", "default"),
            vuln.get("host", "Unknown"),
            vuln.get("cve_id", "CVE-UNKNOWN"),
            vuln.get("software", "Unknown"),
            vuln.get("installed_version", ""),
            vuln.get("fixed_version", ""),
            float(vuln.get("cvss_score", 0.0)),
            vuln.get("severity", "HIGH"),
            vuln.get("title", ""),
            vuln.get("description", ""),
            vuln.get("remediation", ""),
            vuln.get("status", "Vulnerable")
        ))
        conn.commit()
    except Exception as e:
        print(f"[DB] Error logging vulnerability: {e}")
    finally:
        conn.close()


def get_vulnerabilities(client_id=None, host=None, status=None):
    """Query vulnerabilities matching office scope, host, and status."""
    conn = get_conn()
    try:
        query = "SELECT * FROM vulnerabilities WHERE 1=1"
        params = []
        clean_h = None
        if host and not any(t in str(host).lower() for t in ("all", "fleet", "enterprise", "none", "entire")):
            clean_h = str(host).split(":")[-1].strip() if ":" in str(host) else str(host).strip()

        if clean_h:
            query += " AND (UPPER(host) = UPPER(?) OR UPPER(host) LIKE UPPER(?))"
            params.extend([clean_h, f"{clean_h}.%"])
        elif is_office_filter_active(client_id):
            query += " AND UPPER(client_id) = ?"
            params.append(str(client_id).strip().upper())

        if status:
            query += " AND status = ?"
            params.append(status)
        query += " ORDER BY cvss_score DESC, detected_at DESC"
        rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]
    except Exception as e:
        print(f"[DB] Error fetching vulnerabilities: {e}")
        return []
    finally:
        conn.close()


def update_vulnerability_status(vuln_id, new_status):
    """Update status of a vulnerability (e.g. Remediated, Vulnerable, Patch Available)."""
    conn = get_conn()
    try:
        conn.execute("UPDATE vulnerabilities SET status = ?, updated_at = datetime('now') WHERE id = ?", (new_status, vuln_id))
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        conn.close()


# ============================================================
# SECURITY CONFIGURATION ASSESSMENT (SCA)
# ============================================================
def log_sca_result(sca: dict):
    """Insert or update a CIS configuration check result."""
    conn = get_conn()
    try:
        conn.execute("""
            INSERT INTO sca_results (
                client_id, host, check_id, policy_name, category, title,
                severity, status, description, rationale, remediation_cmd, audit_note, scanned_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
            ON CONFLICT(client_id, host, check_id) DO UPDATE SET
                status = excluded.status,
                audit_note = excluded.audit_note,
                scanned_at = datetime('now')
        """, (
            sca.get("client_id", "default"),
            sca.get("host", "Unknown"),
            sca.get("check_id", "CIS-0.0"),
            sca.get("policy_name", "CIS Benchmark"),
            sca.get("category", "General"),
            sca.get("title", ""),
            sca.get("severity", "MEDIUM"),
            sca.get("status", "FAILED"),
            sca.get("description", ""),
            sca.get("rationale", ""),
            sca.get("remediation_cmd", ""),
            sca.get("audit_note", "")
        ))
        conn.commit()
    except Exception as e:
        print(f"[DB] Error logging SCA result: {e}")
    finally:
        conn.close()


def get_sca_results(client_id=None, host=None):
    """Retrieve SCA assessment records matching scope."""
    conn = get_conn()
    try:
        query = "SELECT * FROM sca_results WHERE 1=1"
        params = []
        clean_h = None
        if host and not any(t in str(host).lower() for t in ("all", "fleet", "enterprise", "none", "entire")):
            clean_h = str(host).split(":")[-1].strip() if ":" in str(host) else str(host).strip()

        if clean_h:
            query += " AND (UPPER(host) = UPPER(?) OR UPPER(host) LIKE UPPER(?))"
            params.extend([clean_h, f"{clean_h}.%"])
        elif is_office_filter_active(client_id):
            query += " AND UPPER(client_id) = ?"
            params.append(str(client_id).strip().upper())

        query += " ORDER BY check_id ASC"
        rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]
    except Exception as e:
        print(f"[DB] Error fetching SCA results: {e}")
        return []
    finally:
        conn.close()


init_db()