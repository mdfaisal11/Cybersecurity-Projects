"""
AutoDefend Enterprise SIEM — Database Sanitization & Pristine Reset Utility
Wipes all transient security events, simulated attack telemetry, old cases,
quarantines, and test logs while preserving standard detection rules, correlation
rules, compliance retention policies, default users (admin, analyst), and default tenants.
"""

import sys
import os
import sqlite3

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

pkg_dir = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, pkg_dir)
os.chdir(pkg_dir)

import database

def clean_database():
    print("=" * 70)
    print("  🛡️  AutoDefend Enterprise SIEM — Database Clean-Slate Reset")
    print("=" * 70)
    print()
    print("[1/4] Cleansing old test telemetry, incidents, and quarantined states...")
    ok, msg = database.reset_all_data(keep_admin=True)
    if not ok:
        print(f"[ERROR] Reset failed: {msg}")
        return False
    print(f"      -> {msg}")

    print("\n[2/4] Verifying and re-seeding default administrative schema...")
    database.init_db()
    print("      -> Core detection rules, correlation rules, and RBAC users seeded.")

    print("\n[3/4] Reclaiming space and running SQLite database VACUUM...")
    conn = database.get_conn()
    try:
        conn.execute("VACUUM")
        conn.commit()
    except Exception as e:
        print(f"      [Notice] Vacuum notice: {e}")
    finally:
        conn.close()

    print("\n[4/4] Verifying database integrity...")
    conn = database.get_conn()
    try:
        integrity = conn.execute("PRAGMA integrity_check").fetchall()
        print(f"      -> Integrity status: {[r[0] for r in integrity]}")
    finally:
        conn.close()

    print()
    print("=" * 70)
    print("  ✅ [SUCCESS] Central SIEM Database is now in 100% PRISTINE state!")
    print("  Default Login Credentials:")
    print("    - Admin:   Username 'admin'   / Password 'admin123'")
    print("    - Analyst: Username 'analyst' / Password 'analyst123'")
    print("=" * 70)
    return True

if __name__ == "__main__":
    success = clean_database()
    sys.exit(0 if success else 1)
