"""Creates the owner account and a demo client on start-up (only what is missing).

Passwords are NOT in the code. seed_accounts.json holds scrypt hashes only, so nobody can read a
password from it. Set MIRSA_SEED=0 to skip this, or delete seed_accounts.json after the first start.
"""
import json
import os
from datetime import datetime, timedelta, timezone

from .config import BASE_DIR
from .db import iso, now, session

SEED_FILE = BASE_DIR / "seed_accounts.json"


def seed_accounts():
    if os.environ.get("MIRSA_SEED", "1") == "0" or not SEED_FILE.is_file():
        return
    data = json.loads(SEED_FILE.read_text())
    with session() as conn:
        owner = data.get("owner")
        existing = conn.execute("SELECT password_hash FROM users WHERE username = ? AND role = 'owner'", (owner["username"],)).fetchone() if owner else None
        if existing and existing["password_hash"] != owner["password_hash"]:
            # the seed file is the owner's source of truth: changing the hash there changes the password
            conn.execute("UPDATE users SET password_hash = ? WHERE username = ?", (owner["password_hash"], owner["username"]))
            print("Owner password updated from seed file")
        if owner and not conn.execute("SELECT 1 FROM users WHERE username = ?", (owner["username"],)).fetchone():
            conn.execute("INSERT INTO users (username, password_hash, role, created, display_name) VALUES (?,?,?,?,?)",
                         (owner["username"], owner["password_hash"], "owner", now(), owner.get("display_name", "")))
            print("Owner account created: " + owner["username"])

        demo = data.get("demo_client")
        if demo and not conn.execute("SELECT 1 FROM companies WHERE name = ?", (demo["company"],)).fetchone():
            cursor = conn.execute("INSERT INTO companies (name, status, contact, plan, notes, created, created_by) VALUES (?,?,?,?,?,?,?)",
                                  (demo["company"], "Active", "it@northwind.example", "Professional", "Demo client with SAMPLE data so the console is not empty.", now(), "seed"))
            company_id = cursor.lastrowid
            conn.execute("INSERT INTO users (username, password_hash, role, created, company_id, display_name) VALUES (?,?,?,?,?,?)",
                         (demo["username"], demo["password_hash"], "client", now(), company_id, demo.get("display_name", "")))
            _demo_data(conn, company_id)
            # A second company that has not connected yet, to show the onboarding state
            conn.execute("INSERT INTO companies (name, status, contact, plan, notes, created, created_by) VALUES (?,?,?,?,?,?,?)",
                         ("Harbor Clinic Group (demo, onboarding)", "Onboarding", "ops@harbor.example", "Standard", "Sample company waiting for its first agent.", now(), "seed"))
            print("Demo client created: " + demo["username"])


def _demo_data(conn, company_id: int):
    """Clearly fictional sample data for the demo client."""
    seen = iso(datetime.now(timezone.utc) - timedelta(minutes=2))
    conn.execute("INSERT INTO agents (name, key_hash, created, last_seen, company_id) VALUES (?,?,?,?,?)",
                 ("demo-agent-northwind", "demo-not-a-real-key-" + str(company_id), now(), seen, company_id))
    assets = [("NW-SRV-01", "Server", "10.20.0.11", "Online"), ("NW-SRV-02", "Server", "10.20.0.12", "Online"),
              ("NW-DB-01", "Database", "10.20.0.21", "Online"), ("NW-FW-01", "Firewall", "10.20.0.1", "Online"),
              ("NW-WS-14", "Workstation", "10.20.1.14", "Degraded"), ("NW-WS-22", "Workstation", "10.20.1.22", "Online")]
    for name, kind, ip, status in assets:
        conn.execute("INSERT INTO assets (company_id, name, type, ip, status, last_seen) VALUES (?,?,?,?,?,?)", (company_id, name, kind, ip, status, seen))
    for minutes, title, sev, src, tgt in [(35, "Failed Login Attempt", "Medium", "198.51.100.14", "jsmith"), (22, "Firewall Activity", "Medium", "203.0.113.50", "NW-FW-01"),
                                           (9, "Suspicious Network Connection", "High", "203.0.113.77", "NW-SRV-02")]:
        ts = iso(datetime.now(timezone.utc) - timedelta(minutes=minutes))
        conn.execute("INSERT INTO events (ts, title, original_title, severity, category, source, target, description, blocked, received, company_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                     (ts, title, title, sev, "Sample", src, tgt, "Sample data", 0, ts, company_id))
    conn.execute("INSERT INTO alerts (ts, title, severity, status, source, target, category, company_id) VALUES (?,?,?,?,?,?,?,?)",
                 (iso(datetime.now(timezone.utc) - timedelta(minutes=9)), "Suspicious Network Connection", "High", "Open", "203.0.113.77", "NW-SRV-02", "Sample", company_id))
