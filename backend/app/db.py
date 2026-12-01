"""Database layer (SQLite).

All SQL lives in this file and in services.py, so moving to PostgreSQL later
means changing these two files, not the API routes.

Timestamps are stored as UTC text like 2026-11-28T10:15:30.123456Z.
That format sorts correctly as plain text, which makes time-window queries simple.
"""
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from .config import DB_PATH


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Conn(sqlite3.Connection):
    """A connection that also remembers live-feed messages to send AFTER it commits,
    so a browser never hears about a change that was rolled back."""
    pending: list

USERS_DDL = """CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('viewer','analyst','admin','owner','client')), active INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL,
    company_id INTEGER NOT NULL DEFAULT 0, display_name TEXT NOT NULL DEFAULT '', last_login TEXT,
    token_version INTEGER NOT NULL DEFAULT 0, totp_secret TEXT, totp_enabled INTEGER NOT NULL DEFAULT 0
);"""

ASSETS_DDL = """CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY, company_id INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL, type TEXT NOT NULL DEFAULT 'Server',
    ip TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'Online', previous_status TEXT, last_seen TEXT NOT NULL,
    UNIQUE (company_id, name)
);"""

SCHEMA = """
-- A company is a client of the platform. company_id 0 means "the platform's own data".
CREATE TABLE IF NOT EXISTS companies (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, status TEXT NOT NULL DEFAULT 'Onboarding'
        CHECK (status IN ('Onboarding','Active','Suspended')),
    contact TEXT NOT NULL DEFAULT '', plan TEXT NOT NULL DEFAULT 'Standard', notes TEXT NOT NULL DEFAULT '',
    created TEXT NOT NULL, created_by TEXT
);
-- Roles: owner (everything, including clients), admin/analyst/viewer (platform staff),
-- client (a person at a client company: sees only that company's own status).
{USERS_DDL}
CREATE TABLE IF NOT EXISTS agents (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, key_hash TEXT NOT NULL UNIQUE,
    active INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL, last_seen TEXT, company_id INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, title TEXT NOT NULL, original_title TEXT NOT NULL,
    severity TEXT NOT NULL, category TEXT NOT NULL DEFAULT 'General',
    source TEXT NOT NULL, target TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
    agent_id INTEGER REFERENCES agents(id), blocked INTEGER NOT NULL DEFAULT 0, received TEXT NOT NULL,
    company_id INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ix_events_title_ts ON events(original_title, ts);
CREATE TABLE IF NOT EXISTS rules (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, event_title TEXT NOT NULL, threshold INTEGER NOT NULL,
    window_sec INTEGER NOT NULL, group_by TEXT NOT NULL CHECK (group_by IN ('source','target','none')),
    severity TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, builtin INTEGER NOT NULL DEFAULT 0,
    triggered INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY, title TEXT NOT NULL, source TEXT NOT NULL, severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Open', assignee TEXT NOT NULL DEFAULT 'Unassigned',
    created TEXT NOT NULL, resolved_at TEXT, outcome TEXT, notes TEXT, resolved_by TEXT, company_id INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Open', source TEXT NOT NULL, target TEXT NOT NULL,
    rule_id TEXT, rule_name TEXT, category TEXT, incident_id INTEGER REFERENCES incidents(id),
    outcome TEXT, resolution_notes TEXT, resolved_at TEXT, resolved_by TEXT, company_id INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_alerts_status ON alerts(status);
CREATE TABLE IF NOT EXISTS alert_events (
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    event_id INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE, PRIMARY KEY (alert_id, event_id)
);
CREATE TABLE IF NOT EXISTS timeline (
    id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    ts TEXT NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL, actor TEXT
);
CREATE TABLE IF NOT EXISTS playbook_steps (
    id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    kind TEXT NOT NULL, value TEXT NOT NULL, label TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0,
    done_at TEXT, done_by TEXT, UNIQUE (incident_id, kind, value)
);
CREATE TABLE IF NOT EXISTS containment (
    id INTEGER PRIMARY KEY, type TEXT NOT NULL CHECK (type IN ('block-ip','isolate-host','disable-account')),
    key TEXT NOT NULL, ts TEXT NOT NULL, incident_id INTEGER, actor TEXT, UNIQUE (type, key)
);
{ASSETS_DDL}

-- Where alerts are delivered. company_id 0 = MIRSA staff channels (receive alerts from every company).
CREATE TABLE IF NOT EXISTS channels (
    id INTEGER PRIMARY KEY, company_id INTEGER NOT NULL DEFAULT 0,
    kind TEXT NOT NULL CHECK (kind IN ('email','webhook','telegram','whatsapp')),
    target TEXT NOT NULL, secret TEXT NOT NULL DEFAULT '', label TEXT NOT NULL DEFAULT '',
    min_severity TEXT NOT NULL DEFAULT 'High', quiet_start INTEGER, quiet_end INTEGER, tz_offset_min INTEGER NOT NULL DEFAULT 0,
    lang TEXT NOT NULL DEFAULT 'en', weekly_report INTEGER NOT NULL DEFAULT 1, active INTEGER NOT NULL DEFAULT 1,
    created TEXT NOT NULL, last_status TEXT, last_attempt TEXT
);
CREATE TABLE IF NOT EXISTS report_links (
    id INTEGER PRIMARY KEY, company_id INTEGER NOT NULL, token_hash TEXT NOT NULL UNIQUE, created TEXT NOT NULL, created_by TEXT
);
CREATE TABLE IF NOT EXISTS leads (
    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, name TEXT NOT NULL, email TEXT NOT NULL, company TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'New'
);
CREATE TABLE IF NOT EXISTS enforcement (
    id INTEGER PRIMARY KEY, agent_id INTEGER NOT NULL, type TEXT NOT NULL, key TEXT NOT NULL, state TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '', ts TEXT NOT NULL, UNIQUE (agent_id, type, key)
);
CREATE TABLE IF NOT EXISTS drills (
    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, company_id INTEGER NOT NULL, report TEXT NOT NULL, created_by TEXT
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT ''
);
"""

SCHEMA = SCHEMA.replace("{USERS_DDL}", USERS_DDL).replace("{ASSETS_DDL}", ASSETS_DDL)

DEFAULT_RULES = [
    ("r-brute", "Possible brute force", "Failed Login Attempt", 5, 60, "source", "High"),
    ("r-exfil", "Possible data exfiltration", "Suspicious Network Connection", 2, 60, "source", "High"),
    ("r-unauth", "Repeated unauthorized access", "Unauthorized Access Attempt", 4, 60, "none", "Critical"),
    ("r-webatk", "Web attack in progress", "Web Attack Attempt", 3, 120, "source", "High"),
    ("r-probe", "Probing for hidden pages", "Web Probing", 4, 300, "source", "Medium"),
    ("r-scan", "Scanner tool detected", "Web Scan Detected", 1, 300, "source", "Medium"),
    ("r-takeover", "Possible account takeover", "Privilege Escalation", 1, 600, "none", "Critical"),
]


def connect() -> Conn:
    # check_same_thread=False: FastAPI may open the connection in one worker thread and run the
    # endpoint in another. That is safe here because each connection serves exactly one request.
    conn = sqlite3.connect(DB_PATH, timeout=15, factory=Conn, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.pending = []
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def session():
    """Use in scripts: `with session() as conn:` commits on success, rolls back on error."""
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


INDEXES = """
CREATE INDEX IF NOT EXISTS ix_events_company ON events(company_id, ts);
CREATE INDEX IF NOT EXISTS ix_alerts_company ON alerts(company_id, status);
CREATE INDEX IF NOT EXISTS ix_users_company ON users(company_id);
"""


def migrate(conn):
    """Upgrade a database created by an older version (before companies existed). Safe to run every start."""
    def columns(table):
        return [r["name"] for r in conn.execute("PRAGMA table_info(" + table + ")")]

    users_sql = conn.execute("SELECT sql FROM sqlite_master WHERE name = 'users'").fetchone()["sql"]
    if "'owner'" not in users_sql:
        conn.execute("ALTER TABLE users RENAME TO users_old")
        conn.executescript(USERS_DDL.replace("IF NOT EXISTS ", ""))
        conn.execute("INSERT INTO users (id, username, password_hash, role, active, created) SELECT id, username, password_hash, role, active, created FROM users_old")
        conn.execute("DROP TABLE users_old")
    for col, ddl in (("token_version", "INTEGER NOT NULL DEFAULT 0"), ("totp_secret", "TEXT"), ("totp_enabled", "INTEGER NOT NULL DEFAULT 0")):
        if col not in columns("users"):
            conn.execute("ALTER TABLE users ADD COLUMN " + col + " " + ddl)
    for table in ("agents", "events", "alerts", "incidents"):
        if "company_id" not in columns(table):
            conn.execute("ALTER TABLE " + table + " ADD COLUMN company_id INTEGER NOT NULL DEFAULT 0")
    if "id" not in columns("assets"):
        conn.execute("ALTER TABLE assets RENAME TO assets_old")
        conn.executescript(ASSETS_DDL.replace("IF NOT EXISTS ", ""))
        conn.execute("INSERT INTO assets (name, type, ip, status, previous_status, last_seen) SELECT name, type, ip, status, previous_status, last_seen FROM assets_old")
        conn.execute("DROP TABLE assets_old")


def init_db():
    with session() as conn:
        conn.executescript(SCHEMA)
        migrate(conn)
        conn.executescript(INDEXES)
        for rule in DEFAULT_RULES:
            conn.execute(
                "INSERT OR IGNORE INTO rules (id, name, event_title, threshold, window_sec, group_by, severity, builtin) VALUES (?,?,?,?,?,?,?,1)",
                rule)


def rows(cursor) -> list:
    return [dict(r) for r in cursor.fetchall()]
