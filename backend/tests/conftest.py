import os
import tempfile

# Settings must be set BEFORE the app is imported
_dir = tempfile.mkdtemp()
os.environ["MIRSA_DB"] = os.path.join(_dir, "test.db")
os.environ["MIRSA_SECRET"] = "test-secret-key-that-is-long-enough-for-hs256-signing"
os.environ["MIRSA_ADMIN_PASSWORD"] = "admin-password-123"
os.environ["MIRSA_SEED"] = "0"   # the owner/demo seed has its own test
os.environ["MIRSA_NOTIFY_SYNC"] = "1"
os.environ["MIRSA_ALLOW_PRIVATE_WEBHOOKS"] = "1"
os.environ["MIRSA_JOBS"] = "0"

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app import security


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def clean_state(client):
    """Each test starts with empty data (users and built-in rules are kept)."""
    from app.db import session
    with session() as conn:
        for table in ("alert_events", "timeline", "playbook_steps", "containment", "alerts", "incidents", "events", "assets", "audit_log", "channels", "report_links", "leads", "enforcement", "settings", "drills"):
            conn.execute("DELETE FROM " + table)
        conn.execute("UPDATE rules SET triggered = 0, enabled = 1")
        conn.execute("DELETE FROM rules WHERE builtin = 0")
        conn.execute("DELETE FROM users WHERE username NOT IN ('admin')")
        conn.execute("DELETE FROM companies")
        conn.execute("DELETE FROM agents")
    security._failures.clear()


def login(client, username="admin", password="admin-password-123"):
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


@pytest.fixture
def admin(client):
    return login(client)


@pytest.fixture
def analyst(client, admin):
    client.post("/api/v1/users", json={"username": "ana", "password": "analyst-password-1", "role": "analyst"}, headers=admin)
    return login(client, "ana", "analyst-password-1")


@pytest.fixture
def viewer(client, admin):
    client.post("/api/v1/users", json={"username": "vic", "password": "viewer-password-1", "role": "viewer"}, headers=admin)
    return login(client, "vic", "viewer-password-1")


@pytest.fixture
def agent(client, admin):
    r = client.post("/api/v1/agents", json={"name": "test-agent"}, headers=admin)
    return {"X-API-Key": r.json()["api_key"]}


def send(client, agent, title, severity="Medium", source="203.0.113.9", target="admin", category="Authentication"):
    r = client.post("/api/v1/ingest/events", headers=agent,
                    json={"title": title, "severity": severity, "source": source, "target": target, "category": category})
    assert r.status_code == 201, r.text
    return r.json()["event"]
