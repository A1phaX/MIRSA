"""Owner onboarding, client isolation, seeding and migration."""
import os
import sqlite3
import subprocess
import sys
import tempfile

from conftest import login, send


def make_owner(client, admin):
    from app import security
    from app.db import now, session
    with session() as conn:
        conn.execute("INSERT OR REPLACE INTO users (username, password_hash, role, created) VALUES (?,?,?,?)",
                     ("boss", security.hash_password("owner-password-1"), "owner", now()))
    return login(client, "boss", "owner-password-1")


def onboard(client, owner, name):
    r = client.post("/api/v1/companies", json={"name": name}, headers=owner)
    assert r.status_code == 201, r.text
    body = r.json()
    cid = body["company"]["id"]
    headers = login(client, body["login"]["username"], body["login"]["password"])
    key = client.post("/api/v1/companies/" + str(cid) + "/agents", headers=owner).json()["api_key"]
    return cid, headers, {"X-API-Key": key}


def test_owner_onboards_company_and_gets_login(client, admin):
    owner = make_owner(client, admin)
    r = client.post("/api/v1/companies", json={"name": "Acme Ltd"}, headers=owner)
    assert r.status_code == 201
    body = r.json()
    assert body["company"]["status"] == "Onboarding" and body["company"]["status_info"]["state"] == "pending"
    assert len(body["login"]["password"]) >= 16 and body["login"]["username"].startswith("acme")
    assert client.post("/api/v1/auth/login", json={"username": body["login"]["username"], "password": body["login"]["password"]}).status_code == 200
    assert client.post("/api/v1/companies", json={"name": "acme ltd"}, headers=owner).status_code == 409   # duplicate name


def test_only_owner_can_manage_companies(client, admin, analyst):
    assert client.get("/api/v1/companies", headers=admin).status_code == 403      # admin is staff, not owner
    assert client.get("/api/v1/companies", headers=analyst).status_code == 403
    assert client.post("/api/v1/companies", json={"name": "X Co"}, headers=admin).status_code == 403
    assert client.get("/api/v1/companies").status_code == 401


def test_client_sees_only_own_company(client, admin):
    owner = make_owner(client, admin)
    a, ha, agent_a = onboard(client, owner, "Alpha Co")
    b, hb, agent_b = onboard(client, owner, "Beta Co")
    client.put("/api/v1/ingest/assets", headers=agent_a, json={"name": "SERVER-01", "ip": "10.1.0.1"})
    client.put("/api/v1/ingest/assets", headers=agent_b, json={"name": "SERVER-01", "ip": "10.2.0.1"})   # same name, other company: allowed
    send(client, agent_a, "Unauthorized Access Attempt", "Critical", target="SERVER-01")
    send(client, agent_b, "System Monitoring Active", "Low", target="SERVER-01")

    sa = client.get("/api/v1/client/status", headers=ha).json()
    sb = client.get("/api/v1/client/status", headers=hb).json()
    assert sa["company"]["name"] == "Alpha Co" and sb["company"]["name"] == "Beta Co"
    assert sa["status"]["critical_alerts"] == 1 and sb["status"]["critical_alerts"] == 0
    assert sa["status"]["score"] < 100 and sb["status"]["score"] == 100 and sb["status"]["headline"] == "All systems at 100%"
    assert [x["ip"] for x in client.get("/api/v1/client/assets", headers=ha).json()] == ["10.1.0.1"]
    assert [x["ip"] for x in client.get("/api/v1/client/assets", headers=hb).json()] == ["10.2.0.1"]
    assert all(e["title"] != "System Monitoring Active" for e in client.get("/api/v1/client/events", headers=ha).json())
    assert len(client.get("/api/v1/client/alerts", headers=hb).json()) == 0


def test_client_cannot_use_staff_or_owner_endpoints(client, admin):
    owner = make_owner(client, admin)
    cid, headers, agent = onboard(client, owner, "Gamma Co")
    send(client, agent, "Failed Login Attempt")
    for path in ("/api/v1/events", "/api/v1/alerts", "/api/v1/assets", "/api/v1/stats/overview", "/api/v1/incidents",
                 "/api/v1/containment", "/api/v1/rules", "/api/v1/users", "/api/v1/companies", "/api/v1/audit", "/api/v1/agents"):
        assert client.get(path, headers=headers).status_code == 403, path
    assert client.post("/api/v1/containment/block-ip", json={"ip": "1.2.3.4"}, headers=headers).status_code == 403
    assert client.post("/api/v1/users", json={"username": "evil", "password": "x" * 12, "role": "admin"}, headers=headers).status_code == 403
    # staff are not clients
    assert client.get("/api/v1/client/status", headers=admin).status_code == 403


def test_rules_do_not_mix_companies(client, admin):
    owner = make_owner(client, admin)
    _, _, a = onboard(client, owner, "Delta Co")
    _, _, b = onboard(client, owner, "Echo Co")
    for _ in range(3):
        send(client, a, "Failed Login Attempt", source="9.9.9.9")
    for _ in range(2):
        send(client, b, "Failed Login Attempt", source="9.9.9.9")
    # 3 + 2 = 5 would trip the brute-force rule if companies were mixed; each company alone is under the threshold
    assert client.get("/api/v1/alerts", headers=owner).json()["total"] == 0


def test_owner_sees_every_company_status(client, admin):
    owner = make_owner(client, admin)
    a, _, agent_a = onboard(client, owner, "Foxtrot Co")
    onboard(client, owner, "Golf Co")
    client.put("/api/v1/ingest/assets", headers=agent_a, json={"name": "WS-1", "status": "Offline"})
    data = client.get("/api/v1/companies", headers=owner).json()
    assert data["counts"]["total"] == 2
    by = {c["name"]: c for c in data["items"]}
    assert by["Golf Co"]["status_info"]["state"] == "pending"
    assert by["Foxtrot Co"]["status_info"]["score"] < 100
    detail = client.get("/api/v1/companies/" + str(a), headers=owner).json()
    assert detail["assets"][0]["name"] == "WS-1" and detail["onboarding"][3]["done"] is True


def test_suspend_blocks_client_and_agent(client, admin):
    owner = make_owner(client, admin)
    cid, headers, agent = onboard(client, owner, "Hotel Co")
    assert client.patch("/api/v1/companies/" + str(cid), json={"status": "Suspended"}, headers=owner).status_code == 200
    assert client.get("/api/v1/client/status", headers=headers).status_code == 403
    assert client.post("/api/v1/ingest/events", headers=agent, json={"title": "x", "severity": "Low", "source": "a", "target": "b"}).status_code == 403
    user = client.get("/api/v1/companies/" + str(cid), headers=owner).json()["user_list"][0]["username"]
    assert client.post("/api/v1/auth/login", json={"username": user, "password": "wrong-password"}).status_code == 401
    client.patch("/api/v1/companies/" + str(cid), json={"status": "Active"}, headers=owner)
    assert client.get("/api/v1/client/status", headers=headers).status_code == 200


def test_add_user_and_reset_password(client, admin):
    owner = make_owner(client, admin)
    cid, headers, _ = onboard(client, owner, "India Co")
    r = client.post("/api/v1/companies/" + str(cid) + "/users", json={"username": "second.user", "password": "chosen-password-9"}, headers=owner)
    assert r.status_code == 201
    h2 = login(client, "second.user", "chosen-password-9")
    assert client.get("/api/v1/client/status", headers=h2).json()["company"]["name"] == "India Co"
    assert client.post("/api/v1/companies/" + str(cid) + "/users", json={"username": "second.user"}, headers=owner).status_code == 409
    new = client.post("/api/v1/users/second.user/reset-password", headers=owner).json()["password"]
    assert client.post("/api/v1/auth/login", json={"username": "second.user", "password": "chosen-password-9"}).status_code == 401
    login(client, "second.user", new)


def test_login_reports_role_and_company(client, admin):
    owner = make_owner(client, admin)
    cid, headers, _ = onboard(client, owner, "Juliet Co")
    me = client.get("/api/v1/auth/me", headers=headers).json()
    assert me["role"] == "client" and me["company"] == "Juliet Co"
    assert client.get("/api/v1/auth/me", headers=owner).json()["role"] == "owner"


def test_seed_creates_owner_and_demo_client_with_hashes_only(tmp_path):
    seed = open(os.path.join(os.path.dirname(__file__), "..", "seed_accounts.json")).read()
    assert "password_hash" in seed and '"password"' not in seed
    db = str(tmp_path / "seed.db")
    code = ("import os; os.environ['MIRSA_DB']=%r; os.environ['MIRSA_SEED']='1'\n"
            "from app.db import init_db; from app.seed import seed_accounts\n"
            "init_db(); seed_accounts(); seed_accounts()\n"
            "import sqlite3; c=sqlite3.connect(%r)\n"
            "print(sorted(r[0]+':'+r[1] for r in c.execute('select username, role from users')))\n"
            "print(c.execute('select count(*) from companies').fetchone()[0])") % (db, db)
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), ".."))
    assert out.returncode == 0, out.stderr
    assert "melvin:owner" in out.stdout and "northwind.admin:client" in out.stdout
    assert out.stdout.strip().endswith("2")   # idempotent: running twice did not duplicate


def test_migrates_a_database_from_before_companies(tmp_path):
    db = str(tmp_path / "old.db")
    c = sqlite3.connect(db)
    c.executescript("""
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('viewer','analyst','admin')), active INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL);
    CREATE TABLE agents (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, key_hash TEXT NOT NULL UNIQUE, active INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL, last_seen TEXT);
    CREATE TABLE events (id INTEGER PRIMARY KEY, ts TEXT NOT NULL, title TEXT NOT NULL, original_title TEXT NOT NULL, severity TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'General', source TEXT NOT NULL, target TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', agent_id INTEGER, blocked INTEGER NOT NULL DEFAULT 0, received TEXT NOT NULL);
    CREATE TABLE incidents (id INTEGER PRIMARY KEY, title TEXT NOT NULL, source TEXT NOT NULL, severity TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Open', assignee TEXT NOT NULL DEFAULT 'Unassigned', created TEXT NOT NULL, resolved_at TEXT, outcome TEXT, notes TEXT, resolved_by TEXT);
    CREATE TABLE alerts (id INTEGER PRIMARY KEY, ts TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Open', source TEXT NOT NULL, target TEXT NOT NULL, rule_id TEXT, rule_name TEXT, category TEXT, incident_id INTEGER, outcome TEXT, resolution_notes TEXT, resolved_at TEXT, resolved_by TEXT);
    CREATE TABLE assets (name TEXT PRIMARY KEY, type TEXT NOT NULL DEFAULT 'Server', ip TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'Online', previous_status TEXT, last_seen TEXT NOT NULL);
    INSERT INTO users (username, password_hash, role, created) VALUES ('old.admin', 'scrypt$aa$bb', 'admin', 'x');
    INSERT INTO assets (name, ip, last_seen) VALUES ('SERVER-01', '10.0.0.1', 'x');
    """)
    c.commit(); c.close()
    code = ("import os; os.environ['MIRSA_DB']=%r\nfrom app.db import init_db, connect\ninit_db(); init_db()\n"
            "c=connect(); print(c.execute('select username, role, company_id from users').fetchall()[0][:]); print(c.execute('select name, company_id from assets').fetchall()[0][:])\n"
            "c.execute(\"insert into users (username,password_hash,role,created) values ('o','h','owner','x')\"); print('owner ok')") % db
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=os.path.join(os.path.dirname(__file__), ".."))
    assert out.returncode == 0, out.stderr
    assert "old.admin" in out.stdout and "SERVER-01" in out.stdout and "owner ok" in out.stdout
