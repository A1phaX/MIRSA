"""The attack lab: Acme Lab writes logs, the agent turns them into events, MIRSA raises alerts and scores the drill."""
import importlib
import os
import sys
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import login
from test_companies import make_owner, onboard

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend" / "agent"))
sys.path.insert(0, str(ROOT / "lab" / "redteam"))
LOGS = tempfile.mkdtemp()
os.environ["ACME_LOGS"] = LOGS
sys.path.insert(0, str(ROOT / "lab" / "acme"))
acme = importlib.import_module("app") if False else None


@pytest.fixture(scope="module")
def acme_client():
    import importlib.util
    spec = importlib.util.spec_from_file_location("acme_app", ROOT / "lab" / "acme" / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return TestClient(mod.app), mod


def shipped(lines_from, client, agent_headers):
    import mirsa_agent
    n = 0
    for name in ("access.log", "auth.log"):
        for line in Path(LOGS, name).read_text().splitlines():
            ev = mirsa_agent.parse_line(line)
            if ev:
                r = client.post("/api/v1/ingest/events", headers=agent_headers, json=ev)
                assert r.status_code == 201, r.text
                n += 1
    return n


def test_attacks_become_alerts_and_a_scorecard(client, admin, acme_client):
    acme, mod = acme_client
    owner = make_owner(client, admin)
    cid, _, agent = onboard(client, owner, "Acme Lab")
    src = {"X-Lab-Source": "203.0.113.50"}
    for pw in ["a", "b", "c", "d", "e", "f"]:
        acme.post("/login", data={"username": "admin", "password": pw}, headers=src)
    for q in ["' OR 1=1--", "<script>x</script>", "../../etc/passwd"]:
        acme.get("/search", params={"q": q}, headers=src)
    for p in ["/.env", "/wp-admin", "/.git/config", "/backup.zip"]:
        acme.get(p, headers=src)
    acme.get("/", headers={**src, "User-Agent": "sqlmap/1.7"})
    r = acme.post("/login", data={"username": "maria", "password": "maria123"}, headers=src)
    assert r.status_code == 200
    acme.post("/admin/role", data={"username": "maria", "role": "admin"}, headers={**src, "X-Session": r.json()["token"]})
    assert shipped(None, client, agent) > 10
    titles = {a["title"] for a in client.get("/api/v1/alerts", headers=admin).json()["items"]} if "items" in client.get("/api/v1/alerts", headers=admin).json() else set()
    assert {"Possible brute force", "Web attack in progress", "Probing for hidden pages", "Scanner tool detected", "Possible account takeover"} <= titles
    report = {"company_id": cid, "target": "http://127.0.0.1:9100", "run_at": "2000-01-01T00:00:00+00:00",
              "scenarios": [{"scenario": "password-guessing", "source": "203.0.113.50", "started": "2000-01-01T00:00:00+00:00", "finished": "2000-01-01T00:00:10+00:00", "requests": 8, "ended_blocked": False},
                            {"scenario": "slow-scan", "source": "198.51.100.77", "started": "2000-01-01T00:00:00+00:00", "finished": "2000-01-01T00:00:10+00:00", "requests": 5, "ended_blocked": False}]}
    # old timestamps: the window is far in the past, so compare by moving "started" to now-ish instead
    from datetime import datetime, timezone, timedelta
    start = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat()
    end = datetime.now(timezone.utc).isoformat()
    for s in report["scenarios"]:
        s["started"], s["finished"] = start, end
    report["run_at"] = start
    saved = client.post("/api/v1/drills", json=report, headers=admin)
    assert saved.status_code == 201, saved.text
    score = client.get("/api/v1/drills/" + str(saved.json()["id"]), headers=admin).json()
    by = {s["scenario"]: s for s in score["scenarios"]}
    assert by["password-guessing"]["status"] == "caught"
    assert by["slow-scan"]["status"] == "missed"
    assert score["launched"] == 2 and score["caught"] == 1 and score["score"] == 50
    text = client.get("/api/v1/drills/" + str(saved.json()["id"]) + "/report.txt", headers=admin).text
    assert "Password guessing: CAUGHT" in text and "MISSED" in text


def test_blocklist_stops_the_attacker(acme_client):
    acme, mod = acme_client
    h = {"X-Lab-Source": "203.0.113.99"}
    assert acme.get("/", headers=h).status_code == 200
    Path(LOGS, "blocklist.txt").write_text("203.0.113.99\n")
    r = acme.get("/", headers=h)
    assert r.status_code == 403 and "Blocked by MIRSA" in r.text
    assert acme.get("/", headers={"X-Lab-Source": "198.51.100.1"}).status_code == 200


def test_attacker_refuses_other_targets():
    import attack
    for url in ("http://example.com", "http://10.0.0.5:9100", "https://acme.com"):
        with pytest.raises(SystemExit):
            attack.check_target(url)
    assert attack.check_target("http://127.0.0.1:9100/") == "http://127.0.0.1:9100"
