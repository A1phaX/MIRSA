"""Backend support for the live dashboard: company-scoped stats and an upper time bound on events."""
from datetime import datetime, timedelta, timezone

from conftest import send


def _set_company(ids, company_id):
    from app.db import session
    with session() as conn:
        for i in ids:
            conn.execute("UPDATE events SET company_id = ? WHERE id = ?", (company_id, i))


def test_overview_can_be_scoped_to_a_company(client, admin, agent):
    a = send(client, agent, "alpha one")
    b = send(client, agent, "beta one", source="203.0.113.10")
    _set_company([b["id"]], 7)
    everything = client.get("/api/v1/stats/overview", headers=admin).json()
    mine = client.get("/api/v1/stats/overview?company_id=7", headers=admin).json()
    none = client.get("/api/v1/stats/overview?company_id=99", headers=admin).json()
    assert everything["events_total"] == 2
    assert mine["events_total"] == 1
    assert sum(h["count"] for h in mine["events_hourly"]) == 1
    assert none["events_total"] == 0 and none["events_by_severity"] == {}
    assert len(mine["events_hourly"]) == 24


def test_events_until_excludes_newer(client, admin, agent):
    send(client, agent, "now")
    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    assert client.get("/api/v1/events", params={"until": future}, headers=admin).json()["total"] == 1
    assert client.get("/api/v1/events", params={"until": past}, headers=admin).json()["total"] == 0
