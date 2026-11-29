"""How data gets IN: monitoring agents send events and assets with an API key.
Admins create and revoke those keys."""
from fastapi import APIRouter, Depends, HTTPException

from .. import security
from ..db import Conn, now, rows
from ..deps import get_db
from ..models import AgentCreate, AssetIn, EventBatch, EventIn
from ..services import audit, ingest_event

router = APIRouter(prefix="/api/v1", tags=["ingest"])


@router.post("/ingest/events", status_code=201)
def ingest_one(body: EventIn, agent: dict = Depends(security.agent_from_key), conn: Conn = Depends(get_db, scope="function")):
    event = ingest_event(conn, body.model_dump(), agent["id"], agent["company_id"])
    return {"accepted": 1, "event": event}


@router.post("/ingest/batch", status_code=201)
def ingest_batch(body: EventBatch, agent: dict = Depends(security.agent_from_key), conn: Conn = Depends(get_db, scope="function")):
    results = [ingest_event(conn, e.model_dump(), agent["id"], agent["company_id"]) for e in body.events]
    return {"accepted": len(results), "alerts_raised": sum(len(r["alerts"]) for r in results)}


@router.put("/ingest/assets")
def report_asset(body: AssetIn, agent: dict = Depends(security.agent_from_key), conn: Conn = Depends(get_db, scope="function")):
    """An agent reports that a machine exists and its health. An isolated host stays isolated."""
    company = agent["company_id"]
    existing = conn.execute("SELECT status FROM assets WHERE company_id = ? AND name = ?", (company, body.name)).fetchone()
    status = "Isolated" if existing and existing["status"] == "Isolated" else body.status
    conn.execute(
        "INSERT INTO assets (company_id, name, type, ip, status, last_seen) VALUES (?,?,?,?,?,?) "
        "ON CONFLICT(company_id, name) DO UPDATE SET type=excluded.type, ip=excluded.ip, status=?, last_seen=excluded.last_seen",
        (company, body.name, body.type, body.ip, status, now(), status))
    return {"ok": True}


# ----- agent keys (admin) -----
@router.post("/agents", status_code=201)
def create_agent(body: AgentCreate, user: dict = Depends(security.require("admin")), conn: Conn = Depends(get_db, scope="function")):
    if conn.execute("SELECT 1 FROM agents WHERE name = ?", (body.name,)).fetchone():
        raise HTTPException(409, "An agent with that name already exists.")
    if body.company_id and not conn.execute("SELECT 1 FROM companies WHERE id = ?", (body.company_id,)).fetchone():
        raise HTTPException(404, "Company not found.")
    key, key_hash = security.new_agent_key()
    conn.execute("INSERT INTO agents (name, key_hash, created, company_id) VALUES (?,?,?,?)", (body.name, key_hash, now(), body.company_id))
    audit(conn, user["username"], "agent.create", body.name + (" for company " + str(body.company_id) if body.company_id else ""))
    # The key is shown ONCE. Only its hash is stored, so it cannot be recovered later.
    return {"name": body.name, "api_key": key, "note": "Copy this key now. It will not be shown again."}


@router.get("/agents")
def list_agents(user: dict = Depends(security.require("admin")), conn: Conn = Depends(get_db, scope="function")):
    return rows(conn.execute("SELECT id, name, active, created, last_seen, company_id FROM agents ORDER BY id"))


@router.delete("/agents/{name}")
def revoke_agent(name: str, user: dict = Depends(security.require("admin")), conn: Conn = Depends(get_db, scope="function")):
    cursor = conn.execute("UPDATE agents SET active = 0 WHERE name = ?", (name,))
    if cursor.rowcount == 0:
        raise HTTPException(404, "Agent not found.")
    audit(conn, user["username"], "agent.revoke", name)
    return {"ok": True}
