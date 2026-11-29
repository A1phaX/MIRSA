"""Clients (companies) and what each one is allowed to see.

Owner endpoints  (/companies...)  : onboard companies, issue logins, watch every client's status.
Client endpoints (/client/...)    : a client user sees ONLY their own company's status.
"""
from fastapi import APIRouter, Depends, HTTPException, Query

from .. import security
from ..db import Conn, iso, now, rows
from ..deps import get_db
from ..models import ClientUserCreate, CompanyCreate, CompanyUpdate
from ..services import audit
from ..tenancy import (company_status, company_summary, create_client_user, generate_password, get_company, onboarding_checklist)

router = APIRouter(prefix="/api/v1", tags=["companies"])
owner = Depends(security.require("owner"))
client_only = Depends(security.require_client)


# ---------------- owner: manage clients ----------------
@router.post("/companies", status_code=201)
def create_company(body: CompanyCreate, user: dict = owner, conn: Conn = Depends(get_db, scope="function")):
    if conn.execute("SELECT 1 FROM companies WHERE lower(name) = lower(?)", (body.name,)).fetchone():
        raise HTTPException(409, "A company with that name already exists.")
    cursor = conn.execute("INSERT INTO companies (name, contact, plan, notes, created, created_by) VALUES (?,?,?,?,?,?)",
                          (body.name, body.contact, body.plan, body.notes, now(), user["username"]))
    company_id = cursor.lastrowid
    audit(conn, user["username"], "company.create", body.name)
    login = create_client_user(conn, company_id, body.username, body.password, "", user["username"])
    return {"company": company_summary(conn, get_company(conn, company_id)), "login": login}


@router.get("/companies")
def list_companies(user: dict = owner, conn: Conn = Depends(get_db, scope="function")):
    items = [company_summary(conn, c) for c in rows(conn.execute("SELECT * FROM companies ORDER BY name"))]
    counts = {"total": len(items)}
    for status in ("Onboarding", "Active", "Suspended"):
        counts[status.lower()] = sum(1 for c in items if c["status"] == status)
    counts["needing_attention"] = sum(1 for c in items if c["status_info"]["state"] in ("warn", "crit"))
    return {"counts": counts, "items": items}


@router.get("/companies/{company_id}")
def company_detail(company_id: int, user: dict = owner, conn: Conn = Depends(get_db, scope="function")):
    company = company_summary(conn, get_company(conn, company_id))
    company["user_list"] = rows(conn.execute(
        "SELECT username, display_name, active, created, last_login FROM users WHERE company_id = ? ORDER BY id", (company_id,)))
    company["agents"] = rows(conn.execute("SELECT name, active, created, last_seen FROM agents WHERE company_id = ? ORDER BY id", (company_id,)))
    company["assets"] = rows(conn.execute("SELECT name, type, ip, status, last_seen FROM assets WHERE company_id = ? ORDER BY name", (company_id,)))
    company["recent_alerts"] = rows(conn.execute(
        "SELECT id, ts, title, severity, status, source, target FROM alerts WHERE company_id = ? ORDER BY ts DESC LIMIT 10", (company_id,)))
    return company


@router.patch("/companies/{company_id}")
def update_company(company_id: int, body: CompanyUpdate, user: dict = owner, conn: Conn = Depends(get_db, scope="function")):
    get_company(conn, company_id)
    changes = body.model_dump(exclude_none=True)
    if "name" in changes and conn.execute("SELECT 1 FROM companies WHERE lower(name) = lower(?) AND id != ?", (changes["name"], company_id)).fetchone():
        raise HTTPException(409, "A company with that name already exists.")
    for field, value in changes.items():
        conn.execute("UPDATE companies SET " + field + " = ? WHERE id = ?", (value, company_id))   # field names come from the model, never from the request
    audit(conn, user["username"], "company.update", str(company_id) + " " + ", ".join(k + "=" + str(v) for k, v in changes.items() if k != "notes"))
    return company_summary(conn, get_company(conn, company_id))


@router.post("/companies/{company_id}/users", status_code=201)
def add_client_user(company_id: int, body: ClientUserCreate, user: dict = owner, conn: Conn = Depends(get_db, scope="function")):
    get_company(conn, company_id)
    return create_client_user(conn, company_id, body.username, body.password, body.display_name, user["username"])


@router.post("/users/{username}/reset-password")
def reset_password(username: str, user: dict = owner, conn: Conn = Depends(get_db, scope="function")):
    target = conn.execute("SELECT id, role FROM users WHERE username = ?", (username,)).fetchone()
    if target is None:
        raise HTTPException(404, "User not found.")
    if target["role"] == "owner" and username != user["username"]:
        raise HTTPException(403, "Another owner's password cannot be reset here.")
    password = generate_password()
    conn.execute("UPDATE users SET password_hash = ?, active = 1, token_version = token_version + 1 WHERE id = ?", (security.hash_password(password), target["id"]))
    audit(conn, user["username"], "password.reset", username)
    return {"username": username, "password": password, "note": "Shown once. Give it to the user and ask them to change it."}


@router.post("/companies/{company_id}/agents", status_code=201)
def company_agent(company_id: int, user: dict = owner, conn: Conn = Depends(get_db, scope="function")):
    company = get_company(conn, company_id)
    name = "agent-" + str(company_id) + "-" + str(conn.execute("SELECT COUNT(*) FROM agents WHERE company_id = ?", (company_id,)).fetchone()[0] + 1)
    key, key_hash = security.new_agent_key()
    conn.execute("INSERT INTO agents (name, key_hash, created, company_id) VALUES (?,?,?,?)", (name, key_hash, now(), company_id))
    audit(conn, user["username"], "agent.create", name + " for " + company["name"])
    return {"name": name, "api_key": key, "note": "Copy this key now. It will not be shown again."}


# ---------------- client: only my own company ----------------
@router.get("/client/status")
def client_status(user: dict = client_only, conn: Conn = Depends(get_db, scope="function")):
    company = get_company(conn, user["company_id"])
    return {"company": {"name": company["name"], "status": company["status"], "plan": company["plan"]},
            "status": company_status(conn, company["id"]), "onboarding": onboarding_checklist(conn, company["id"])}


@router.get("/client/assets")
def client_assets(user: dict = client_only, conn: Conn = Depends(get_db, scope="function")):
    return rows(conn.execute("SELECT name, type, ip, status, last_seen FROM assets WHERE company_id = ? ORDER BY name", (user["company_id"],)))


@router.get("/client/alerts")
def client_alerts(status: str | None = None, limit: int = Query(default=30, ge=1, le=100), user: dict = client_only, conn: Conn = Depends(get_db, scope="function")):
    sql, args = "SELECT id, ts, title, severity, status, source, target FROM alerts WHERE company_id = ?", [user["company_id"]]
    if status:
        sql += " AND status = ?"; args.append(status)
    return rows(conn.execute(sql + " ORDER BY ts DESC, id DESC LIMIT ?", args + [limit]))


@router.get("/client/events")
def client_events(limit: int = Query(default=30, ge=1, le=100), user: dict = client_only, conn: Conn = Depends(get_db, scope="function")):
    return rows(conn.execute(
        "SELECT id, ts, title, severity, category, source, target FROM events WHERE company_id = ? ORDER BY ts DESC, id DESC LIMIT ?",
        (user["company_id"], limit)))
