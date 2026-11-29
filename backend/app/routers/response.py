"""Responding to threats: cases, playbook steps, containment controls and detection rules."""
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse

from .. import security
from ..db import Conn, rows
from ..deps import get_db
from ..models import BlockIn, IncidentCreate, IncidentUpdate, NoteIn, RuleIn, RuleToggle
from ..services import (CONTROL_TYPES, add_timeline, apply_control, audit, create_incident, find_asset, get_incident,
                        incident_report, is_ipv4, publish, remove_control, run_step, update_incident)

router = APIRouter(prefix="/api/v1", tags=["response"])
viewer = Depends(security.require("viewer"))
analyst = Depends(security.require("analyst"))
admin = Depends(security.require("admin"))


# ---------------- incidents ----------------
@router.get("/incidents")
def list_incidents(status: str | None = None, user: dict = viewer, conn: Conn = Depends(get_db, scope="function")):
    sql, args = "SELECT i.*, (SELECT COUNT(*) FROM alerts a WHERE a.incident_id = i.id) AS alert_count FROM incidents i", []
    if status:
        sql += " WHERE i.status = ?"; args.append(status)
    return rows(conn.execute(sql + " ORDER BY i.id DESC", args))


@router.post("/incidents", status_code=201)
def open_incident(body: IncidentCreate, user: dict = analyst, conn: Conn = Depends(get_db, scope="function")):
    return create_incident(conn, body.alert_id, body.title, user["username"])


@router.get("/incidents/{incident_id}")
def incident_detail(incident_id: int, user: dict = viewer, conn: Conn = Depends(get_db, scope="function")):
    return get_incident(conn, incident_id)


@router.patch("/incidents/{incident_id}")
def patch_incident(incident_id: int, body: IncidentUpdate, user: dict = analyst, conn: Conn = Depends(get_db, scope="function")):
    return update_incident(conn, incident_id, body, user["username"])


@router.post("/incidents/{incident_id}/notes", status_code=201)
def add_note(incident_id: int, body: NoteIn, user: dict = analyst, conn: Conn = Depends(get_db, scope="function")):
    get_incident(conn, incident_id)
    add_timeline(conn, incident_id, "note", "Note: " + body.text, user["username"])
    publish(conn, "incident.updated", {"id": incident_id})
    return get_incident(conn, incident_id)


@router.post("/incidents/{incident_id}/steps/{step_id}/apply")
def apply_step(incident_id: int, step_id: int, user: dict = analyst, conn: Conn = Depends(get_db, scope="function")):
    # Manual steps need an analyst; containment steps need an admin (checked inside run_step)
    return run_step(conn, incident_id, step_id, user)


@router.post("/incidents/{incident_id}/steps/{step_id}/undo")
def undo_step(incident_id: int, step_id: int, user: dict = analyst, conn: Conn = Depends(get_db, scope="function")):
    return run_step(conn, incident_id, step_id, user, undo=True)


@router.get("/incidents/{incident_id}/report", response_class=PlainTextResponse)
def report(incident_id: int, user: dict = viewer, conn: Conn = Depends(get_db, scope="function")):
    return incident_report(conn, incident_id)


# ---------------- containment ----------------
@router.get("/containment")
def list_containment(user: dict = viewer, conn: Conn = Depends(get_db, scope="function")):
    out = {"block-ip": [], "isolate-host": [], "disable-account": []}
    for r in rows(conn.execute("SELECT type, key, ts, incident_id, actor FROM containment ORDER BY id DESC")):
        out[r["type"]].append(r)
    return out


@router.post("/containment/block-ip", status_code=201)
def block_ip(body: BlockIn, user: dict = admin, conn: Conn = Depends(get_db, scope="function")):
    if not is_ipv4(body.ip):
        raise HTTPException(422, "Enter a valid IPv4 address.")
    if find_asset(conn, body.ip):
        raise HTTPException(409, "That is one of your own assets. Isolate it from a case instead.")
    apply_control(conn, "block-ip", body.ip, None, user["username"])
    return {"ok": True}


@router.delete("/containment/{kind}/{key}")
def undo_control(kind: str, key: str, user: dict = admin, conn: Conn = Depends(get_db, scope="function")):
    if kind not in CONTROL_TYPES:
        raise HTTPException(404, "Unknown control type.")
    remove_control(conn, kind, key, user["username"])
    return {"ok": True}


# ---------------- detection rules ----------------
@router.get("/rules")
def list_rules(user: dict = viewer, conn: Conn = Depends(get_db, scope="function")):
    items = rows(conn.execute("SELECT * FROM rules ORDER BY builtin DESC, name"))
    for r in items:
        r["enabled"], r["builtin"] = bool(r["enabled"]), bool(r["builtin"])
    return items


@router.post("/rules", status_code=201)
def create_rule(body: RuleIn, user: dict = admin, conn: Conn = Depends(get_db, scope="function")):
    import secrets
    rule_id = "r-" + secrets.token_hex(4)
    conn.execute("INSERT INTO rules (id, name, event_title, threshold, window_sec, group_by, severity, enabled) VALUES (?,?,?,?,?,?,?,?)",
                 (rule_id, body.name, body.event_title, body.threshold, body.window_sec, body.group_by, body.severity, int(body.enabled)))
    audit(conn, user["username"], "rule.create", body.name)
    publish(conn, "rule.changed", {"id": rule_id})
    return {"id": rule_id}


@router.patch("/rules/{rule_id}")
def toggle_rule(rule_id: str, body: RuleToggle, user: dict = admin, conn: Conn = Depends(get_db, scope="function")):
    cursor = conn.execute("UPDATE rules SET enabled = ? WHERE id = ?", (int(body.enabled), rule_id))
    if cursor.rowcount == 0:
        raise HTTPException(404, "Rule not found.")
    audit(conn, user["username"], "rule.toggle", rule_id + " enabled=" + str(body.enabled))
    publish(conn, "rule.changed", {"id": rule_id})
    return {"ok": True}


@router.delete("/rules/{rule_id}")
def delete_rule(rule_id: str, user: dict = admin, conn: Conn = Depends(get_db, scope="function")):
    rule = conn.execute("SELECT builtin FROM rules WHERE id = ?", (rule_id,)).fetchone()
    if rule is None:
        raise HTTPException(404, "Rule not found.")
    if rule["builtin"]:
        raise HTTPException(409, "Built-in rules can be disabled but not deleted.")
    conn.execute("DELETE FROM rules WHERE id = ?", (rule_id,))
    audit(conn, user["username"], "rule.delete", rule_id)
    publish(conn, "rule.changed", {"id": rule_id})
    return {"ok": True}
