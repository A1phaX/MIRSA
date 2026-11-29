"""The product's logic: ingesting events, detection rules, alerts, cases, response playbooks
and containment. Routers call these functions; the functions talk to the database.

Everything that changes something calls audit(...) so there is a record of who did what.
"""
import ipaddress
import re
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException

from . import config
from .db import Conn, iso, now, rows

SEVERITIES = ["Critical", "High", "Medium", "Low"]
CONTROL_TYPES = ("block-ip", "isolate-host", "disable-account")


# ======================================================================
# helpers
# ======================================================================
def audit(conn: Conn, actor: str, action: str, detail: str = ""):
    conn.execute("INSERT INTO audit_log (ts, actor, action, detail) VALUES (?,?,?,?)", (now(), actor, action, detail[:500]))


def publish(conn: Conn, kind: str, data: dict):
    conn.pending.append({"type": kind, "data": data})


def is_ipv4(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
    except ValueError:
        return False


def find_asset(conn: Conn, value: str, company_id: int | None = 0):
    """Look an asset up by name or IP. By default only the platform's own assets (company 0);
    pass company_id=None to search every company."""
    if company_id is None:
        return conn.execute("SELECT * FROM assets WHERE name = ? OR ip = ? ORDER BY company_id", (value, value)).fetchone()
    return conn.execute("SELECT * FROM assets WHERE company_id = ? AND (name = ? OR ip = ?)", (company_id, value, value)).fetchone()


def is_account(conn: Conn, value: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9._-]{1,64}", value)) and not is_ipv4(value) and find_asset(conn, value) is None


def highest(severities: list[str]) -> str:
    return next((s for s in SEVERITIES if s in severities), "Low")


# ======================================================================
# containment (the simulated-or-real controls an admin approves)
# ======================================================================
def control_active(conn: Conn, kind: str, key: str) -> bool:
    return conn.execute("SELECT 1 FROM containment WHERE type = ? AND key = ?", (kind, key)).fetchone() is not None


def apply_control(conn: Conn, kind: str, key: str, incident_id: int | None, actor: str):
    if control_active(conn, kind, key):
        return
    conn.execute("INSERT INTO containment (type, key, ts, incident_id, actor) VALUES (?,?,?,?,?)", (kind, key, now(), incident_id, actor))
    if kind == "isolate-host":
        asset = find_asset(conn, key)
        if asset:
            conn.execute("UPDATE assets SET previous_status = status, status = 'Isolated' WHERE id = ?", (asset["id"],))
    audit(conn, actor, "containment.apply", kind + " " + key)
    publish(conn, "containment.changed", {"type": kind, "key": key, "active": True})


def remove_control(conn: Conn, kind: str, key: str, actor: str):
    if not control_active(conn, kind, key):
        raise HTTPException(404, "That control is not active.")
    conn.execute("DELETE FROM containment WHERE type = ? AND key = ?", (kind, key))
    if kind == "isolate-host":
        asset = find_asset(conn, key)
        if asset and asset["status"] == "Isolated":
            conn.execute("UPDATE assets SET status = COALESCE(previous_status, 'Online') WHERE id = ?", (asset["id"],))
    # Any playbook step that applied this control becomes "not done" again
    for step in rows(conn.execute("SELECT * FROM playbook_steps WHERE kind = ? AND value = ? AND done = 1", (kind, key))):
        conn.execute("UPDATE playbook_steps SET done = 0, done_at = NULL, done_by = NULL WHERE id = ?", (step["id"],))
        add_timeline(conn, step["incident_id"], "action", "Reverted: " + step["label"] + " was undone by " + actor + ".", actor)
    audit(conn, actor, "containment.remove", kind + " " + key)
    publish(conn, "containment.changed", {"type": kind, "key": key, "active": False})


def apply_containment_to_event(conn: Conn, event: dict) -> dict:
    """If a control is active, the event is recorded as a harmless 'blocked' event.
    Blocked events are Low severity and never raise alerts."""
    def touches(key):
        return event["source"] == key or event["target"] == key

    blocked_ip = any(touches(r["key"]) for r in conn.execute("SELECT key FROM containment WHERE type = 'block-ip'"))
    host_hit = False
    for r in conn.execute("SELECT key FROM containment WHERE type = 'isolate-host'"):
        asset = find_asset(conn, r["key"])
        host_hit = host_hit or touches(r["key"]) or bool(asset and (touches(asset["ip"]) or touches(asset["name"])))
    account_hit = event["category"] == "Authentication" and control_active(conn, "disable-account", event["target"])

    if not (blocked_ip or host_hit or account_hit):
        return event
    login_only = account_hit and not blocked_ip and not host_hit
    event.update(
        title="Login Blocked" if login_only else "Connection Blocked",
        description="Stopped by a containment control. Original: " + event["source"] + " to " + event["target"] + ".",
        severity="Low", category="Containment", blocked=1)
    return event


# ======================================================================
# ingesting events and detection
# ======================================================================
def ingest_event(conn: Conn, data: dict, agent_id: int | None, company_id: int = 0) -> dict:
    ts = iso(data["timestamp"]) if data.get("timestamp") else now()
    event = {
        "ts": ts, "title": data["title"], "original_title": data["title"], "severity": data["severity"],
        "category": data.get("category") or "General", "source": data["source"], "target": data["target"],
        "description": data.get("description", ""), "blocked": 0,
    }
    # Containment is the platform's own response tool, so it only applies to the platform's own events
    if company_id == 0:
        event = apply_containment_to_event(conn, event)
    event["company_id"] = company_id
    cursor = conn.execute(
        "INSERT INTO events (ts, title, original_title, severity, category, source, target, description, agent_id, blocked, received, company_id) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (event["ts"], event["title"], event["original_title"], event["severity"], event["category"], event["source"],
         event["target"], event["description"], agent_id, event["blocked"], now(), company_id))
    event["id"] = cursor.lastrowid
    event["alerts"] = []

    if not event["blocked"]:
        if config.ALERT_ON_CRITICAL and event["severity"] == "Critical":
            alert = create_alert(conn, event["title"], "Critical", event["source"], event["target"], None, None, event["category"], [event["id"]], company_id)
            event["alerts"].append(alert["id"])
        for alert in evaluate_rules(conn, event):
            event["alerts"].append(alert["id"])

    public = {k: v for k, v in event.items() if k != "original_title"}
    publish(conn, "event.created", public)
    return public


def evaluate_rules(conn: Conn, event: dict) -> list[dict]:
    """A rule fires when `threshold` events of its type happen inside `window_sec`,
    counted per source address, per target, or across everything."""
    raised = []
    for rule in rows(conn.execute("SELECT * FROM rules WHERE enabled = 1 AND event_title = ?", (event["title"],))):
        since = iso(datetime.fromisoformat(event["ts"].replace("Z", "+00:00")) - timedelta(seconds=rule["window_sec"]))
        company = event.get("company_id", 0)
        sql = "SELECT id FROM events WHERE original_title = ? AND blocked = 0 AND ts >= ? AND company_id = ?"
        args: list = [rule["event_title"], since, company]
        if rule["group_by"] == "source":
            sql += " AND source = ?"; args.append(event["source"])
        elif rule["group_by"] == "target":
            sql += " AND target = ?"; args.append(event["target"])
        matches = [r["id"] for r in conn.execute(sql + " ORDER BY ts DESC LIMIT 50", args)]
        if len(matches) < rule["threshold"]:
            continue
        # Cooldown: do not raise the same rule for the same group again inside one window
        recent = conn.execute(
            "SELECT 1 FROM alerts WHERE rule_id = ? AND ts >= ? AND company_id = ? AND (? = 'none' OR (? = 'source' AND source = ?) OR (? = 'target' AND target = ?))",
            (rule["id"], since, company, rule["group_by"], rule["group_by"], event["source"], rule["group_by"], event["target"])).fetchone()
        if recent:
            continue
        conn.execute("UPDATE rules SET triggered = triggered + 1 WHERE id = ?", (rule["id"],))
        raised.append(create_alert(conn, rule["name"], rule["severity"], event["source"], event["target"], rule["id"], rule["name"], "Rule", matches, company))
    return raised


# ======================================================================
# alerts
# ======================================================================
def create_alert(conn: Conn, title, severity, source, target, rule_id, rule_name, category, event_ids, company_id: int = 0) -> dict:
    cursor = conn.execute(
        "INSERT INTO alerts (ts, title, severity, source, target, rule_id, rule_name, category, company_id) VALUES (?,?,?,?,?,?,?,?,?)",
        (now(), title, severity, source, target, rule_id, rule_name, category, company_id))
    alert_id = cursor.lastrowid
    for event_id in event_ids:
        conn.execute("INSERT OR IGNORE INTO alert_events (alert_id, event_id) VALUES (?,?)", (alert_id, event_id))

    # Join an open case about the same address, if there is one
    incident = conn.execute(
        "SELECT id FROM incidents WHERE status != 'Resolved' AND company_id = ? AND (source = ? OR source = ?) ORDER BY id DESC LIMIT 1", (company_id, source, target)).fetchone()
    if incident:
        link_alert(conn, incident["id"], alert_id)
    alert = get_alert(conn, alert_id)
    publish(conn, "alert.created", alert)
    return alert


def get_alert(conn: Conn, alert_id: int) -> dict:
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Alert not found.")
    alert = dict(row)
    alert["evidence_count"] = conn.execute("SELECT COUNT(*) FROM alert_events WHERE alert_id = ?", (alert_id,)).fetchone()[0]
    return alert


def update_alert(conn: Conn, alert_id: int, status: str, outcome: str | None, notes: str, actor: str) -> dict:
    alert = get_alert(conn, alert_id)
    if status == "Resolved":
        if not outcome:
            raise HTTPException(422, "Resolving an alert needs an outcome.")
        conn.execute("UPDATE alerts SET status='Resolved', outcome=?, resolution_notes=?, resolved_at=?, resolved_by=? WHERE id=?",
                     (outcome, notes, now(), actor, alert_id))
    else:
        conn.execute("UPDATE alerts SET status=?, outcome=NULL, resolution_notes=NULL, resolved_at=NULL, resolved_by=NULL WHERE id=?", (status, alert_id))
    if alert["incident_id"]:
        add_timeline(conn, alert["incident_id"], "system", "Alert '" + alert["title"] + "' set to " + status + (" - " + outcome if outcome else ""), actor)
    audit(conn, actor, "alert.update", "alert " + str(alert_id) + " -> " + status)
    updated = get_alert(conn, alert_id)
    publish(conn, "alert.updated", updated)
    return updated


# ======================================================================
# incidents (cases) and playbooks
# ======================================================================
def add_timeline(conn: Conn, incident_id: int, kind: str, text: str, actor: str | None = None, ts: str | None = None):
    conn.execute("INSERT INTO timeline (incident_id, ts, kind, text, actor) VALUES (?,?,?,?,?)", (incident_id, ts or now(), kind, text, actor))


def link_alert(conn: Conn, incident_id: int, alert_id: int):
    alert = get_alert(conn, alert_id)
    if alert["incident_id"] == incident_id:
        return
    conn.execute("UPDATE alerts SET incident_id = ? WHERE id = ?", (incident_id, alert_id))
    add_timeline(conn, incident_id, "alert", "Alert: " + alert["title"] + " (" + alert["severity"] + ")", None, alert["ts"])
    for ev in rows(conn.execute("SELECT e.* FROM events e JOIN alert_events ae ON ae.event_id = e.id WHERE ae.alert_id = ? ORDER BY e.ts", (alert_id,))):
        add_timeline(conn, incident_id, "event", ev["title"] + ": " + ev["source"] + " to " + ev["target"], None, ev["ts"])
    severities = [r["severity"] for r in conn.execute("SELECT severity FROM alerts WHERE incident_id = ?", (incident_id,))]
    conn.execute("UPDATE incidents SET severity = ? WHERE id = ?", (highest(severities), incident_id))
    update_playbook(conn, incident_id)


def external_ips(conn: Conn, source: str, target: str) -> list[str]:
    """IP addresses in an alert that are NOT our own assets. These identify an outside party,
    so they are what we group a case around and what a playbook offers to block."""
    return [v for v in (source, target) if is_ipv4(v) and find_asset(conn, v, None) is None]


def create_incident(conn: Conn, alert_id: int, title: str | None, actor: str) -> dict:
    alert = get_alert(conn, alert_id)
    if alert["incident_id"]:
        return get_incident(conn, alert["incident_id"])
    outside = external_ips(conn, alert["source"], alert["target"])
    centre = outside[0] if outside else alert["source"]     # the address the case is about
    cursor = conn.execute("INSERT INTO incidents (title, source, severity, created, company_id) VALUES (?,?,?,?,?)",
                          (title or (alert["title"] + " from " + centre), centre, alert["severity"], now(), alert["company_id"]))
    incident_id = cursor.lastrowid
    add_timeline(conn, incident_id, "system", "Case opened from alert ALR-" + str(alert_id).zfill(5), actor)
    link_alert(conn, incident_id, alert_id)
    # Pull in other unlinked alerts that involve the same outside address (not shared hosts, which would merge unrelated cases)
    for address in outside or [alert["source"]]:
        for other in conn.execute("SELECT id FROM alerts WHERE incident_id IS NULL AND id != ? AND company_id = ? AND (source = ? OR target = ?)", (alert_id, alert["company_id"], address, address)).fetchall():
            link_alert(conn, incident_id, other["id"])
    audit(conn, actor, "incident.create", "incident " + str(incident_id))
    incident = get_incident(conn, incident_id)
    publish(conn, "incident.updated", {"id": incident_id, "status": incident["status"]})
    return incident


MANUAL_STEPS = [
    ("review", "Review the evidence and confirm whether the activity was authorized"),
    ("credentials", "Reset credentials and check for changes made during the incident"),
    ("document", "Record what happened and what was changed"),
]
STEP_LABELS = {
    "block-ip": lambda v: "Block " + v,
    "isolate-host": lambda v: "Isolate " + v,
    "disable-account": lambda v: "Disable account " + v,
}


def add_step(conn: Conn, incident_id: int, kind: str, value: str, label: str):
    done = 1 if kind in CONTROL_TYPES and control_active(conn, kind, value) else 0   # already in place
    conn.execute("INSERT OR IGNORE INTO playbook_steps (incident_id, kind, value, label, done, done_at) VALUES (?,?,?,?,?,?)",
                 (incident_id, kind, value, label, done, now() if done else None))


def update_playbook(conn: Conn, incident_id: int):
    for alert in rows(conn.execute("SELECT source, target FROM alerts WHERE incident_id = ?", (incident_id,))):
        for address in external_ips(conn, alert["source"], alert["target"]):
            add_step(conn, incident_id, "block-ip", address, STEP_LABELS["block-ip"](address))
        for value in (alert["source"], alert["target"]):
            asset = find_asset(conn, value)
            if asset:
                add_step(conn, incident_id, "isolate-host", asset["name"], STEP_LABELS["isolate-host"](asset["name"]))
            elif is_account(conn, value):
                add_step(conn, incident_id, "disable-account", value, STEP_LABELS["disable-account"](value))
    for key, label in MANUAL_STEPS:
        add_step(conn, incident_id, "manual", key, label)


def get_incident(conn: Conn, incident_id: int) -> dict:
    row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Incident not found.")
    incident = dict(row)
    incident["alerts"] = rows(conn.execute("SELECT * FROM alerts WHERE incident_id = ? ORDER BY ts", (incident_id,)))
    incident["timeline"] = rows(conn.execute("SELECT ts, kind, text, actor FROM timeline WHERE incident_id = ? ORDER BY ts, id", (incident_id,)))
    steps = rows(conn.execute("SELECT * FROM playbook_steps WHERE incident_id = ? ORDER BY (kind = 'manual'), id", (incident_id,)))
    for step in steps:
        step["done"] = bool(step["done"])
    incident["playbook"] = steps
    incident["progress"] = str(sum(s["done"] for s in steps)) + " of " + str(len(steps)) + " steps done"
    return incident


def update_incident(conn: Conn, incident_id: int, body, actor: str) -> dict:
    incident = get_incident(conn, incident_id)
    if body.assignee and body.assignee != incident["assignee"]:
        conn.execute("UPDATE incidents SET assignee = ? WHERE id = ?", (body.assignee, incident_id))
        add_timeline(conn, incident_id, "system", "Assigned to " + body.assignee, actor)
    if body.status and body.status != incident["status"]:
        if body.status == "Resolved":
            if not body.outcome:
                raise HTTPException(422, "Resolving a case needs an outcome.")
            conn.execute("UPDATE incidents SET status='Resolved', outcome=?, notes=?, resolved_at=?, resolved_by=? WHERE id=?",
                         (body.outcome, body.notes, now(), actor, incident_id))
            conn.execute("UPDATE alerts SET status='Resolved', outcome=?, resolution_notes=?, resolved_at=?, resolved_by=? WHERE incident_id=?",
                         (body.outcome, body.notes, now(), actor, incident_id))
            add_timeline(conn, incident_id, "system", "Case resolved: " + body.outcome + (". " + body.notes if body.notes else ""), actor)
            add_timeline(conn, incident_id, "system", "Linked alerts marked resolved", actor)
        else:
            reopening = incident["status"] == "Resolved"
            conn.execute("UPDATE incidents SET status=?, outcome=NULL, notes=NULL, resolved_at=NULL, resolved_by=NULL WHERE id=?", (body.status, incident_id))
            if reopening:
                conn.execute("UPDATE alerts SET status=?, outcome=NULL, resolution_notes=NULL, resolved_at=NULL, resolved_by=NULL WHERE incident_id=? AND status='Resolved'",
                             (body.status, incident_id))
            add_timeline(conn, incident_id, "system", ("Case reopened as " if reopening else "Status changed to ") + body.status, actor)
    audit(conn, actor, "incident.update", "incident " + str(incident_id))
    publish(conn, "incident.updated", {"id": incident_id})
    return get_incident(conn, incident_id)


def run_step(conn: Conn, incident_id: int, step_id: int, user: dict, undo: bool = False) -> dict:
    step = conn.execute("SELECT * FROM playbook_steps WHERE id = ? AND incident_id = ?", (step_id, incident_id)).fetchone()
    if step is None:
        raise HTTPException(404, "Step not found.")
    if incident_is_resolved(conn, incident_id) and not undo:
        raise HTTPException(409, "This case is resolved. Reopen it to continue the playbook.")
    kind, value = step["kind"], step["value"]
    actor = user["username"]
    if kind in CONTROL_TYPES:
        # Changing the environment is an admin decision, enforced on the server
        if user["role"] not in ("admin", "owner"):
            raise HTTPException(403, "Only an administrator can approve containment actions.")
        if undo:
            if control_active(conn, kind, value):
                remove_control(conn, kind, value, actor)
        else:
            apply_control(conn, kind, value, incident_id, actor)
            conn.execute("UPDATE playbook_steps SET done=1, done_at=?, done_by=? WHERE id=?", (now(), actor, step_id))
            add_timeline(conn, incident_id, "action", "Approved by " + actor + ": " + step["label"], actor)
            conn.execute("UPDATE incidents SET status = 'Investigating' WHERE id = ? AND status = 'Open'", (incident_id,))
    else:
        done = 0 if undo else 1
        conn.execute("UPDATE playbook_steps SET done=?, done_at=?, done_by=? WHERE id=?", (done, None if undo else now(), None if undo else actor, step_id))
        add_timeline(conn, incident_id, "action", ("Reopened: " if undo else "Completed: ") + step["label"], actor)
    publish(conn, "incident.updated", {"id": incident_id})
    return get_incident(conn, incident_id)


def incident_is_resolved(conn: Conn, incident_id: int) -> bool:
    row = conn.execute("SELECT status FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    return bool(row and row["status"] == "Resolved")


def incident_report(conn: Conn, incident_id: int) -> str:
    i = get_incident(conn, incident_id)
    lines = ["MIRSA CASE REPORT - INC-" + str(i["id"]).zfill(4), "", "Title:       " + i["title"], "Severity:    " + i["severity"],
             "Status:      " + i["status"], "Assigned to: " + i["assignee"], "Opened:      " + i["created"]]
    if i["outcome"]:
        lines += ["Resolved:    " + str(i["resolved_at"]) + " by " + str(i["resolved_by"]), "Outcome:     " + i["outcome"]]
        if i["notes"]:
            lines.append("Notes:       " + i["notes"])
    lines += ["", "LINKED ALERTS (" + str(len(i["alerts"])) + ")"]
    lines += ["- [" + a["severity"] + "] " + a["title"] + ": " + a["source"] + " to " + a["target"] + " (" + a["status"] + ")" for a in i["alerts"]]
    lines += ["", "RESPONSE PLAYBOOK (" + i["progress"] + ")"]
    lines += ["- [" + ("x" if s["done"] else " ") + "] " + s["label"] for s in i["playbook"]]
    lines += ["", "TIMELINE"] + [t["ts"] + "  " + t["text"] + ("  (" + t["actor"] + ")" if t["actor"] else "") for t in i["timeline"]]
    return "\n".join(lines)
