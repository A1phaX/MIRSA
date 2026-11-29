"""Read-only views for the dashboard: events, alerts, assets, statistics, audit log."""
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query

from .. import security
from ..db import Conn, iso, rows
from ..deps import get_db
from ..models import AlertUpdate
from ..services import get_alert, update_alert

router = APIRouter(prefix="/api/v1", tags=["monitor"])
viewer = Depends(security.require("viewer"))


@router.get("/events")
def list_events(
    severity: str | None = None, source: str | None = None, q: str | None = Query(default=None, max_length=100),
    since: datetime | None = None, until: datetime | None = None, company_id: int | None = None,
    limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
    user: dict = viewer, conn: Conn = Depends(get_db, scope="function"),
):
    sql, args = "SELECT id, ts, title, severity, category, source, target, description, blocked, company_id FROM events WHERE 1=1", []
    if company_id is not None:
        sql += " AND company_id = ?"; args.append(company_id)
    if severity:
        sql += " AND severity = ?"; args.append(severity)
    if source:
        sql += " AND source = ?"; args.append(source)
    if since:
        sql += " AND ts >= ?"; args.append(iso(since))
    if until:
        sql += " AND ts < ?"; args.append(iso(until))
    if q:
        like = "%" + q.replace("%", "").replace("_", "") + "%"
        sql += " AND (title LIKE ? OR source LIKE ? OR target LIKE ? OR description LIKE ?)"; args += [like] * 4
    total = conn.execute(sql.replace("SELECT id, ts, title, severity, category, source, target, description, blocked, company_id", "SELECT COUNT(*)", 1), args).fetchone()[0]
    items = rows(conn.execute(sql + " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?", args + [limit, offset]))
    return {"total": total, "items": items}


@router.get("/alerts")
def list_alerts(
    status: str | None = None, severity: str | None = None, company_id: int | None = None,
    limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
    user: dict = viewer, conn: Conn = Depends(get_db, scope="function"),
):
    sql, args = "SELECT * FROM alerts WHERE 1=1", []
    if company_id is not None:
        sql += " AND company_id = ?"; args.append(company_id)
    if status:
        sql += " AND status = ?"; args.append(status)
    if severity:
        sql += " AND severity = ?"; args.append(severity)
    total = conn.execute(sql.replace("SELECT *", "SELECT COUNT(*)", 1), args).fetchone()[0]
    items = rows(conn.execute(sql + " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?", args + [limit, offset]))
    return {"total": total, "items": items}


@router.get("/alerts/{alert_id}")
def alert_detail(alert_id: int, user: dict = viewer, conn: Conn = Depends(get_db, scope="function")):
    alert = get_alert(conn, alert_id)
    alert["evidence"] = rows(conn.execute(
        "SELECT e.id, e.ts, e.title, e.severity, e.source, e.target FROM events e JOIN alert_events ae ON ae.event_id = e.id WHERE ae.alert_id = ? ORDER BY e.ts", (alert_id,)))
    return alert


@router.patch("/alerts/{alert_id}")
def patch_alert(alert_id: int, body: AlertUpdate, user: dict = Depends(security.require("analyst")), conn: Conn = Depends(get_db, scope="function")):
    return update_alert(conn, alert_id, body.status, body.outcome, body.notes, user["username"])


@router.get("/assets")
def list_assets(status: str | None = None, company_id: int | None = None, user: dict = viewer, conn: Conn = Depends(get_db, scope="function")):
    sql, args = "SELECT * FROM assets WHERE 1=1", []
    if status:
        sql += " AND status = ?"; args.append(status)
    if company_id is not None:
        sql += " AND company_id = ?"; args.append(company_id)
    return rows(conn.execute(sql + " ORDER BY company_id, name", args))


@router.get("/stats/overview")
def overview(company_id: int | None = None, user: dict = viewer, conn: Conn = Depends(get_db, scope="function")):
    cw, ca = ("", [])
    if company_id is not None:
        cw, ca = (" company_id = ?", [company_id])

    def where(extra=""):
        parts = [x for x in (cw, extra) if x]
        return (" WHERE " + " AND ".join(parts)) if parts else ""

    def scalar(sql, *args):
        return conn.execute(sql, args).fetchone()[0]

    now_dt = datetime.now(timezone.utc)
    start = (now_dt - timedelta(hours=23)).replace(minute=0, second=0, microsecond=0)
    hourly = {(start + timedelta(hours=i)).strftime("%Y-%m-%dT%H"): 0 for i in range(24)}
    for r in conn.execute("SELECT substr(ts, 1, 13) AS hour, COUNT(*) AS n FROM events" + where("ts >= ?") + " GROUP BY hour", ca + [iso(start)]):
        if r["hour"] in hourly:
            hourly[r["hour"]] = r["n"]
    unresolved = "status != 'Resolved'"
    return {
        "events_total": scalar("SELECT COUNT(*) FROM events" + where(), *ca),
        "events_by_severity": {r["severity"]: r["n"] for r in conn.execute("SELECT severity, COUNT(*) AS n FROM events" + where() + " GROUP BY severity", ca)},
        "events_hourly": [{"hour": h + ":00Z", "count": n} for h, n in hourly.items()],
        "top_titles": rows(conn.execute("SELECT original_title AS title, COUNT(*) AS count FROM events" + where() + " GROUP BY original_title ORDER BY count DESC LIMIT 5", ca)),
        "top_sources": rows(conn.execute("SELECT source, COUNT(*) AS count FROM events" + where() + " GROUP BY source ORDER BY count DESC LIMIT 5", ca)),
        "alerts_unresolved": scalar("SELECT COUNT(*) FROM alerts" + where(unresolved), *ca),
        "alerts_critical_unresolved": scalar("SELECT COUNT(*) FROM alerts" + where(unresolved + " AND severity = 'Critical'"), *ca),
        "incidents_open": scalar("SELECT COUNT(*) FROM incidents" + where(unresolved), *ca),
        "incidents_resolved": scalar("SELECT COUNT(*) FROM incidents" + where("status = 'Resolved'"), *ca),
        "assets_by_status": {r["status"]: r["n"] for r in conn.execute("SELECT status, COUNT(*) AS n FROM assets" + where() + " GROUP BY status", ca)},
        "containment": {t: scalar("SELECT COUNT(*) FROM containment WHERE type = ?", t) for t in ("block-ip", "isolate-host", "disable-account")},
    }


@router.get("/audit")
def audit_log(limit: int = Query(default=100, ge=1, le=500), user: dict = Depends(security.require("admin")), conn: Conn = Depends(get_db, scope="function")):
    return rows(conn.execute("SELECT ts, actor, action, detail FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)))
