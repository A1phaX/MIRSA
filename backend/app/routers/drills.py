"""Attack drills: the RedTeam Lab attacker writes a report of what it did; MIRSA compares it with what it
actually detected (events and alerts that arrived from the attacker's address in the same time window).
The scorecard is computed from stored data each time, so it can never drift from reality."""
import json
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from .. import security
from ..db import Conn, now, rows
from ..deps import get_db
from ..services import audit
from ..tenancy import get_company

router = APIRouter(prefix="/api/v1", tags=["drills"])
admin = Depends(security.require("admin"))
viewer = Depends(security.require("viewer"))

LABELS = {
    "password-guessing": "Password guessing",
    "web-probing": "Web probing and injection strings",
    "stolen-account": "Stolen account and privilege change",
    "slow-scan": "Slow scan under the thresholds",
}


class ScenarioReport(BaseModel):
    scenario: str = Field(max_length=40)
    source: str = Field(max_length=64)
    started: str = Field(max_length=40)
    finished: str = Field(max_length=40)
    requests: int = Field(ge=0, le=10000)
    ended_blocked: bool = False


class DrillIn(BaseModel):
    company_id: int = Field(ge=1)
    target: str = Field(max_length=200)
    run_at: str = Field(max_length=40)
    scenarios: list[ScenarioReport] = Field(min_length=1, max_length=20)


def _t(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _score(conn: Conn, drill: dict) -> dict:
    report = json.loads(drill["report"])
    company = drill["company_id"]
    out = []
    for sc in report["scenarios"]:
        start, end = _t(sc["started"]), _t(sc["finished"])
        lo = start.strftime("%Y-%m-%dT%H:%M:%S")
        events = rows(conn.execute("SELECT ts, original_title FROM events WHERE company_id = ? AND source = ? AND ts >= ? ORDER BY ts", (company, sc["source"], lo)))
        alerts = rows(conn.execute("SELECT ts, title, severity FROM alerts WHERE company_id = ? AND source = ? AND ts >= ? ORDER BY ts", (company, sc["source"], lo)))
        events = [e for e in events if _t(e["ts"]) <= end + timedelta(seconds=300)]
        status = "caught" if alerts else ("seen" if events else "missed")
        first = alerts[0] if alerts else (events[0] if events else None)
        ttd = round((_t(first["ts"]) - start).total_seconds(), 1) if first else None
        out.append({
            "scenario": sc["scenario"], "label": LABELS.get(sc["scenario"], sc["scenario"]), "source": sc["source"],
            "requests": sc["requests"], "status": status, "events_seen": len(events), "alerts": [a["title"] for a in alerts],
            "seconds_to_first_signal": max(ttd, 0) if ttd is not None else None, "attacker_was_blocked": sc["ended_blocked"],
        })
    caught = sum(1 for s in out if s["status"] == "caught")
    return {"id": drill["id"], "run_at": report["run_at"], "target": report["target"], "company_id": company,
            "launched": len(out), "caught": caught, "seen_only": sum(1 for s in out if s["status"] == "seen"),
            "missed": sum(1 for s in out if s["status"] == "missed"), "score": round(100 * caught / len(out)), "scenarios": out}


@router.post("/drills", status_code=201)
def save_drill(body: DrillIn, user: dict = admin, conn: Conn = Depends(get_db, scope="function")):
    get_company(conn, body.company_id)
    cursor = conn.execute("INSERT INTO drills (ts, company_id, report, created_by) VALUES (?,?,?,?)",
                          (now(), body.company_id, json.dumps(body.model_dump()), user["username"]))
    audit(conn, user["username"], "drill.save", "company " + str(body.company_id))
    return {"id": cursor.lastrowid}


def _load(conn, drill_id):
    row = conn.execute("SELECT * FROM drills WHERE id = ?", (drill_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Drill not found.")
    return dict(row)


@router.get("/drills")
def list_drills(user: dict = viewer, conn: Conn = Depends(get_db, scope="function")):
    items = [_score(conn, d) for d in rows(conn.execute("SELECT * FROM drills ORDER BY id DESC LIMIT 20"))]
    return {"items": items}


@router.get("/drills/{drill_id}")
def get_drill(drill_id: int, user: dict = viewer, conn: Conn = Depends(get_db, scope="function")):
    return _score(conn, _load(conn, drill_id))


@router.get("/drills/{drill_id}/report.txt", response_class=PlainTextResponse)
def drill_text(drill_id: int, user: dict = viewer, conn: Conn = Depends(get_db, scope="function")):
    s = _score(conn, _load(conn, drill_id))
    lines = ["MIRSA attack drill report", "Run: " + s["run_at"], "Target: " + s["target"] + " (a lab site, simulated company)", "",
             f"Attacks launched: {s['launched']}   Caught: {s['caught']}   Seen but no alert: {s['seen_only']}   Missed: {s['missed']}   Score: {s['score']}%", ""]
    for sc in s["scenarios"]:
        t = "-" if sc["seconds_to_first_signal"] is None else str(sc["seconds_to_first_signal"]) + " s"
        lines += [f"- {sc['label']}: {sc['status'].upper()}", f"    requests sent: {sc['requests']}, events MIRSA saw: {sc['events_seen']}, time to first signal: {t}",
                  "    alerts: " + (", ".join(sc["alerts"]) or "none"), "    attacker blocked afterwards: " + ("yes" if sc["attacker_was_blocked"] else "no")]
    lines += ["", "Everything above is from a controlled lab drill against a fake company site, not a real attack."]
    return "\n".join(lines)
