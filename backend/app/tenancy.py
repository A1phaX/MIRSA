"""Companies (clients), their status score, and credential helpers.

A client user belongs to exactly one company and can only read that company's own
status, assets, alerts and events. The owner sees every company.
"""
import re
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException

from . import security
from .db import Conn, iso, now, rows
from .services import audit

AGENT_SILENT_MINUTES = 15   # an agent that has not reported for this long counts as silent
ASSET_WEIGHT = {"Online": 1.0, "Isolated": 1.0, "Degraded": 0.5, "Offline": 0.0}
ALERT_PENALTY = {"Critical": 10, "High": 4, "Medium": 1.5, "Low": 0.5}


def generate_password() -> str:
    # Readable but strong: 4 groups of 4, about 80 bits. Shown once, then only its hash is stored.
    alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"
    return "-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4))


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", name.lower())[:20] or "client"


def unique_username(conn: Conn, base: str) -> str:
    candidate, n = base, 1
    while conn.execute("SELECT 1 FROM users WHERE username = ?", (candidate,)).fetchone():
        n += 1
        candidate = base + str(n)
    return candidate


def create_client_user(conn: Conn, company_id: int, username: str | None, password: str | None, display_name: str, actor: str) -> dict:
    if username and conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
        raise HTTPException(409, "That username is taken.")
    if not username:
        company = conn.execute("SELECT name FROM companies WHERE id = ?", (company_id,)).fetchone()
        username = unique_username(conn, slug(company["name"]) + ".admin")
    generated = password is None
    if password is not None:
        security.check_password_policy(password, username)
    password = password or generate_password()
    conn.execute("INSERT INTO users (username, password_hash, role, created, company_id, display_name) VALUES (?,?,?,?,?,?)",
                 (username, security.hash_password(password), "client", now(), company_id, display_name))
    audit(conn, actor, "user.create", username + " (client of company " + str(company_id) + ")")
    return {"username": username, "password": password, "generated": generated,
            "note": "Give these to the client now. The password is shown once and cannot be recovered; you can reset it later."}


def get_company(conn: Conn, company_id: int) -> dict:
    row = conn.execute("SELECT * FROM companies WHERE id = ?", (company_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Company not found.")
    return dict(row)


def company_status(conn: Conn, company_id: int) -> dict:
    """One status score for a company, from four areas. Same idea as the dashboard banner."""
    assets = rows(conn.execute("SELECT status, last_seen FROM assets WHERE company_id = ?", (company_id,)))
    agents = rows(conn.execute("SELECT last_seen FROM agents WHERE company_id = ? AND active = 1", (company_id,)))
    agents_issued = len(agents)
    open_alerts = rows(conn.execute("SELECT severity FROM alerts WHERE company_id = ? AND status != 'Resolved'", (company_id,)))
    last_event = conn.execute("SELECT MAX(ts) FROM events WHERE company_id = ?", (company_id,)).fetchone()[0]

    cutoff = iso(datetime.now(timezone.utc) - timedelta(minutes=AGENT_SILENT_MINUTES))
    live_agents = sum(1 for a in agents if a["last_seen"] and a["last_seen"] >= cutoff)
    counts = {"Online": 0, "Degraded": 0, "Offline": 0, "Isolated": 0}
    for a in assets:
        counts[a["status"]] = counts.get(a["status"], 0) + 1
    crit = sum(1 for a in open_alerts if a["severity"] == "Critical")
    high = sum(1 for a in open_alerts if a["severity"] == "High")
    summary = {"assets": counts, "assets_total": len(assets), "agents_total": agents_issued, "agents_live": live_agents,
               "open_alerts": len(open_alerts), "critical_alerts": crit, "high_alerts": high, "last_event": last_event}

    # An agent that has never reported is "not connected yet", not a failure
    agents = [a for a in agents if a["last_seen"]]
    if not agents and not assets:
        return {**summary, "score": None, "state": "pending", "headline": "Waiting for first connection",
                "detail": "No monitoring agent has connected yet. Install an agent to start seeing status.", "parts": []}

    asset_pct = round(sum(ASSET_WEIGHT.get(a["status"], 1.0) for a in assets) / len(assets) * 100) if assets else 100
    detection = round(live_agents / len(agents) * 100) if agents else 40
    penalty = sum(ALERT_PENALTY.get(a["severity"], 0) for a in open_alerts)
    threats = 100 if not open_alerts else min(round(100 * (1 - penalty / (penalty + 80))), 99)
    response = max(100 - crit * 15 - high * 5, 0)
    needs = counts["Degraded"] + counts["Offline"]
    parts = [
        {"key": "assets", "label": "Assets", "value": asset_pct, "note": (str(needs) + " degraded or offline") if needs else "All assets reachable"},
        {"key": "detection", "label": "Detection", "value": detection, "note": str(live_agents) + " of " + str(len(agents)) + " agents reporting"},
        {"key": "threats", "label": "Threats", "value": threats, "note": (str(len(open_alerts)) + " unresolved alerts") if open_alerts else "No unresolved alerts"},
        {"key": "response", "label": "Response", "value": response, "note": (str(crit) + " critical, " + str(high) + " high need action") if crit + high else "Nothing waiting for action"},
    ]
    overall = asset_pct * 0.3 + detection * 0.2 + threats * 0.3 + response * 0.2
    score = 100 if all(p["value"] == 100 for p in parts) else min(int(overall), 99)
    if score == 100:
        state, headline, detail = "ok", "All systems at 100%", "Every asset is online, monitoring is live and there are no unresolved alerts."
    else:
        issues = []
        if crit: issues.append(str(crit) + " critical alert" + ("s" if crit > 1 else ""))
        if len(open_alerts) - crit: issues.append(str(len(open_alerts) - crit) + " other open alert" + ("s" if len(open_alerts) - crit > 1 else ""))
        if needs: issues.append(str(needs) + " asset" + ("s" if needs > 1 else "") + " need attention")
        if agents and live_agents < len(agents): issues.append("some agents are silent")
        listed = ", ".join(issues)
        if score >= 90: state, headline, detail = "good", "Systems healthy - " + str(score) + "%", "Operating normally. To reach 100%: " + listed + "."
        elif score >= 70: state, headline, detail = "warn", "Attention needed - " + str(score) + "%", "Some areas are below target: " + listed + "."
        else: state, headline, detail = "crit", "Action required - " + str(score) + "%", "Security posture is degraded: " + listed + "."
    return {**summary, "score": score, "state": state, "headline": headline, "detail": detail, "parts": parts}


def onboarding_checklist(conn: Conn, company_id: int) -> list[dict]:
    has_login = conn.execute("SELECT 1 FROM users WHERE company_id = ? AND last_login IS NOT NULL", (company_id,)).fetchone() is not None
    has_agent = conn.execute("SELECT 1 FROM agents WHERE company_id = ? AND last_seen IS NOT NULL", (company_id,)).fetchone() is not None
    has_event = conn.execute("SELECT 1 FROM events WHERE company_id = ?", (company_id,)).fetchone() is not None
    has_user = conn.execute("SELECT 1 FROM users WHERE company_id = ?", (company_id,)).fetchone() is not None
    return [
        {"step": "Company created", "done": True},
        {"step": "Client login issued", "done": has_user},
        {"step": "Client signed in", "done": has_login},
        {"step": "Agent connected", "done": has_agent},
        {"step": "First event received", "done": has_event},
    ]


def company_summary(conn: Conn, company: dict) -> dict:
    cid = company["id"]
    out = dict(company)
    out["status_info"] = company_status(conn, cid)
    out["users"] = conn.execute("SELECT COUNT(*) FROM users WHERE company_id = ? AND active = 1", (cid,)).fetchone()[0]
    out["onboarding"] = onboarding_checklist(conn, cid)
    return out
