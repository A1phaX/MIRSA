"""Everything around the core product: alert delivery channels, client reports and share links, phishing reports,
website contact requests, the one-line agent installer, enforcement state, backups and deploy information."""
import hashlib
import os
import re
import secrets
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field

from .. import config, notify, security
from ..db import Conn, DB_PATH, iso, now, rows
from ..deps import get_db
from ..guidance import everything
from ..reports import build, render_text
from ..services import audit, create_alert, ingest_event
from ..tenancy import get_company

router = APIRouter(prefix="/api/v1", tags=["operations"])
owner = Depends(security.require("owner"))
admin = Depends(security.require("admin"))
viewer = Depends(security.require("viewer"))
client_only = Depends(security.require_client)
SEVERITIES = Literal["Low", "Medium", "High", "Critical"]
LANGS = Literal["en", "ar", "es", "fr"]


# =====================================================================
# public information
# =====================================================================
@router.get("/site", tags=["public"])
def site():
    return {"contact_email": config.CONTACT_EMAIL, "version": "1.13", "commit": config.COMMIT}


@router.get("/guidance", tags=["public"])
def guidance_texts():
    return everything()


class ContactIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    email: str = Field(min_length=5, max_length=120, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    company: str = Field(default="", max_length=120)
    message: str = Field(default="", max_length=1000)
    website: str = Field(default="", max_length=200)   # hidden field: real people leave it empty


@router.post("/public/contact", status_code=201, tags=["public"], dependencies=[Depends(security.rate_limit("contact", 5, 600))])
def contact(body: ContactIn, conn: Conn = Depends(get_db, scope="function")):
    if body.website:   # a bot filled the hidden field; pretend it worked
        return {"ok": True}
    conn.execute("INSERT INTO leads (ts, name, email, company, message) VALUES (?,?,?,?,?)", (now(), body.name, body.email, body.company, body.message))
    audit(conn, "website", "lead.new", body.name + " <" + body.email + ">")
    return {"ok": True}


@router.get("/leads")
def list_leads(user: dict = owner, conn: Conn = Depends(get_db, scope="function")):
    return rows(conn.execute("SELECT * FROM leads ORDER BY id DESC LIMIT 200"))


class LeadUpdate(BaseModel):
    status: Literal["New", "Contacted", "Closed"]


@router.patch("/leads/{lead_id}")
def update_lead(lead_id: int, body: LeadUpdate, user: dict = owner, conn: Conn = Depends(get_db, scope="function")):
    if conn.execute("UPDATE leads SET status = ? WHERE id = ?", (body.status, lead_id)).rowcount == 0:
        raise HTTPException(404, "Request not found.")
    return {"ok": True}


# =====================================================================
# alert delivery channels
# =====================================================================
class ChannelIn(BaseModel):
    kind: Literal["email", "webhook", "telegram", "whatsapp"]
    target: str = Field(min_length=3, max_length=300)
    secret: str = Field(default="", max_length=300)
    label: str = Field(default="", max_length=60)
    min_severity: SEVERITIES = "High"
    quiet_start: int | None = Field(default=None, ge=0, le=23)
    quiet_end: int | None = Field(default=None, ge=0, le=23)
    tz_offset_min: int = Field(default=0, ge=-720, le=840)
    lang: LANGS = "en"
    weekly_report: bool = True
    company_id: int = Field(default=0, ge=0)   # ignored for client accounts: they always use their own company


class ChannelPatch(BaseModel):
    target: str | None = Field(default=None, min_length=3, max_length=300)
    secret: str | None = Field(default=None, max_length=300)
    label: str | None = Field(default=None, max_length=60)
    min_severity: SEVERITIES | None = None
    quiet_start: int | None = Field(default=None, ge=0, le=23)
    quiet_end: int | None = Field(default=None, ge=0, le=23)
    clear_quiet: bool = False
    tz_offset_min: int | None = Field(default=None, ge=-720, le=840)
    lang: LANGS | None = None
    weekly_report: bool | None = None
    active: bool | None = None


def validate_channel(kind: str, target: str, secret: str):
    if kind == "email" and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", target):
        raise HTTPException(422, "That does not look like an email address.")
    if kind == "webhook":
        try:
            notify.check_public_url(target)
        except ValueError as exc:
            raise HTTPException(422, str(exc))
    if kind == "telegram" and (not re.fullmatch(r"-?\d{3,20}", target) or ":" not in secret):
        raise HTTPException(422, "Telegram needs the chat number as the target and the bot token (123456:ABC...) as the secret.")
    if kind == "whatsapp" and (not re.fullmatch(r"\+?\d{7,15}", target) or secret.count(":") < 2):
        raise HTTPException(422, "WhatsApp needs a phone number with country code and a Twilio secret AccountSID:AuthToken:SenderNumber.")


def public_channel(row: dict) -> dict:
    out = {k: v for k, v in row.items() if k != "secret"}
    out["has_secret"] = bool(row["secret"])
    out["target_shown"] = row["target"] if row["kind"] != "webhook" else re.sub(r"(https?://[^/]+/).*", r"\1...", row["target"])
    return out


def channel_scope(user: dict, requested: int) -> int:
    if user["role"] == "client":
        return user["company_id"]
    if requested != 0 and user["role"] != "owner":
        raise HTTPException(403, "Only the owner manages client channels.")
    return requested


def _list(conn, company_id):
    return [public_channel(r) for r in rows(conn.execute("SELECT * FROM channels WHERE company_id = ? ORDER BY id", (company_id,)))]


def _create(conn, company_id, body: ChannelIn, actor: str):
    if company_id:
        get_company(conn, company_id)
    validate_channel(body.kind, body.target, body.secret)
    if conn.execute("SELECT COUNT(*) FROM channels WHERE company_id = ?", (company_id,)).fetchone()[0] >= 10:
        raise HTTPException(409, "That is the maximum of 10 channels.")
    cursor = conn.execute(
        "INSERT INTO channels (company_id, kind, target, secret, label, min_severity, quiet_start, quiet_end, tz_offset_min, lang, weekly_report, created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (company_id, body.kind, body.target, body.secret, body.label, body.min_severity, body.quiet_start, body.quiet_end, body.tz_offset_min, body.lang, int(body.weekly_report), now()))
    audit(conn, actor, "channel.create", body.kind + " for company " + str(company_id))
    return public_channel(dict(conn.execute("SELECT * FROM channels WHERE id = ?", (cursor.lastrowid,)).fetchone()))


def _patch(conn, channel_id, company_id, body: ChannelPatch, actor: str):
    row = conn.execute("SELECT * FROM channels WHERE id = ? AND company_id = ?", (channel_id, company_id)).fetchone()
    if row is None:
        raise HTTPException(404, "Channel not found.")
    changes = body.model_dump(exclude_none=True)
    if changes.pop("clear_quiet", False) or body.clear_quiet:
        conn.execute("UPDATE channels SET quiet_start = NULL, quiet_end = NULL WHERE id = ?", (channel_id,))
    changes.pop("clear_quiet", None)
    if "target" in changes or "secret" in changes:
        validate_channel(row["kind"], changes.get("target", row["target"]), changes.get("secret", row["secret"]))
    for field, value in changes.items():
        conn.execute("UPDATE channels SET " + field + " = ? WHERE id = ?", (int(value) if isinstance(value, bool) else value, channel_id))   # field names come from the model
    audit(conn, actor, "channel.update", str(channel_id))
    return public_channel(dict(conn.execute("SELECT * FROM channels WHERE id = ?", (channel_id,)).fetchone()))


def _test(conn, channel_id, company_id):
    row = conn.execute("SELECT * FROM channels WHERE id = ? AND company_id = ?", (channel_id, company_id)).fetchone()
    if row is None:
        raise HTTPException(404, "Channel not found.")
    channel = dict(row)
    sample = {"id": 0, "title": "Test alert", "severity": "Low", "category": "Test", "source": "203.0.113.1", "target": "demo", "ts": now(), "company_id": company_id}
    subject, text = notify.alert_text(sample, "MIRSA test", channel["lang"])
    try:
        notify.send_one(channel, subject, text, {"test": True})
        status = "test sent"
    except notify.NotConfigured as exc:
        status = "not configured: " + str(exc)[:120]
    except Exception as exc:
        status = "failed: " + str(exc)[:120]
    conn.execute("UPDATE channels SET last_status = ?, last_attempt = ? WHERE id = ?", (status, now(), channel_id))
    return {"ok": status == "test sent", "status": status}


@router.get("/channels")
def channels_list(company_id: int = 0, user: dict = admin, conn: Conn = Depends(get_db, scope="function")):
    return _list(conn, channel_scope(user, company_id))


@router.post("/channels", status_code=201)
def channels_create(body: ChannelIn, user: dict = admin, conn: Conn = Depends(get_db, scope="function")):
    return _create(conn, channel_scope(user, body.company_id), body, user["username"])


@router.patch("/channels/{channel_id}")
def channels_patch(channel_id: int, body: ChannelPatch, company_id: int = 0, user: dict = admin, conn: Conn = Depends(get_db, scope="function")):
    return _patch(conn, channel_id, channel_scope(user, company_id), body, user["username"])


@router.delete("/channels/{channel_id}")
def channels_delete(channel_id: int, company_id: int = 0, user: dict = admin, conn: Conn = Depends(get_db, scope="function")):
    cid = channel_scope(user, company_id)
    if conn.execute("DELETE FROM channels WHERE id = ? AND company_id = ?", (channel_id, cid)).rowcount == 0:
        raise HTTPException(404, "Channel not found.")
    audit(conn, user["username"], "channel.delete", str(channel_id))
    return {"ok": True}


@router.post("/channels/{channel_id}/test", dependencies=[Depends(security.rate_limit("chan-test", 10, 60))])
def channels_test(channel_id: int, company_id: int = 0, user: dict = admin, conn: Conn = Depends(get_db, scope="function")):
    return _test(conn, channel_id, channel_scope(user, company_id))


# a client manages only their own company's channels
@router.get("/client/channels")
def client_channels(user: dict = client_only, conn: Conn = Depends(get_db, scope="function")):
    return _list(conn, user["company_id"])


@router.post("/client/channels", status_code=201)
def client_channel_create(body: ChannelIn, user: dict = client_only, conn: Conn = Depends(get_db, scope="function")):
    return _create(conn, user["company_id"], body, user["username"])


@router.patch("/client/channels/{channel_id}")
def client_channel_patch(channel_id: int, body: ChannelPatch, user: dict = client_only, conn: Conn = Depends(get_db, scope="function")):
    return _patch(conn, channel_id, user["company_id"], body, user["username"])


@router.delete("/client/channels/{channel_id}")
def client_channel_delete(channel_id: int, user: dict = client_only, conn: Conn = Depends(get_db, scope="function")):
    if conn.execute("DELETE FROM channels WHERE id = ? AND company_id = ?", (channel_id, user["company_id"])).rowcount == 0:
        raise HTTPException(404, "Channel not found.")
    return {"ok": True}


@router.post("/client/channels/{channel_id}/test", dependencies=[Depends(security.rate_limit("chan-test", 10, 60))])
def client_channel_test(channel_id: int, user: dict = client_only, conn: Conn = Depends(get_db, scope="function")):
    return _test(conn, channel_id, user["company_id"])


# =====================================================================
# plain-language reports and share links
# =====================================================================
def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _make_link(conn: Conn, company_id: int, actor: str) -> dict:
    token = secrets.token_urlsafe(24)
    conn.execute("INSERT INTO report_links (company_id, token_hash, created, created_by) VALUES (?,?,?,?)", (company_id, _token_hash(token), now(), actor))
    audit(conn, actor, "report.link", "company " + str(company_id))
    return {"token": token, "path": "report.html?t=" + token, "note": "Anyone with this link can read the summary (no addresses or names). Revoke it any time."}


@router.get("/client/report")
def client_report(days: int = Query(default=7, ge=1, le=31), user: dict = client_only, conn: Conn = Depends(get_db, scope="function")):
    return build(conn, user["company_id"], days)


@router.get("/companies/{company_id}/report")
def company_report(company_id: int, days: int = Query(default=7, ge=1, le=31), user: dict = owner, conn: Conn = Depends(get_db, scope="function")):
    get_company(conn, company_id)
    return build(conn, company_id, days)


@router.post("/companies/{company_id}/report-link", status_code=201)
def company_report_link(company_id: int, user: dict = owner, conn: Conn = Depends(get_db, scope="function")):
    get_company(conn, company_id)
    return _make_link(conn, company_id, user["username"])


@router.delete("/companies/{company_id}/report-link")
def company_report_unlink(company_id: int, user: dict = owner, conn: Conn = Depends(get_db, scope="function")):
    conn.execute("DELETE FROM report_links WHERE company_id = ?", (company_id,))
    audit(conn, user["username"], "report.unlink", "company " + str(company_id))
    return {"ok": True}


@router.post("/client/report-link", status_code=201)
def client_report_link(user: dict = client_only, conn: Conn = Depends(get_db, scope="function")):
    return _make_link(conn, user["company_id"], user["username"])


@router.delete("/client/report-link")
def client_report_unlink(user: dict = client_only, conn: Conn = Depends(get_db, scope="function")):
    conn.execute("DELETE FROM report_links WHERE company_id = ?", (user["company_id"],))
    return {"ok": True}


@router.get("/public/report/{token}", tags=["public"], dependencies=[Depends(security.rate_limit("public-report", 60, 60))])
def public_report(token: str, conn: Conn = Depends(get_db, scope="function")):
    link = conn.execute("SELECT company_id FROM report_links WHERE token_hash = ?", (_token_hash(token[:80]),)).fetchone()
    if link is None:
        raise HTTPException(404, "This link is not valid any more.")
    report = build(conn, link["company_id"], 7)
    report.pop("top_events", None)
    return report


def _send_report(conn: Conn, company_id: int) -> int:
    report = build(conn, company_id, 7)
    return notify.send_report(conn, company_id, lambda lang: render_text(report, lang, os.environ.get("MIRSA_PUBLIC_URL", "")))


@router.post("/companies/{company_id}/report/send", dependencies=[Depends(security.rate_limit("report-send", 6, 60))])
def company_report_send(company_id: int, user: dict = owner, conn: Conn = Depends(get_db, scope="function")):
    get_company(conn, company_id)
    return {"sent": _send_report(conn, company_id)}


@router.post("/client/report/send", dependencies=[Depends(security.rate_limit("report-send", 6, 60))])
def client_report_send(user: dict = client_only, conn: Conn = Depends(get_db, scope="function")):
    return {"sent": _send_report(conn, user["company_id"])}


def run_weekly_reports() -> int:
    """Send each company its weekly summary when a week has passed. Returns how many reports went out."""
    from ..db import session
    sent = 0
    with session() as conn:
        for company in rows(conn.execute("SELECT id, created FROM companies WHERE status != 'Suspended'")):
            if not conn.execute("SELECT 1 FROM channels WHERE active = 1 AND weekly_report = 1 AND company_id = ?", (company["id"],)).fetchone():
                continue
            row = conn.execute("SELECT value FROM settings WHERE key = ?", ("weekly:" + str(company["id"]),)).fetchone()
            last = datetime.fromisoformat((row["value"] if row else company["created"]).replace("Z", "+00:00"))
            if datetime.now(timezone.utc) - last < timedelta(days=7):
                continue
            sent += _send_report(conn, company["id"])
            conn.execute("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", ("weekly:" + str(company["id"]), now()))
    return sent


# =====================================================================
# phishing reports from a client's staff
# =====================================================================
class PhishingIn(BaseModel):
    subject: str = Field(min_length=2, max_length=120)
    sender: str = Field(default="", max_length=120)
    note: str = Field(default="", max_length=400)


@router.post("/client/report-phishing", status_code=201, dependencies=[Depends(security.rate_limit("phish", 20, 600))])
def report_phishing(body: PhishingIn, user: dict = client_only, conn: Conn = Depends(get_db, scope="function")):
    """A staff member forwards a suspicious email. It becomes an event and an alert so MIRSA people see it at once."""
    description = ("Subject: " + body.subject + (" | From: " + body.sender if body.sender else "") + (" | Note: " + body.note if body.note else ""))[:500]
    event = ingest_event(conn, {"title": "Phishing email reported", "severity": "Medium", "category": "Phishing",
                                "source": (body.sender or "unknown sender")[:200], "target": user["username"], "description": description}, None, user["company_id"])
    alert = create_alert(conn, "Phishing email reported", "Medium", event["source"], event["target"], None, None, "Phishing", [event["id"]], user["company_id"])
    audit(conn, user["username"], "phishing.report", body.subject[:80])
    return {"ok": True, "alert_id": alert["id"]}


# =====================================================================
# one-line agent installer
# =====================================================================
AGENT_FILE = config.BASE_DIR / "agent" / "mirsa_agent.py"
INSTALL = r"""#!/bin/sh
# MIRSA agent installer.   curl -fsSL __URL__/api/v1/install.sh | MIRSA_KEY=mirsa_... sh
# Add MIRSA_ENFORCE=1 to let the agent carry out approved block / isolate actions (needs root, Linux).
set -eu
URL="__URL__"
[ -n "${MIRSA_KEY:-}" ] || { echo "Set MIRSA_KEY first. Create a key in the MIRSA console: Company > Generate agent key." >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is required (it is installed on most servers)." >&2; exit 1; }
if [ "$(id -u)" = "0" ]; then DIR=/opt/mirsa; else DIR="$HOME/.mirsa"; fi
mkdir -p "$DIR"
if command -v curl >/dev/null 2>&1; then curl -fsSL "$URL/api/v1/agent.py" -o "$DIR/mirsa_agent.py"; else wget -qO "$DIR/mirsa_agent.py" "$URL/api/v1/agent.py"; fi
( umask 077; printf 'MIRSA_URL=%s\nMIRSA_KEY=%s\n' "$URL" "$MIRSA_KEY" > "$DIR/agent.env" )
LOG=""; for f in /var/log/auth.log /var/log/secure; do [ -r "$f" ] && LOG="$f" && break; done
ARGS="--follow"; [ -n "$LOG" ] && ARGS="$ARGS --log $LOG"; [ "${MIRSA_ENFORCE:-0}" = "1" ] && ARGS="$ARGS --enforce"
if [ "$(id -u)" = "0" ] && command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
  cat > /etc/systemd/system/mirsa-agent.service <<UNIT
[Unit]
Description=MIRSA monitoring agent
After=network-online.target
[Service]
EnvironmentFile=$DIR/agent.env
ExecStart=$(command -v python3) $DIR/mirsa_agent.py $ARGS
Restart=always
RestartSec=10
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload && systemctl enable --now mirsa-agent
  echo "MIRSA agent installed and running as a service. It should appear in your portal within a minute."
else
  echo "MIRSA agent downloaded to $DIR. Start it with:"
  echo "  set -a; . $DIR/agent.env; set +a; python3 $DIR/mirsa_agent.py $ARGS"
fi
"""


def _base_url(request: Request) -> str:
    proto = request.headers.get("x-forwarded-proto", request.url.scheme) if config.TRUST_PROXY else request.url.scheme
    host = request.headers.get("host", "localhost")
    url = proto + "://" + host
    if not re.fullmatch(r"https?://[A-Za-z0-9.\-:\[\]]+", url):
        raise HTTPException(400, "Bad host header.")
    return os.environ.get("MIRSA_PUBLIC_URL", "").rstrip("/") or url


@router.get("/install.sh", response_class=PlainTextResponse, tags=["public"])
def install_script(request: Request):
    return PlainTextResponse(INSTALL.replace("__URL__", _base_url(request)), media_type="text/x-shellscript")


@router.get("/agent.py", response_class=PlainTextResponse, tags=["public"])
def agent_source():
    return PlainTextResponse(AGENT_FILE.read_text(encoding="utf-8"), media_type="text/x-python")


@router.get("/install-command")
def install_command(request: Request, user: dict = Depends(security.require("admin"))):
    base = _base_url(request)
    return {"command": "curl -fsSL " + base + "/api/v1/install.sh | MIRSA_KEY=<your key> sh", "url": base}


# =====================================================================
# enforcement: agents ask what must be blocked, and report what they did
# =====================================================================
@router.get("/ingest/enforcement", tags=["ingest"])
def enforcement_wanted(agent: dict = Depends(security.agent_from_key), conn: Conn = Depends(get_db, scope="function")):
    """The list of active containment controls this agent should carry out. The platform's own agents (company 0) get all of them.
    A client company's agent only gets block-ip for addresses that actually acted against that company, so nothing leaks between clients."""
    if agent["company_id"] != 0:
        return {"items": rows(conn.execute(
            "SELECT c.type, c.key FROM containment c WHERE c.type = 'block-ip' AND c.key IN (SELECT source FROM events WHERE company_id = ?) ORDER BY c.id",
            (agent["company_id"],)))}
    return {"items": rows(conn.execute("SELECT type, key FROM containment ORDER BY id"))}


class EnforceItem(BaseModel):
    type: Literal["block-ip", "isolate-host", "disable-account"]
    key: str = Field(min_length=1, max_length=120)
    state: Literal["enforced", "removed", "dry-run", "skipped", "failed"]
    detail: str = Field(default="", max_length=200)


class EnforceReport(BaseModel):
    items: list[EnforceItem] = Field(max_length=200)


@router.post("/ingest/enforcement", tags=["ingest"])
def enforcement_report(body: EnforceReport, agent: dict = Depends(security.agent_from_key), conn: Conn = Depends(get_db, scope="function")):
    for item in body.items:
        conn.execute("INSERT INTO enforcement (agent_id, type, key, state, detail, ts) VALUES (?,?,?,?,?,?) "
                     "ON CONFLICT(agent_id, type, key) DO UPDATE SET state = excluded.state, detail = excluded.detail, ts = excluded.ts",
                     (agent["id"], item.type, item.key, item.state, item.detail, now()))
        if item.state == "removed":
            conn.execute("DELETE FROM enforcement WHERE agent_id = ? AND type = ? AND key = ?", (agent["id"], item.type, item.key))
    return {"ok": True}


@router.get("/enforcement")
def enforcement_status(user: dict = viewer, conn: Conn = Depends(get_db, scope="function")):
    return rows(conn.execute("SELECT e.type, e.key, e.state, e.detail, e.ts, a.name AS agent FROM enforcement e JOIN agents a ON a.id = e.agent_id ORDER BY e.ts DESC LIMIT 200"))


# =====================================================================
# backups and deploy information
# =====================================================================
def make_backup(directory: str | None = None) -> str:
    target_dir = directory or tempfile.gettempdir()
    os.makedirs(target_dir, exist_ok=True)
    path = os.path.join(target_dir, "mirsa-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + ".db")
    source = sqlite3.connect(DB_PATH)
    try:
        dest = sqlite3.connect(path)
        try:
            source.backup(dest)   # a consistent copy, safe while the server is running
        finally:
            dest.close()
    finally:
        source.close()
    return path


def prune_backups(directory: str, keep: int):
    files = sorted(f for f in os.listdir(directory) if f.startswith("mirsa-") and f.endswith(".db"))
    for old in files[:-keep] if keep > 0 else files:
        try:
            os.remove(os.path.join(directory, old))
        except OSError:
            pass


@router.get("/admin/backup")
def download_backup(background: BackgroundTasks, user: dict = owner, conn: Conn = Depends(get_db, scope="function")):
    audit(conn, user["username"], "backup.download", "")
    conn.commit()
    path = make_backup()
    background.add_task(os.remove, path)
    return FileResponse(path, media_type="application/octet-stream", filename=os.path.basename(path))


@router.get("/admin/status")
def deploy_status(user: dict = owner, conn: Conn = Depends(get_db, scope="function")):
    """What is running: lets you confirm a deploy really went live, and whether data survives a restart."""
    backups = []
    if os.path.isdir(config.BACKUP_DIR):
        backups = sorted(f for f in os.listdir(config.BACKUP_DIR) if f.startswith("mirsa-"))[-3:]
    return {"version": "1.13", "commit": config.COMMIT, "started": config.STARTED, "database": os.path.basename(DB_PATH),
            "persistent_storage": config.PERSISTENT_DB, "latest_backups": backups,
            "email_configured": bool(config.SMTP_HOST), "contact_email": config.CONTACT_EMAIL,
            "warnings": ([] if config.PERSISTENT_DB else ["The database is on temporary storage. On a free Render service it is erased whenever the service restarts. Attach a disk (MIRSA_DB=/var/data/mirsa.db) or download backups."])
}
