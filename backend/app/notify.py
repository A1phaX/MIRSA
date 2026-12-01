"""Alert delivery: email, webhook, Telegram and WhatsApp (through Twilio).

A channel belongs to a company (its own people get its alerts) or to MIRSA staff (company_id 0, every company).
Each channel has a minimum severity, optional quiet hours (Critical alerts always get through) and a language.
Delivery runs in the background after the alert is saved, so a slow mail server never slows down ingestion.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import smtplib
import socket
import threading
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from . import config
from .db import now, session
from .guidance import guidance

RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
LABELS = {
    "en": {"alert": "MIRSA alert", "company": "Company", "what": "What happened", "do": "What to do", "open": "Open MIRSA"},
    "ar": {"alert": "تنبيه MIRSA", "company": "الشركة", "what": "ماذا حدث", "do": "ماذا تفعل", "open": "افتح MIRSA"},
    "es": {"alert": "Alerta MIRSA", "company": "Empresa", "what": "Qué pasó", "do": "Qué hacer", "open": "Abrir MIRSA"},
    "fr": {"alert": "Alerte MIRSA", "company": "Entreprise", "what": "Ce qui s'est passé", "do": "Que faire", "open": "Ouvrir MIRSA"},
}
SEV_NAME = {
    "en": {"Critical": "Critical", "High": "High", "Medium": "Medium", "Low": "Low"},
    "ar": {"Critical": "حرج", "High": "عالٍ", "Medium": "متوسط", "Low": "منخفض"},
    "es": {"Critical": "Crítica", "High": "Alta", "Medium": "Media", "Low": "Baja"},
    "fr": {"Critical": "Critique", "High": "Élevée", "Medium": "Moyenne", "Low": "Faible"},
}


class NotConfigured(Exception):
    pass


# ---------- safety: webhooks may only call public internet addresses ----------
def check_public_url(url: str):
    parsed = urllib.parse.urlparse(url)
    allowed = ("https", "http") if config.ALLOW_PRIVATE_WEBHOOKS else ("https",)
    if parsed.scheme not in allowed or not parsed.hostname:
        raise ValueError("The address must start with https://")
    if config.ALLOW_PRIVATE_WEBHOOKS:
        return
    try:
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise ValueError("That address cannot be found.")
    for info in infos:
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise ValueError("That address points inside a private network, which is not allowed.")


def _post(url: str, data: bytes, headers: dict, timeout: int = 10, auth: tuple | None = None):
    request = urllib.request.Request(url, data=data, headers=headers, method="POST")
    if auth:
        import base64
        request.add_header("Authorization", "Basic " + base64.b64encode((auth[0] + ":" + auth[1]).encode()).decode())
    with urllib.request.urlopen(request, timeout=timeout) as response:   # noqa: S310 (scheme checked above)
        return response.status


# ---------- senders ----------
def send_webhook(url: str, secret: str, text: str, payload: dict):
    check_public_url(url)
    body = json.dumps({"text": text, "content": text, "mirsa": payload}, ensure_ascii=False).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "MIRSA-Cyber/1.13"}
    if secret:
        headers["X-MIRSA-Signature"] = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    _post(url, body, headers)


def send_telegram(chat_id: str, token: str, text: str):
    base = os.environ.get("MIRSA_TELEGRAM_BASE", "https://api.telegram.org")
    _post(base + "/bot" + urllib.parse.quote(token, safe=":") + "/sendMessage",
          json.dumps({"chat_id": chat_id, "text": text}).encode(), {"Content-Type": "application/json"})


def send_whatsapp(to: str, secret: str, text: str):
    """secret = "AccountSID:AuthToken:whatsapp-enabled sender number", for example the Twilio sandbox number."""
    try:
        sid, token, sender = secret.split(":", 2)
    except ValueError:
        raise NotConfigured("WhatsApp needs  AccountSID:AuthToken:SenderNumber  in the secret field.")
    base = os.environ.get("MIRSA_TWILIO_BASE", "https://api.twilio.com")
    form = urllib.parse.urlencode({"From": "whatsapp:+" + sender.lstrip("+"), "To": "whatsapp:+" + to.lstrip("+"), "Body": text}).encode()
    _post(base + "/2010-04-01/Accounts/" + urllib.parse.quote(sid) + "/Messages.json", form,
          {"Content-Type": "application/x-www-form-urlencoded"}, auth=(sid, token))


def send_email(to: str, subject: str, body: str):
    if not config.SMTP_HOST:
        raise NotConfigured("Email is not set up on this server yet (MIRSA_SMTP_HOST).")
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = config.SMTP_FROM or "mirsa@localhost", to, subject
    msg.set_content(body)
    with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=12) as smtp:
        try:
            smtp.starttls()
        except smtplib.SMTPException:
            pass
        if config.SMTP_USER:
            smtp.login(config.SMTP_USER, config.SMTP_PASSWORD)
        smtp.send_message(msg)


def send_one(channel: dict, subject: str, text: str, payload: dict):
    kind = channel["kind"]
    if kind == "email":
        send_email(channel["target"], subject, text)
    elif kind == "webhook":
        send_webhook(channel["target"], channel["secret"], text, payload)
    elif kind == "telegram":
        send_telegram(channel["target"], channel["secret"], text)
    elif kind == "whatsapp":
        send_whatsapp(channel["target"], channel["secret"], text)


# ---------- rules: severity, quiet hours ----------
def in_quiet_hours(channel: dict, at: datetime | None = None) -> bool:
    start, end = channel["quiet_start"], channel["quiet_end"]
    if start is None or end is None or start == end:
        return False
    local = (at or datetime.now(timezone.utc)) + timedelta(minutes=channel["tz_offset_min"])
    h = local.hour
    return (start <= h < end) if start < end else (h >= start or h < end)


def wants(channel: dict, alert: dict, at: datetime | None = None) -> bool:
    if not channel["active"] or RANK.get(alert["severity"], 0) < RANK.get(channel["min_severity"], 3):
        return False
    return alert["severity"] == "Critical" or not in_quiet_hours(channel, at)


def alert_text(alert: dict, company: str, lang: str, base_url: str = "") -> tuple[str, str]:
    lang = lang if lang in LABELS else "en"
    lab, g = LABELS[lang], guidance(alert["title"], alert["severity"], alert.get("category") or "", lang)
    sev = SEV_NAME[lang].get(alert["severity"], alert["severity"])
    subject = lab["alert"] + " [" + sev + "] " + alert["title"]
    lines = [subject, lab["company"] + ": " + company, "", lab["what"] + ": " + g["what"], "", lab["do"] + ":"]
    lines += [str(i + 1) + ". " + s for i, s in enumerate(g["steps"])]
    if base_url:
        lines += ["", lab["open"] + ": " + base_url]
    return subject, "\n".join(lines)


# ---------- delivery ----------
def deliver_alert(alert: dict):
    """Called after an alert is saved. Never raises."""
    try:
        with session() as conn:
            company = "MIRSA"
            if alert.get("company_id"):
                row = conn.execute("SELECT name FROM companies WHERE id = ?", (alert["company_id"],)).fetchone()
                company = row["name"] if row else company
            channels = [dict(r) for r in conn.execute("SELECT * FROM channels WHERE active = 1 AND company_id IN (0, ?)", (alert.get("company_id", 0),))]
            for channel in channels:
                if not wants(channel, alert):
                    continue
                subject, text = alert_text(alert, company, channel["lang"], os.environ.get("MIRSA_PUBLIC_URL", ""))
                status = "sent"
                try:
                    send_one(channel, subject, text, {"alert": {k: alert.get(k) for k in ("id", "title", "severity", "source", "target", "category", "ts")}, "company": company})
                except NotConfigured as exc:
                    status = "not configured: " + str(exc)[:120]
                except Exception as exc:   # delivery problems are recorded, not raised
                    status = "failed: " + str(exc)[:120]
                conn.execute("UPDATE channels SET last_status = ?, last_attempt = ? WHERE id = ?", (status, now(), channel["id"]))
    except Exception as exc:   # pragma: no cover
        print("notify error:", exc)


def after_commit(messages: list):
    """Look at the live-feed messages of a finished request and send alert notifications."""
    for message in messages:
        if message.get("type") == "alert.created":
            if os.environ.get("MIRSA_NOTIFY_SYNC") == "1":
                deliver_alert(message["data"])
            else:
                threading.Thread(target=deliver_alert, args=(message["data"],), daemon=True).start()


def send_report(conn, company_id: int, text_for_lang) -> int:
    """Send a report to every active channel of the company that wants weekly reports. Returns how many were sent."""
    sent = 0
    for channel in [dict(r) for r in conn.execute("SELECT * FROM channels WHERE active = 1 AND weekly_report = 1 AND company_id = ?", (company_id,))]:
        subject, body = text_for_lang(channel["lang"])
        try:
            send_one(channel, subject, body, {"report": True})
            status, sent = "report sent", sent + 1
        except NotConfigured as exc:
            status = "not configured: " + str(exc)[:120]
        except Exception as exc:
            status = "failed: " + str(exc)[:120]
        conn.execute("UPDATE channels SET last_status = ?, last_attempt = ? WHERE id = ?", (status, now(), channel["id"]))
    return sent
