"""v1.12: two-step sign-in, session revocation, password policy, alert delivery, reports, installer, enforcement, backups."""
import hashlib
import hmac
import json
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from conftest import login, send
from test_companies import make_owner, onboard


@pytest.fixture
def receiver():
    """A tiny local web server that records what MIRSA posts to it."""
    got = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            got.append({"path": self.path, "body": body, "headers": dict(self.headers)})
            self.send_response(200); self.end_headers(); self.wfile.write(b"{}")
        def log_message(self, *a): pass

    server = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % server.server_port, got
    server.shutdown()


# ---------------- sign-in security ----------------
def test_two_step_signin_flow(client, admin):
    from app import totp
    setup = client.post("/api/v1/auth/2fa/setup", headers=admin).json()
    secret = setup["secret"]
    assert setup["uri"].startswith("otpauth://totp/")
    assert client.post("/api/v1/auth/2fa/enable", json={"code": "000000"}, headers=admin).status_code == 400
    code = totp._code(secret, int(time.time() // 30))
    assert client.post("/api/v1/auth/2fa/enable", json={"code": code}, headers=admin).status_code == 200
    # password alone is no longer enough
    r = client.post("/api/v1/auth/login", json={"username": "admin", "password": "admin-password-123"})
    assert r.status_code == 401 and r.json()["detail"] == "OTP_REQUIRED"
    bad = client.post("/api/v1/auth/login", json={"username": "admin", "password": "admin-password-123", "otp": "123456"})
    assert bad.status_code == 401 and "code" in bad.json()["detail"]
    ok = client.post("/api/v1/auth/login", json={"username": "admin", "password": "admin-password-123", "otp": code})
    assert ok.status_code == 200 and ok.json()["user"]["two_step"] is True
    # turning it off needs the password and a code
    token = {"Authorization": "Bearer " + ok.json()["access_token"]}
    assert client.post("/api/v1/auth/2fa/disable", json={"password": "wrong", "code": code}, headers=token).status_code == 400
    assert client.post("/api/v1/auth/2fa/disable", json={"password": "admin-password-123", "code": code}, headers=token).status_code == 200
    assert client.post("/api/v1/auth/login", json={"username": "admin", "password": "admin-password-123"}).status_code == 200


def test_totp_matches_rfc_6238_vector():
    import base64
    from app import totp
    secret = base64.b32encode(b"12345678901234567890").decode().rstrip("=")
    assert totp._code(secret, 59 // 30) == "287082"
    assert totp.verify(secret, "287082", at=59)
    assert not totp.verify(secret, "287082", at=59 + 300)


def test_logout_ends_old_tokens(client, admin):
    assert client.get("/api/v1/auth/me", headers=admin).status_code == 200
    assert client.post("/api/v1/auth/logout", headers=admin).status_code == 200
    assert client.get("/api/v1/auth/me", headers=admin).status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "admin", "password": "admin-password-123"}).status_code == 200


def test_password_policy(client, admin):
    for bad in ("1234567890", "password123", "aaaaaaaaaaaa"):
        r = client.post("/api/v1/users", json={"username": "newbie", "password": bad, "role": "viewer"}, headers=admin)
        assert r.status_code == 422, bad
    r = client.post("/api/v1/users", json={"username": "newbie", "password": "a-solid-pass-77", "role": "viewer"}, headers=admin)
    assert r.status_code == 201


def test_security_headers_and_no_store(client):
    r = client.get("/api/v1/health")
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["cache-control"] == "no-store"
    assert "commit" in r.json()


def test_rate_limit_on_contact_form(client):
    body = {"name": "Sam", "email": "sam@example.com", "message": "hi"}
    codes = [client.post("/api/v1/public/contact", json=body).status_code for _ in range(7)]
    assert codes[:5] == [201] * 5 and codes[-1] == 429
    from app import security
    security._hits.clear()


# ---------------- contact requests ----------------
def test_contact_form_creates_lead_and_ignores_bots(client, admin):
    from app import security
    security._hits.clear()
    assert client.post("/api/v1/public/contact", json={"name": "Lina", "email": "lina@example.com", "company": "Dune Co", "message": "demo please"}).status_code == 201
    assert client.post("/api/v1/public/contact", json={"name": "Bot", "email": "b@example.com", "website": "http://spam"}).status_code == 201
    leads = client.get("/api/v1/leads", headers=make_owner(client, admin)).json()
    assert [l["name"] for l in leads] == ["Lina"]
    assert client.get("/api/v1/leads", headers=admin).status_code == 403   # staff are not the owner
    security._hits.clear()


# ---------------- alert delivery ----------------
def test_alert_goes_to_webhook_with_guidance_and_signature(client, admin, receiver):
    url, got = receiver
    r = client.post("/api/v1/channels", json={"kind": "webhook", "target": url + "/hook", "secret": "s3cret", "min_severity": "High", "lang": "es"}, headers=admin)
    assert r.status_code == 201 and "secret" not in r.json() and r.json()["has_secret"]
    agent = {"X-API-Key": client.post("/api/v1/agents", json={"name": "t1"}, headers=admin).json()["api_key"]}
    send(client, agent, "Failed Login Attempt", severity="Medium")          # below the threshold: nothing sent
    assert got == []
    send(client, agent, "Unauthorized Access Attempt", severity="Critical")
    assert len(got) == 1
    body = got[0]["body"]
    expected = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    assert {k.lower(): v for k, v in got[0]["headers"].items()}["x-mirsa-signature"] == expected
    text = json.loads(body)["text"]
    assert "Alerta MIRSA" in text and "Qué hacer" in text          # Spanish, with next steps
    assert client.get("/api/v1/channels", headers=admin).json()[0]["last_status"] == "sent"


def test_quiet_hours_hold_back_everything_but_critical():
    from app import notify
    base = {"quiet_start": 22, "quiet_end": 6, "tz_offset_min": 0, "active": 1, "min_severity": "Low"}
    night = datetime(2026, 1, 1, 23, 30, tzinfo=timezone.utc)
    noon = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    assert not notify.wants(base, {"severity": "High"}, night)
    assert notify.wants(base, {"severity": "Critical"}, night)
    assert notify.wants(base, {"severity": "High"}, noon)
    assert notify.in_quiet_hours({**base, "tz_offset_min": 180}, datetime(2026, 1, 1, 20, 0, tzinfo=timezone.utc))   # 23:00 local


def test_private_webhook_addresses_refused_when_not_in_test_mode(monkeypatch):
    from app import config, notify
    monkeypatch.setattr(config, "ALLOW_PRIVATE_WEBHOOKS", False)
    for url in ("http://example.com/x", "https://127.0.0.1/x", "https://localhost/x", "https://169.254.169.254/latest"):
        with pytest.raises(ValueError):
            notify.check_public_url(url)


def test_channel_validation_and_isolation(client, admin):
    owner = make_owner(client, admin)
    cid, client_headers, _ = onboard(client, owner, "Acme")
    assert client.post("/api/v1/channels", json={"kind": "email", "target": "nope"}, headers=admin).status_code == 422
    assert client.post("/api/v1/client/channels", json={"kind": "telegram", "target": "12", "secret": "x"}, headers=client_headers).status_code == 422
    made = client.post("/api/v1/client/channels", json={"kind": "email", "target": "boss@acme.example", "lang": "ar"}, headers=client_headers)
    assert made.status_code == 201
    # staff channels (company 0) never show the client's channel, and an admin cannot touch client channels
    assert client.get("/api/v1/channels", headers=admin).json() == []
    assert client.get("/api/v1/channels", params={"company_id": cid}, headers=admin).status_code == 403
    assert client.get("/api/v1/channels", params={"company_id": cid}, headers=owner).json()[0]["target"] == "boss@acme.example"
    cid2, other, _ = onboard(client, owner, "Globex")
    assert client.delete("/api/v1/client/channels/" + str(made.json()["id"]), headers=other).status_code == 404
    # no mail server is set up in tests: the test button says so plainly instead of failing silently
    r = client.post("/api/v1/client/channels/" + str(made.json()["id"]) + "/test", headers=client_headers)
    assert r.status_code == 200 and "not configured" in r.json()["status"]


def test_telegram_and_whatsapp_messages(client, admin, receiver, monkeypatch):
    url, got = receiver
    monkeypatch.setenv("MIRSA_TELEGRAM_BASE", url)
    monkeypatch.setenv("MIRSA_TWILIO_BASE", url)
    tg = client.post("/api/v1/channels", json={"kind": "telegram", "target": "123456789", "secret": "111:AAA", "min_severity": "Low"}, headers=admin).json()
    wa = client.post("/api/v1/channels", json={"kind": "whatsapp", "target": "+97312345678", "secret": "ACxxx:tok:+14155238886", "min_severity": "Low", "lang": "ar"}, headers=admin).json()
    assert client.post("/api/v1/channels/%d/test" % tg["id"], headers=admin).json()["ok"]
    assert client.post("/api/v1/channels/%d/test" % wa["id"], headers=admin).json()["ok"]
    paths = [g["path"] for g in got]
    assert "/bot111:AAA/sendMessage" in paths and "/2010-04-01/Accounts/ACxxx/Messages.json" in paths
    wa_req = [g for g in got if "Messages.json" in g["path"]][0]
    assert b"whatsapp%3A%2B97312345678" in wa_req["body"] and wa_req["headers"]["Authorization"].startswith("Basic ")


# ---------------- reports ----------------
def test_client_report_has_no_addresses_and_share_link_can_be_revoked(client, admin):
    owner = make_owner(client, admin)
    cid, headers, agent = onboard(client, owner, "Acme")
    send(client, agent, "Unauthorized Access Attempt", severity="Critical", source="198.51.100.77")
    report = client.get("/api/v1/client/report", headers=headers).json()
    assert report["company"] == "Acme" and report["alerts"]["open"] == 1 and report["events"]["total"] == 1
    assert {a["key"] for a in report["attention"]} >= {"critical_open"} and report["next_actions"][0]["kind"] == "unauthorized"
    link = client.post("/api/v1/client/report-link", headers=headers).json()
    public = client.get("/api/v1/public/report/" + link["token"])
    assert public.status_code == 200 and public.json()["company"] == "Acme"
    assert "198.51.100.77" not in public.text and "top_events" not in public.json()
    assert client.delete("/api/v1/client/report-link", headers=headers).status_code == 200
    assert client.get("/api/v1/public/report/" + link["token"]).status_code == 404
    assert client.get("/api/v1/public/report/nonsense").status_code == 404
    assert client.get("/api/v1/client/report", headers=admin).status_code == 403


def test_report_text_is_translated():
    from app.reports import render_text
    rep = {"company": "Acme", "period_days": 7, "status": {"score": 88}, "events": {"total": 40, "change_pct": 30},
           "alerts": {"raised": 3, "resolved": 2, "open": 1}, "attention": [{"key": "high_open", "n": 1}], "next_actions": []}
    subject, body = render_text(rep, "ar")
    assert "الملخص الأمني الأسبوعي" in subject and "88%" in subject and "أعلى بنسبة 30%" in body
    assert "up 30%" in render_text(rep, "en")[1] and "hausse" in render_text(rep, "fr")[1]


def test_weekly_report_goes_out_once_a_week(client, admin, receiver):
    from app.db import session
    from app.routers.ops import run_weekly_reports
    url, got = receiver
    owner = make_owner(client, admin)
    cid, headers, _ = onboard(client, owner, "Acme")
    client.post("/api/v1/client/channels", json={"kind": "webhook", "target": url + "/weekly", "weekly_report": True}, headers=headers)
    assert run_weekly_reports() == 0                       # company is brand new: first report after a week
    with session() as conn:
        conn.execute("UPDATE companies SET created = '2020-01-01T00:00:00.000000Z' WHERE id = ?", (cid,))
    assert run_weekly_reports() == 1 and len(got) == 1
    assert run_weekly_reports() == 0                       # not again the same week
    assert client.post("/api/v1/companies/%d/report/send" % cid, headers=owner).json()["sent"] == 1


def test_client_can_report_phishing_and_it_becomes_an_alert(client, admin):
    owner = make_owner(client, admin)
    cid, headers, _ = onboard(client, owner, "Acme")
    r = client.post("/api/v1/client/report-phishing", json={"subject": "Your account is locked", "sender": "it-support@evil.example"}, headers=headers)
    assert r.status_code == 201
    alerts = client.get("/api/v1/client/alerts", headers=headers).json()
    assert alerts[0]["title"] == "Phishing email reported"
    assert client.get("/api/v1/alerts", params={"company_id": cid}, headers=owner).json()["total"] == 1


# ---------------- guidance ----------------
def test_guidance_is_public_and_complete():
    from app import guidance
    data = guidance.everything()
    for name, entry in data["kinds"].items():
        for lang in ("en", "ar", "es", "fr"):
            assert entry["title"][lang] and entry["what"][lang] and entry["why"][lang] and len(entry["steps"][lang]) >= 3, (name, lang)
        assert len({len(entry["steps"][l]) for l in ("en", "ar", "es", "fr")}) == 1
    assert guidance.guidance("Possible brute force", "High", "Rule", "fr")["urgency"] == "Agissez aujourd'hui"


def test_guidance_endpoint(client):
    assert "brute_force" in client.get("/api/v1/guidance").json()["kinds"]


# ---------------- installer and enforcement ----------------
def test_installer_script_and_agent_download(client, admin):
    script = client.get("/api/v1/install.sh")
    assert script.status_code == 200 and script.text.startswith("#!/bin/sh") and 'URL="http://testserver"' in script.text
    assert "MIRSA_KEY" in script.text and "__URL__" not in script.text
    agent = client.get("/api/v1/agent.py")
    assert agent.status_code == 200 and "def " in agent.text
    assert "install.sh" in client.get("/api/v1/install-command", headers=admin).json()["command"]


def test_enforcement_wanted_and_reported(client, admin):
    owner = make_owner(client, admin)
    agent = {"X-API-Key": client.post("/api/v1/agents", json={"name": "edge1"}, headers=admin).json()["api_key"]}
    client.post("/api/v1/containment/block-ip", json={"ip": "203.0.113.9"}, headers=admin)
    wanted = client.get("/api/v1/ingest/enforcement", headers=agent).json()["items"]
    assert wanted == [{"type": "block-ip", "key": "203.0.113.9"}]
    assert client.post("/api/v1/ingest/enforcement", json={"items": [{"type": "block-ip", "key": "203.0.113.9", "state": "enforced"}]}, headers=agent).status_code == 200
    seen = client.get("/api/v1/enforcement", headers=admin).json()
    assert seen[0]["state"] == "enforced" and seen[0]["agent"] == "edge1"
    # client agents never receive platform controls
    cid, _, cagent = onboard(client, owner, "Acme")
    assert client.get("/api/v1/ingest/enforcement", headers=cagent).json()["items"] == []
    assert client.post("/api/v1/ingest/enforcement", json={"items": [{"type": "block-ip", "key": "x", "state": "hacked"}]}, headers=agent).status_code == 422


# ---------------- backups and status ----------------
def test_backup_download_is_a_real_database(client, admin, tmp_path):
    import sqlite3
    owner = make_owner(client, admin)
    r = client.get("/api/v1/admin/backup", headers=owner)
    assert r.status_code == 200 and r.content.startswith(b"SQLite format 3")
    copy = tmp_path / "b.db"; copy.write_bytes(r.content)
    assert sqlite3.connect(copy).execute("SELECT COUNT(*) FROM users").fetchone()[0] >= 1
    assert client.get("/api/v1/admin/backup", headers=admin).status_code == 403
    status = client.get("/api/v1/admin/status", headers=owner).json()
    assert status["version"] == "1.13" and "persistent_storage" in status


def test_backups_are_pruned(tmp_path):
    from app.routers.ops import make_backup, prune_backups
    import os
    for i in range(4):
        path = make_backup(str(tmp_path)); os.rename(path, str(tmp_path / ("mirsa-2020010%d-000000.db" % i)))
    prune_backups(str(tmp_path), 2)
    assert len(os.listdir(tmp_path)) == 2
