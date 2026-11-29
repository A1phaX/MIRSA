from conftest import login, send


# ---------------- sign-in and roles ----------------
def test_health_is_public(client):
    assert client.get("/api/v1/health").json()["status"] == "ok"


def test_login_wrong_password(client):
    r = client.post("/api/v1/auth/login", json={"username": "admin", "password": "nope"})
    assert r.status_code == 401
    assert "Incorrect" in r.json()["detail"]


def test_unknown_user_gets_same_error(client):
    r = client.post("/api/v1/auth/login", json={"username": "ghost", "password": "whatever"})
    assert r.status_code == 401 and "Incorrect username or password" in r.json()["detail"]


def test_login_throttled_after_five_failures(client):
    for _ in range(5):
        client.post("/api/v1/auth/login", json={"username": "admin", "password": "bad"})
    assert client.post("/api/v1/auth/login", json={"username": "admin", "password": "admin-password-123"}).status_code == 429


def test_protected_routes_need_a_token(client):
    for path in ("/api/v1/events", "/api/v1/alerts", "/api/v1/incidents", "/api/v1/rules", "/api/v1/containment", "/api/v1/stats/overview"):
        assert client.get(path).status_code == 401, path


def test_garbage_token_rejected(client):
    assert client.get("/api/v1/events", headers={"Authorization": "Bearer abc.def.ghi"}).status_code == 401


def test_passwords_are_not_stored_in_plain_text(client, admin):
    from app.db import session
    with session() as conn:
        stored = conn.execute("SELECT password_hash FROM users WHERE username='admin'").fetchone()[0]
    assert stored.startswith("scrypt$") and "admin-password-123" not in stored


def test_short_password_rejected(client, admin):
    r = client.post("/api/v1/users", json={"username": "bob", "password": "short", "role": "viewer"}, headers=admin)
    assert r.status_code == 422


def test_only_admin_manages_users(client, analyst):
    r = client.post("/api/v1/users", json={"username": "bob", "password": "long-enough-pw", "role": "viewer"}, headers=analyst)
    assert r.status_code == 403
    assert client.get("/api/v1/users", headers=analyst).status_code == 403


def test_disabled_user_is_locked_out_immediately(client, admin, analyst):
    assert client.get("/api/v1/auth/me", headers=analyst).status_code == 200
    client.delete("/api/v1/users/ana", headers=admin)
    assert client.get("/api/v1/auth/me", headers=analyst).status_code == 401


def test_change_password(client, admin):
    r = client.post("/api/v1/auth/password", json={"current_password": "admin-password-123", "new_password": "a-brand-new-password"}, headers=admin)
    assert r.status_code == 200
    # the old session is ended by a password change; the response carries a fresh token
    assert client.get("/api/v1/auth/me", headers=admin).status_code == 401
    fresh = {"Authorization": "Bearer " + r.json()["access_token"]}
    assert client.get("/api/v1/auth/me", headers=fresh).status_code == 200
    assert client.post("/api/v1/auth/login", json={"username": "admin", "password": "a-brand-new-password"}).status_code == 200
    client.post("/api/v1/auth/password", json={"current_password": "a-brand-new-password", "new_password": "admin-password-123"}, headers=fresh)


# ---------------- agents and ingestion ----------------
def test_ingest_needs_valid_key(client):
    body = {"title": "Failed Login Attempt", "severity": "Medium", "source": "1.2.3.4", "target": "admin"}
    assert client.post("/api/v1/ingest/events", json=body).status_code == 401
    assert client.post("/api/v1/ingest/events", json=body, headers={"X-API-Key": "mirsa_wrong"}).status_code == 401


def test_user_token_cannot_ingest(client, admin):
    body = {"title": "x", "severity": "Low", "source": "1.2.3.4", "target": "admin"}
    assert client.post("/api/v1/ingest/events", json=body, headers=admin).status_code == 401


def test_revoked_agent_key_stops_working(client, admin, agent):
    send(client, agent, "Firewall Activity", "Low", category="Network")
    client.delete("/api/v1/agents/test-agent", headers=admin)
    r = client.post("/api/v1/ingest/events", headers=agent, json={"title": "x", "severity": "Low", "source": "1.1.1.1", "target": "a"})
    assert r.status_code == 401


def test_agent_key_is_shown_once_and_hash_stored(client, admin):
    r = client.post("/api/v1/agents", json={"name": "edge-1"}, headers=admin)
    key = r.json()["api_key"]
    assert key.startswith("mirsa_")
    listing = client.get("/api/v1/agents", headers=admin).json()
    assert all("api_key" not in a and "key_hash" not in a for a in listing)


def test_validation_rejects_bad_events(client, agent):
    bad = [{"title": "", "severity": "Low", "source": "a", "target": "b"},
           {"title": "x", "severity": "Extreme", "source": "a", "target": "b"},
           {"title": "x" * 500, "severity": "Low", "source": "a", "target": "b"}]
    for body in bad:
        assert client.post("/api/v1/ingest/events", json=body, headers=agent).status_code == 422


def test_batch_ingest(client, agent):
    events = [{"title": "Firewall Activity", "severity": "Low", "source": "9.9.9." + str(i), "target": "FW-01"} for i in range(1, 6)]
    r = client.post("/api/v1/ingest/batch", json={"events": events}, headers=agent)
    assert r.json()["accepted"] == 5


# ---------------- detection ----------------
def test_critical_event_raises_alert(client, admin, agent):
    send(client, agent, "Administrative Change", "Critical", target="SERVER-01", category="Configuration")
    alerts = client.get("/api/v1/alerts", headers=admin).json()
    assert alerts["total"] == 1 and alerts["items"][0]["severity"] == "Critical"


def test_brute_force_rule_fires_once(client, admin, agent):
    for _ in range(4):
        send(client, agent, "Failed Login Attempt")
    assert client.get("/api/v1/alerts", headers=admin).json()["total"] == 0
    send(client, agent, "Failed Login Attempt")
    alerts = client.get("/api/v1/alerts", headers=admin).json()
    assert alerts["total"] == 1 and alerts["items"][0]["title"] == "Possible brute force"
    send(client, agent, "Failed Login Attempt")   # cooldown: same source, same window
    assert client.get("/api/v1/alerts", headers=admin).json()["total"] == 1
    detail = client.get("/api/v1/alerts/" + str(alerts["items"][0]["id"]), headers=admin).json()
    assert len(detail["evidence"]) == 5


def test_brute_force_is_counted_per_source(client, admin, agent):
    for i in range(3):
        send(client, agent, "Failed Login Attempt", source="10.1.1.1")
        send(client, agent, "Failed Login Attempt", source="10.2.2.2")
    assert client.get("/api/v1/alerts", headers=admin).json()["total"] == 0


def test_disabled_rule_does_not_fire(client, admin, agent):
    client.patch("/api/v1/rules/r-brute", json={"enabled": False}, headers=admin)
    for _ in range(6):
        send(client, agent, "Failed Login Attempt")
    assert client.get("/api/v1/alerts", headers=admin).json()["total"] == 0


def test_custom_rule(client, admin, agent):
    r = client.post("/api/v1/rules", json={"name": "Two firewall hits", "event_title": "Firewall Activity", "threshold": 2,
                                           "window_sec": 60, "group_by": "source", "severity": "Medium"}, headers=admin)
    assert r.status_code == 201
    send(client, agent, "Firewall Activity", "Low", category="Network")
    send(client, agent, "Firewall Activity", "Low", category="Network")
    assert client.get("/api/v1/alerts", headers=admin).json()["items"][0]["title"] == "Two firewall hits"


def test_rule_management_is_admin_only(client, analyst, viewer):
    body = {"name": "x", "event_title": "y", "threshold": 2, "window_sec": 60}
    assert client.post("/api/v1/rules", json=body, headers=analyst).status_code == 403
    assert client.patch("/api/v1/rules/r-brute", json={"enabled": False}, headers=analyst).status_code == 403
    assert client.get("/api/v1/rules", headers=viewer).status_code == 200


def test_builtin_rule_cannot_be_deleted(client, admin):
    assert client.delete("/api/v1/rules/r-brute", headers=admin).status_code == 409


# ---------------- alerts ----------------
def _brute_force(client, agent, source="203.0.113.77"):
    for _ in range(5):
        send(client, agent, "Failed Login Attempt", source=source)


def test_resolving_alert_needs_outcome(client, admin, agent, analyst):
    _brute_force(client, agent)
    alert_id = client.get("/api/v1/alerts", headers=admin).json()["items"][0]["id"]
    assert client.patch("/api/v1/alerts/" + str(alert_id), json={"status": "Resolved"}, headers=analyst).status_code == 422
    r = client.patch("/api/v1/alerts/" + str(alert_id), json={"status": "Resolved", "outcome": "False positive", "notes": "test user"}, headers=analyst)
    assert r.status_code == 200 and r.json()["outcome"] == "False positive" and r.json()["resolved_by"] == "ana"
    r = client.patch("/api/v1/alerts/" + str(alert_id), json={"status": "Open"}, headers=analyst)
    assert r.json()["outcome"] is None


def test_viewer_cannot_change_alerts(client, admin, agent, viewer):
    _brute_force(client, agent)
    alert_id = client.get("/api/v1/alerts", headers=admin).json()["items"][0]["id"]
    assert client.patch("/api/v1/alerts/" + str(alert_id), json={"status": "Investigating"}, headers=viewer).status_code == 403


def test_event_search_is_injection_safe(client, admin, agent):
    send(client, agent, "Firewall Activity", "Low", category="Network")
    r = client.get("/api/v1/events", params={"q": "'; DROP TABLE events; --"}, headers=admin)
    assert r.status_code == 200 and r.json()["total"] == 0
    assert client.get("/api/v1/events", headers=admin).json()["total"] == 1


# ---------------- incidents, playbook, containment ----------------
def _case(client, admin, agent):
    _brute_force(client, agent)
    alert_id = client.get("/api/v1/alerts", headers=admin).json()["items"][0]["id"]
    r = client.post("/api/v1/incidents", json={"alert_id": alert_id}, headers=admin)
    assert r.status_code == 201
    return r.json()


def test_case_gets_playbook(client, admin, agent):
    case = _case(client, admin, agent)
    kinds = [(s["kind"], s["value"]) for s in case["playbook"]]
    assert ("block-ip", "203.0.113.77") in kinds and ("disable-account", "admin") in kinds
    assert sum(1 for k, _ in kinds if k == "manual") == 3
    assert case["playbook"][-1]["kind"] == "manual"   # manual steps come last


def test_analyst_cannot_approve_containment_but_admin_can(client, admin, agent, analyst):
    case = _case(client, admin, agent)
    step = next(s for s in case["playbook"] if s["kind"] == "block-ip")
    url = "/api/v1/incidents/" + str(case["id"]) + "/steps/" + str(step["id"]) + "/apply"
    assert client.post(url, headers=analyst).status_code == 403
    assert client.get("/api/v1/containment", headers=admin).json()["block-ip"] == []
    assert client.post(url, headers=admin).status_code == 200
    assert client.get("/api/v1/containment", headers=admin).json()["block-ip"][0]["key"] == "203.0.113.77"


def test_analyst_can_do_manual_steps(client, admin, agent, analyst):
    case = _case(client, admin, agent)
    step = next(s for s in case["playbook"] if s["kind"] == "manual")
    r = client.post("/api/v1/incidents/" + str(case["id"]) + "/steps/" + str(step["id"]) + "/apply", headers=analyst)
    assert r.status_code == 200 and r.json()["progress"].startswith("1 of")


def test_blocked_address_events_are_neutralised(client, admin, agent):
    case = _case(client, admin, agent)
    step = next(s for s in case["playbook"] if s["kind"] == "block-ip")
    client.post("/api/v1/incidents/" + str(case["id"]) + "/steps/" + str(step["id"]) + "/apply", headers=admin)
    alerts_before = client.get("/api/v1/alerts", headers=admin).json()["total"]
    for _ in range(6):
        ev = send(client, agent, "Failed Login Attempt", "Medium", source="203.0.113.77")
    assert ev["title"] == "Connection Blocked" and ev["severity"] == "Low" and ev["blocked"] == 1
    send(client, agent, "Administrative Change", "Critical", source="203.0.113.77", target="SERVER-01", category="Configuration")
    assert client.get("/api/v1/alerts", headers=admin).json()["total"] == alerts_before


def test_undo_containment_marks_step_not_done(client, admin, agent):
    case = _case(client, admin, agent)
    step = next(s for s in case["playbook"] if s["kind"] == "block-ip")
    client.post("/api/v1/incidents/" + str(case["id"]) + "/steps/" + str(step["id"]) + "/apply", headers=admin)
    assert client.delete("/api/v1/containment/block-ip/203.0.113.77", headers=admin).status_code == 200
    detail = client.get("/api/v1/incidents/" + str(case["id"]), headers=admin).json()
    assert next(s for s in detail["playbook"] if s["kind"] == "block-ip")["done"] is False
    assert any("Reverted" in t["text"] for t in detail["timeline"])
    assert client.delete("/api/v1/containment/block-ip/203.0.113.77", headers=admin).status_code == 404


def test_isolating_a_host(client, admin, agent):
    client.put("/api/v1/ingest/assets", json={"name": "SERVER-01", "type": "Server", "ip": "10.0.0.11"}, headers=agent)
    for _ in range(5):
        send(client, agent, "Failed Login Attempt", source="203.0.113.5", target="SERVER-01")
    alert_id = client.get("/api/v1/alerts", headers=admin).json()["items"][0]["id"]
    case = client.post("/api/v1/incidents", json={"alert_id": alert_id}, headers=admin).json()
    step = next(s for s in case["playbook"] if s["kind"] == "isolate-host")
    assert step["value"] == "SERVER-01"
    client.post("/api/v1/incidents/" + str(case["id"]) + "/steps/" + str(step["id"]) + "/apply", headers=admin)
    status = lambda: client.get("/api/v1/assets", headers=admin).json()[0]["status"]
    assert status() == "Isolated"
    client.put("/api/v1/ingest/assets", json={"name": "SERVER-01", "type": "Server", "ip": "10.0.0.11", "status": "Online"}, headers=agent)
    assert status() == "Isolated"   # an agent report must not undo an isolation
    client.delete("/api/v1/containment/isolate-host/SERVER-01", headers=admin)
    assert status() == "Online"


def test_block_ip_manual_validation(client, admin, analyst):
    assert client.post("/api/v1/containment/block-ip", json={"ip": "not-an-ip"}, headers=admin).status_code == 422
    assert client.post("/api/v1/containment/block-ip", json={"ip": "198.51.100.9"}, headers=analyst).status_code == 403
    assert client.post("/api/v1/containment/block-ip", json={"ip": "198.51.100.9"}, headers=admin).status_code == 201


def test_resolve_case_and_report(client, admin, agent, analyst):
    case = _case(client, admin, agent)
    url = "/api/v1/incidents/" + str(case["id"])
    assert client.patch(url, json={"status": "Resolved"}, headers=analyst).status_code == 422
    r = client.patch(url, json={"status": "Resolved", "outcome": "Confirmed threat - contained", "notes": "blocked"}, headers=analyst)
    assert r.json()["status"] == "Resolved" and all(a["status"] == "Resolved" for a in r.json()["alerts"])
    report = client.get(url + "/report", headers=admin).text
    assert "CASE REPORT" in report and "Confirmed threat - contained" in report and "TIMELINE" in report
    step = case["playbook"][0]
    assert client.post(url + "/steps/" + str(step["id"]) + "/apply", headers=admin).status_code == 409   # resolved cases are closed
    r = client.patch(url, json={"status": "Investigating"}, headers=analyst)
    assert r.json()["outcome"] is None and r.json()["alerts"][0]["status"] == "Investigating"


def test_new_alert_joins_open_case(client, admin, agent):
    case = _case(client, admin, agent)
    send(client, agent, "Administrative Change", "Critical", source="203.0.113.77", target="SERVER-01", category="Configuration")
    detail = client.get("/api/v1/incidents/" + str(case["id"]), headers=admin).json()
    assert len(detail["alerts"]) == 2 and detail["severity"] == "Critical"


def test_notes(client, admin, agent, analyst, viewer):
    case = _case(client, admin, agent)
    url = "/api/v1/incidents/" + str(case["id"]) + "/notes"
    assert client.post(url, json={"text": "called the user"}, headers=viewer).status_code == 403
    r = client.post(url, json={"text": "called the user"}, headers=analyst)
    assert any(t["text"] == "Note: called the user" and t["actor"] == "ana" for t in r.json()["timeline"])


# ---------------- stats, audit, live feed ----------------
def test_stats_overview(client, admin, agent):
    _brute_force(client, agent)
    s = client.get("/api/v1/stats/overview", headers=admin).json()
    assert s["events_total"] == 5 and s["alerts_unresolved"] == 1 and len(s["events_hourly"]) == 24
    assert sum(h["count"] for h in s["events_hourly"]) == 5


def test_audit_log_records_actions_and_is_admin_only(client, admin, analyst, agent):
    client.post("/api/v1/containment/block-ip", json={"ip": "198.51.100.9"}, headers=admin)
    log = client.get("/api/v1/audit", headers=admin).json()
    assert any(e["action"] == "containment.apply" and e["actor"] == "admin" for e in log)
    assert any(e["action"] == "login.ok" for e in log)
    assert client.get("/api/v1/audit", headers=analyst).status_code == 403


def test_websocket_pushes_new_events(client, admin, agent):
    token = admin["Authorization"].split()[1]
    with client.websocket_connect("/ws?token=" + token) as ws:
        assert ws.receive_json()["type"] == "hello"
        send(client, agent, "Firewall Activity", "Low", category="Network")
        message = ws.receive_json()
        assert message["type"] == "event.created" and message["data"]["title"] == "Firewall Activity"


def test_websocket_rejects_bad_token(client):
    import pytest
    from starlette.websockets import WebSocketDisconnect
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws?token=bad") as ws:
            ws.receive_json()


def test_many_concurrent_requests(client, admin, agent):
    """Regression: connections cross worker threads, and writes from many threads must not fail or get lost."""
    from concurrent.futures import ThreadPoolExecutor

    def one(i):
        return client.post("/api/v1/ingest/events", headers=agent, json={
            "title": "Firewall Activity", "severity": "Low", "source": "9.9.%d.%d" % (i // 250, i % 250 + 1), "target": "FW-01", "category": "Network"}).status_code

    with ThreadPoolExecutor(max_workers=16) as pool:
        codes = list(pool.map(one, range(120)))
    assert set(codes) == {201}
    assert client.get("/api/v1/events", headers=admin, params={"limit": 1}).json()["total"] == 120


def test_case_from_internal_host_alert_still_targets_the_attacker(client, admin, agent):
    """An alert whose source is our own host (data leaving) must still produce a block step for the outside address."""
    client.put("/api/v1/ingest/assets", json={"name": "SERVER-01", "type": "Server", "ip": "10.0.0.11"}, headers=agent)
    _brute_force(client, agent, source="203.0.113.77")
    for _ in range(2):
        send(client, agent, "Suspicious Network Connection", "High", source="10.0.0.11", target="203.0.113.77", category="Network")
    exfil = next(a for a in client.get("/api/v1/alerts", headers=admin).json()["items"] if a["title"] == "Possible data exfiltration")
    case = client.post("/api/v1/incidents", json={"alert_id": exfil["id"]}, headers=admin).json()
    assert case["source"] == "203.0.113.77"
    assert len(case["alerts"]) == 2   # brute force from the same outside address was pulled in
    kinds = {(s["kind"], s["value"]) for s in case["playbook"]}
    assert ("block-ip", "203.0.113.77") in kinds and ("isolate-host", "SERVER-01") in kinds and ("disable-account", "admin") in kinds
