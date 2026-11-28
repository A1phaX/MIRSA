# MIRSA Backend

Python API for MIRSA: event ingestion from monitoring agents, a server-side detection rules
engine, alerts, incident cases with response playbooks, containment controls with an audit
trail, real sign-in with roles, and a live WebSocket feed.

**Stack:** FastAPI + SQLite (one file, no setup). The database code is in `app/db.py` and
`app/services.py`, so moving to PostgreSQL later means changing those two files only.

## Run it (macOS / Linux)

Needs Python 3.10 or newer.

```bash
cd MIRSA/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

export MIRSA_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
export MIRSA_ADMIN_PASSWORD="choose-a-long-password"    # optional; otherwise one is printed on first start
uvicorn app.main:app --reload
```

Then open:

* **http://localhost:8000/docs** - interactive API docs. You can try every endpoint here.
* **http://localhost:8000/** - the MIRSA website (landing page).
* **http://localhost:8000/login.html** - sign in (owner, staff and client companies).
* **http://localhost:8000/app.html** - the simulated demo dashboard (the `frontend` folder is served by the backend).

First start creates the user `admin`. Keep `MIRSA_SECRET` the same between restarts, or
everyone is signed out each time.

## Try it in 2 minutes

1. In `/docs`, run **POST /api/v1/auth/login** with `admin` and your password. Copy the
   `access_token`, click **Authorize** (top right) and paste it.
2. Run **POST /api/v1/agents** with `{"name": "demo-agent"}`. Copy the `api_key`. It is shown once.
3. Play a simulated attack through the real API:
   ```bash
   python agent/demo_attack.py --url http://localhost:8000 --key mirsa_...
   ```
   Every event is labelled `[demo]`. Brute force and exfiltration rules fire and alerts appear.
4. **GET /api/v1/alerts**, then **POST /api/v1/incidents** with an `alert_id` to open a case.
   The case comes with a playbook (block address, isolate host, disable account, manual steps).
5. Approve a step: **POST /api/v1/incidents/{id}/steps/{step_id}/apply**. Run the demo again.
   Events from the blocked address now arrive as "Connection Blocked" and raise no alerts.
6. Resolve the case with **PATCH /api/v1/incidents/{id}** (`status`, `outcome`, `notes`), then
   download **GET /api/v1/incidents/{id}/report**.

## Monitor a real machine

Copy `agent/mirsa_agent.py` to the machine. It only reads a log and sends events. It uses only
the Python standard library.

```bash
python mirsa_agent.py --url http://YOUR-SERVER:8000 --key mirsa_... --log /var/log/auth.log --follow
```

It understands SSH failed and accepted logins and sudo failures and commands, sends a
heartbeat so the machine appears under Assets, retries when the server is unreachable, and
handles log rotation. Add more patterns in the `PATTERNS` list at the top of the file.

## Who can do what (enforced on the server)

| Role | Can do |
|------|--------|
| viewer | read events, alerts, cases, assets, rules, statistics |
| analyst | everything a viewer can, plus change alerts, open and update cases, add notes, do manual playbook steps |
| admin | everything, plus approve or undo containment, manage rules, users and agent keys, read the audit log |

Agents authenticate separately with an API key (`X-API-Key` header) and can only send events
and asset health. A user token cannot ingest events.

## Main endpoints (all under `/api/v1`)

| | |
|---|---|
| `POST /auth/login`, `GET /auth/me`, `POST /auth/password` | sign in, current user, change password |
| `GET/POST /users`, `DELETE /users/{name}` | admin: manage users |
| `POST /agents`, `GET /agents`, `DELETE /agents/{name}` | admin: agent keys |
| `POST /ingest/events`, `POST /ingest/batch`, `PUT /ingest/assets` | agents send data |
| `GET /events`, `GET /alerts`, `GET /alerts/{id}`, `PATCH /alerts/{id}` | read and triage |
| `GET /assets`, `GET /stats/overview` | inventory and dashboard numbers |
| `GET/POST /incidents`, `GET/PATCH /incidents/{id}`, `.../notes`, `.../steps/{id}/apply`, `.../undo`, `.../report` | cases and playbooks |
| `GET /containment`, `POST /containment/block-ip`, `DELETE /containment/{type}/{key}` | containment |
| `GET/POST /rules`, `PATCH/DELETE /rules/{id}` | detection rules |
| `GET /audit` | admin: who did what |
| `ws://host/ws?token=...` | live feed: `event.created`, `alert.created`, `alert.updated`, `incident.updated`, `containment.changed`, `rule.changed` |

## Settings (environment variables)

| Variable | Meaning |
|----------|---------|
| `MIRSA_SECRET` | signs login tokens. **Set it.** Long random string. |
| `MIRSA_ADMIN_PASSWORD` | password for the first admin (created only when there are no users) |
| `MIRSA_DB` | database file path (default `backend/mirsa.db`) |
| `MIRSA_CORS_ORIGINS` | comma separated browser origins allowed to call the API |
| `MIRSA_TOKEN_HOURS` | login lifetime, default 8 |
| `MIRSA_ALERT_ON_CRITICAL` | `1` (default) raises an alert for every Critical event |

## Security notes

* Passwords are hashed with scrypt. Agent keys are stored as SHA-256 hashes and shown once.
* Wrong-password and unknown-user errors are identical. Five failures in 5 minutes block that
  user and address for a while.
* All SQL uses parameters, never string building. Input is validated with length limits.
* Every sign-in, containment action, rule change, user and key change is written to the audit log.
* **Containment is recorded and enforced inside MIRSA only**: blocked sources and isolated hosts
  are neutralised in MIRSA's own event handling. Actually blocking a firewall port or isolating a
  machine needs an integration or agent that acts on `containment.changed` messages. That is the
  next piece to build.
* Before exposing this to a network: put it behind HTTPS (a reverse proxy such as Caddy or nginx),
  set `MIRSA_SECRET`, change the admin password, and restrict `MIRSA_CORS_ORIGINS`.

## Tests

```bash
pytest
```

47 tests cover sign-in, roles, ingestion, rules, cases, containment, concurrency and the live feed.

## Layout

```
backend/
  app/main.py        app, startup, WebSocket
  app/config.py      settings
  app/db.py          schema and connections (SQLite)
  app/security.py    passwords, tokens, roles, agent keys
  app/services.py    detection, alerts, cases, playbooks, containment
  app/routers/       the API endpoints
  agent/             log-reading agent and the demo attack script
  tests/
```


## Accounts, owners and client companies

Three kinds of people sign in at `/login.html`:

| Who | Role | Lands on | Can see |
|---|---|---|---|
| You (the owner) | `owner` | `/console.html` | Every client company, their status, users, agents, alerts. Can onboard companies, add staff and client logins, reset passwords, suspend access |
| MIRSA staff | `admin`, `analyst`, `viewer` | `/app.html` | Platform data, limited by role |
| A client company | `client` | `/portal.html` | **Only their own company's** system status, systems, alerts and events |

On first start MIRSA reads `seed_accounts.json` and creates the owner account plus a demo client with sample data.
That file contains password **hashes only**; the passwords were handed to you once. To change one later, sign in as owner and use *Reset password*.
Delete `seed_accounts.json` once you have signed in if you do not want the demo client re-created on a fresh database.

How isolation works: every event, alert, asset and agent carries a `company_id`. Client users are refused by every staff
endpoint (they rank 0) and can only call `/api/v1/client/*`, where the server filters by the company on their account.
Detection rules count events per company, so one client's activity never trips another's alerts. Containment actions
(block address, isolate host) belong to the platform's own systems and do not apply to client events.

To connect a client's machine: open the company in the console, press *Generate agent key*, and run `agent/mirsa_agent.py` with that key.
