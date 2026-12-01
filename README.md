# MIRSA

Cybersecurity monitoring for small and mid-sized companies: a website, an owner console, a client portal, a live dashboard and a Python (FastAPI) backend with monitoring agents.

- `frontend/` website, sign-in, owner console, client portal, dashboard, public weekly report page. Plain HTML, CSS and JavaScript, no build step.
- `backend/` API, database, agent, tests. See `backend/README.md`.
- `e2e/` browser tests (Playwright). See `e2e/README.md`.
- `render.yaml` deploy to Render (Blueprint).

## What is in it (v1.13)

- **Three audiences, one login page.** The owner console onboards companies; the client portal shows each company only its own status; staff use the dashboard. Without signing in, the dashboard is a clearly labelled simulated demo. Signed in, it shows real data and saves cases, notes, approvals, containment and rules on the server.
- **Languages and themes.** English, Arabic (right-to-left), Spanish and French across every page; dark mode and a light mode with an ambient purple background. The choice is remembered. Ctrl/Cmd+K opens a quick-jump palette; phones get a bottom tab bar.
- **Plain-language alerts.** Every alert says what happened, why it matters and what to do, in all four languages (`backend/app/guidance.json`).
- **Delivery.** Email (SMTP), Telegram, WhatsApp (your own Twilio account) and signed webhooks, with a minimum severity, quiet hours (critical alerts ignore them) and a language per channel. A weekly summary goes to the same channels and can be shared as a link.
- **Security.** scrypt passwords with a policy, rate limits, signed tokens that can be revoked (sign out everywhere, password change), optional two-step sign-in (TOTP, any authenticator app), security headers with a strict content policy, audit log, no secrets in code.
- **Agent.** `backend/agent/mirsa_agent.py` ships logs and site checks. With `--enforce` and root it applies block/isolate/disable decisions from the server; otherwise it only reports what it would do. One-line install command in the owner console.
- **Operations.** Backups every 12 hours (keep 7), manual download, `/api/v1/health` (version and commit) and an owner status page that warns when the database is on temporary storage.

## Real mode, Demo mode and the attack lab (v1.13)

The dashboard header has a **Demo | Real** switch. Demo is the simulation with sample data and needs no sign-in. Real shows only what your MIRSA server holds (events, alerts, assets, cases, rules, drills). Signing in as staff lands you in Real.

To prove MIRSA works on something that is not its own seed data, the repo includes a small lab in `lab/`:

| Part | What it is |
|---|---|
| `lab/acme/` | **Acme Lab**: a fake company site (login, search, upload, admin) that writes web and auth logs and honours a block list. Fake data only. |
| `lab/redteam/attack.py` | **RedTeam Lab**: four scripted scenarios (password guessing, web probing and injection strings, stolen account then privilege change, slow scan under the thresholds). It **refuses every target except localhost**, sends only ordinary requests and is rate limited. It is a drill tool, not a general attack tool. |
| `lab/lab.py` | `setup` creates Acme Lab as a client (portal login and agent key); `drill` runs the scenarios from separate addresses and saves a report in MIRSA. |
| `backend/agent/mirsa_agent.py` | New log patterns: injection and traversal requests, scanner tools, probing of hidden paths, successful logins and role changes. `--app-only --block-file FILE` makes approved "block IP" actions write a list the web app reads, with no root and no firewall changes. |
| Detection rules | Web attack in progress, Probing for hidden pages, Scanner tool detected, Possible account takeover. |
| **Attack drills** page | Scorecard: attacks launched, caught with an alert, seen but under the thresholds, missed, seconds to first signal, and a downloadable text report. |

Run it locally (three terminals):

```
# 1. the fake company
cd lab/acme && uvicorn app:app --port 9100
# 2. create it in MIRSA (asks for your owner/admin login; prints an agent key once), then watch its logs
python lab/lab.py setup --url http://localhost:8000
python backend/agent/mirsa_agent.py --url http://localhost:8000 --key AGENT_KEY --log lab/acme/logs/access.log \
    --follow --from-start --asset-name acme-web --app-only --block-file lab/acme/logs/blocklist.txt
# 3. attack it, then open "Attack drills" in Real mode
python lab/lab.py drill --url http://localhost:8000
```

Approve a block for an attacker address (Threat intelligence, Containment or an incident step). Within about 30 seconds the agent writes it to the block list and that address gets HTTP 403 from Acme Lab, which you can confirm by running the drill again.

The slow scan is meant to land as "seen, no alert": it stays under the thresholds, which is an honest gap to tune rules against. Everything in a drill is a controlled test against a fake site; it says so in the report.

## Run locally

```
cd backend
pip install -r requirements.txt
MIRSA_ADMIN_PASSWORD='choose-a-long-password' python3 -m uvicorn app.main:app --reload
```
Open `http://localhost:8000`. Tests: `cd backend && python3 -m pytest` (89 tests). Browser tests: `bash e2e/run.sh`.

## Deploy (Render)

Dashboard > New > Blueprint > pick this repo. The repo must stay **private**: it holds the owner's password hash in `backend/seed_accounts.json`.

**The free tier erases the database whenever the service restarts or sleeps.** Before real clients: add a Render disk and set `MIRSA_DB=/var/data/mirsa.db` and `MIRSA_PERSISTENT=1` (commented in `render.yaml`), or move to a paid plan. Until then download a backup from the owner console after important changes. If a deploy does not seem to show up, open `/api/v1/health` and check `commit`.

## Settings (environment variables)

| Variable | What it does |
| --- | --- |
| `MIRSA_SECRET` | Signing key for sign-in tokens (generated by Render). |
| `MIRSA_ADMIN_PASSWORD` | Password for the first admin on a new database. |
| `MIRSA_DB`, `MIRSA_PERSISTENT` | Database path; `1` tells the app the disk survives restarts. |
| `MIRSA_TOKEN_HOURS` | Sign-in lifetime (default 168). |
| `MIRSA_CONTACT_EMAIL` | Shown on the website. Without it the contact form feeds the owner console. |
| `MIRSA_PUBLIC_URL` | Base address used in install commands and report links. |
| `MIRSA_SMTP_HOST/PORT/USER/PASSWORD/FROM` | Outgoing email for alerts and reports. |
| `MIRSA_TRUST_PROXY` | `1` behind Render/another proxy so rate limits see real addresses. |
| `MIRSA_BACKUP_DIR/HOURS/KEEP`, `MIRSA_WEEKLY_REPORTS` | Backups and weekly report schedule. |
| `MIRSA_ALLOW_PRIVATE_WEBHOOKS` | Test only. Normally webhooks to private addresses are refused. |

## Honest limits

- SQLite, not PostgreSQL. Fine for a pilot with a disk and backups.
- Sign-in tokens are kept in the browser's local storage (revocable, short-lived, strict content policy). Cookie sessions are a possible next step.
- Two-step sign-in uses a typed setup key (no QR code yet).
- WhatsApp and email are written against Twilio's and SMTP's documented interfaces and tested against local stand-ins. Try each once with your own account using the Test button.
- Enforcement is off unless an agent runs with `--enforce` as root.
- "Threat intelligence" is built from your own events; no outside feed. "Exposure and hygiene" is not a vulnerability scan.
- Compliance mapping on the public report is evidence support for ISO/IEC 27001 and Bahrain PDPL programmes. MIRSA holds no certification.
- Translations cover the interface text; anything without a translation shows in English.
