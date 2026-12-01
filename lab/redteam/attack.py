"""RedTeam Lab - a scripted attacker for ONE target: the Acme Lab site.

Safety by design (this is a drill tool, not a general attack tool):
  * It only ever talks to the addresses in ALLOWED_TARGETS (localhost / 127.0.0.1 by default) and refuses
    anything else, including redirects to other hosts. Extend the list yourself only for machines you own.
  * Every scenario is small and rate limited. Nothing here exploits software; it sends ordinary requests
    that look suspicious in a log (wrong passwords, odd URLs, a scanner name).
  * Each run writes a report (JSON) that MIRSA's drill page compares with what it detected.

Usage:  python attack.py --target http://127.0.0.1:9100 --scenario all --report drill.json [--source 203.0.113.50]
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.client import HTTPException

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}


def check_target(url: str) -> str:
    host = urllib.parse.urlparse(url).hostname or ""
    if host not in ALLOWED_HOSTS:
        sys.exit(f"Refused: {host!r} is not an allowed lab target. This tool only attacks the local Acme Lab site.")
    return url.rstrip("/")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def req(base, path, method="GET", data=None, headers=None, source=None):
    check_target(base)
    h = {"User-Agent": "Mozilla/5.0 (RedTeam-Lab drill)"}
    if source:
        h["X-Lab-Source"] = source
    h.update(headers or {})
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    r = urllib.request.Request(base + path, data=body, method=method, headers=h)
    try:
        with OPENER.open(r, timeout=5) as resp:
            return resp.status, resp.read(2000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(200).decode("utf-8", "replace")
    except (urllib.error.URLError, HTTPException, OSError):
        return 0, ""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run_scenario(name, base, source, delay):
    steps, blocked = 0, False
    def go(*a, **k):
        nonlocal steps, blocked
        steps += 1
        k.setdefault("source", source)
        code, text = req(base, *a, **k)
        if code == 403 and "Blocked by MIRSA" in text:
            blocked = True
        time.sleep(delay)
        return code, text
    started = now()
    if name == "password-guessing":
        for pw in ["123456", "password", "admin", "letmein", "qwerty", "Welcome1", "admin123", "Summer2023"]:
            go("/login", "POST", {"username": "admin", "password": pw})
    elif name == "web-probing":
        for p in ["/.env", "/admin", "/wp-admin", "/.git/config", "/backup.zip", "/phpmyadmin"]:
            go(p)
        for q in ["' OR 1=1--", "<script>alert(1)</script>", "../../etc/passwd", "1 UNION SELECT user,pw FROM users"]:
            go("/search?q=" + urllib.parse.quote(q))
    elif name == "stolen-account":
        for pw in ["maria1", "maria12", "mariaaa"]:
            go("/login", "POST", {"username": "maria", "password": pw})
        code, text = go("/login", "POST", {"username": "maria", "password": "maria123"})
        if code == 200:
            tok = json.loads(text).get("token", "")
            go("/admin/role", "POST", {"username": "maria", "role": "admin"}, {"X-Session": tok})
    elif name == "slow-scan":
        for p in ["/robots.txt", "/sitemap.xml", "/admin", "/login", "/search"]:
            go(p, headers={"User-Agent": "Mozilla/5.0"})
            time.sleep(delay)
    else:
        sys.exit("unknown scenario " + name)
    return {"scenario": name, "source": source or "127.0.0.1", "started": started, "finished": now(), "requests": steps, "ended_blocked": blocked}


SCENARIOS = ["password-guessing", "web-probing", "stolen-account", "slow-scan"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", default="http://127.0.0.1:9100")
    ap.add_argument("--scenario", default="all", choices=SCENARIOS + ["all"])
    ap.add_argument("--source", help="pretend source address, e.g. 203.0.113.50 (the lab site logs it)")
    ap.add_argument("--delay", type=float, default=0.15)
    ap.add_argument("--report", default="drill-report.json")
    a = ap.parse_args()
    base = check_target(a.target)
    names = SCENARIOS if a.scenario == "all" else [a.scenario]
    results = []
    for n in names:
        print("running", n)
        results.append(run_scenario(n, base, a.source, a.delay))
    json.dump({"target": base, "run_at": now(), "scenarios": results}, open(a.report, "w"), indent=2)
    print("report written to", a.report)


if __name__ == "__main__":
    main()
