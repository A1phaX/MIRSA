#!/usr/bin/env python3
"""Plays a SIMULATED intrusion through the real API so you can watch detection,
cases and containment work end to end. Every event is labelled "[demo]".

    python demo_attack.py --url http://localhost:8000 --key mirsa_xxxxx

Run it a second time after approving the playbook steps to see containment block it.
"""
import argparse
import json
import os
import sys
import time
import urllib.request

ATTACKER = "203.0.113.77"   # reserved documentation address, not a real host


def post(url, key, path, payload, method="POST"):
    request = urllib.request.Request(url.rstrip("/") + path, data=json.dumps(payload).encode(), method=method,
                                     headers={"Content-Type": "application/json", "X-API-Key": key})
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read() or b"{}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://localhost:8000")
    parser.add_argument("--key", default=os.environ.get("MIRSA_AGENT_KEY"))
    parser.add_argument("--delay", type=float, default=1.0, help="seconds between events")
    args = parser.parse_args()
    if not args.key:
        sys.exit("Provide --key or MIRSA_AGENT_KEY.")

    for name, ip, kind in [("SERVER-01", "10.0.0.11", "Server"), ("SERVER-02", "10.0.0.12", "Server"), ("DB-01", "10.0.3.11", "Database")]:
        post(args.url, args.key, "/api/v1/ingest/assets", {"name": name, "type": kind, "ip": ip, "status": "Online"}, method="PUT")

    steps = [("Failed Login Attempt", "Medium", "Authentication", ATTACKER, "admin", "[demo] failed login %d of 5" % i) for i in range(1, 6)]
    steps.append(("Successful Login", "High", "Authentication", ATTACKER, "admin", "[demo] login succeeded after repeated failures"))
    steps.append(("Administrative Change", "Critical", "Configuration", ATTACKER, "SERVER-01", "[demo] account added to administrators"))
    steps += [("Suspicious Network Connection", "High", "Network", "10.0.0.11", ATTACKER, "[demo] large outbound transfer %d of 3" % i) for i in range(1, 4)]

    for title, severity, category, source, target, description in steps:
        result = post(args.url, args.key, "/api/v1/ingest/events", {
            "title": title, "severity": severity, "category": category, "source": source, "target": target, "description": description})
        event = result["event"]
        note = " -> " + event["title"] if event["blocked"] else ""
        print("%-32s %-8s %s -> %s%s%s" % (title, severity, source, target, note, "   ALERT" if event["alerts"] else ""))
        time.sleep(args.delay)
    print("Done. Open the dashboard Alerts page or GET /api/v1/alerts.")


if __name__ == "__main__":
    main()
