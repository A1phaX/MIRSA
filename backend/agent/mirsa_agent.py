#!/usr/bin/env python3
"""MIRSA log-reading agent.

Run this on a machine you want to monitor. It reads a log file (for example
/var/log/auth.log on Linux), turns SSH and sudo lines into security events and sends
them to your MIRSA server. It only READS the log and SENDS events. It changes nothing.

Uses only the Python standard library, so there is nothing to install.

Example:
    python mirsa_agent.py --url http://localhost:8000 --key mirsa_xxxxx --log /var/log/auth.log --follow

Create the key in MIRSA first:  POST /api/v1/agents  (see README.md).
"""
import argparse
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request

IP = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,39})"

# (pattern, builder). The first pattern that matches a line wins.
PATTERNS = [
    (re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from " + IP),
     lambda m: ("Failed Login Attempt", "Medium", "Authentication", m["ip"], m["user"], "Failed SSH login")),
    (re.compile(r"Invalid user (?P<user>\S*) from " + IP),
     lambda m: ("Failed Login Attempt", "Medium", "Authentication", m["ip"], m["user"] or "unknown", "SSH login for a user that does not exist")),
    (re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from " + IP),
     lambda m: ("Successful Login", "Low", "Authentication", m["ip"], m["user"], "Successful SSH login")),
    (re.compile(r"sudo: .*authentication failure.*user=(?P<user>\S+)"),
     lambda m: ("Unauthorized Access Attempt", "High", "Authentication", "localhost", m["user"], "Failed sudo authentication")),
    (re.compile(r"sudo:\s+(?P<user>\S+) : .*COMMAND=(?P<cmd>.+)$"),
     lambda m: ("Administrative Change", "Low", "Configuration", "localhost", m["user"], "sudo command: " + m["cmd"][:150])),
]


def parse_line(line: str):
    """Return an event dict for a log line we understand, or None."""
    for pattern, build in PATTERNS:
        match = pattern.search(line)
        if match:
            title, severity, category, source, target, description = build(match)
            return {"title": title, "severity": severity, "category": category,
                    "source": source, "target": target, "description": description}
    return None


def post(url: str, key: str, path: str, payload: dict, method: str = "POST"):
    request = urllib.request.Request(url.rstrip("/") + path, data=json.dumps(payload).encode(), method=method,
                                     headers={"Content-Type": "application/json", "X-API-Key": key})
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read() or b"{}")


def send_with_retry(url, key, events, tries=5):
    delay = 1
    for attempt in range(1, tries + 1):
        try:
            result = post(url, key, "/api/v1/ingest/batch", {"events": events})
            print("sent %d events (%d alerts raised)" % (result["accepted"], result["alerts_raised"]))
            return True
        except urllib.error.HTTPError as error:
            if error.code in (401, 403):
                sys.exit("The server rejected the API key (%s). Check --key." % error.code)
            if error.code == 422:   # our data was bad; retrying will not help
                print("server rejected a batch as invalid, skipping it:", error.read()[:200])
                return False
            print("server error %s, retry %d/%d" % (error.code, attempt, tries))
        except (urllib.error.URLError, socket.timeout) as error:
            print("cannot reach the server (%s), retry %d/%d" % (error, attempt, tries))
        time.sleep(delay)
        delay = min(delay * 2, 30)
    return False


def heartbeat(url, key, name):
    try:
        ip = socket.gethostbyname(socket.gethostname())
    except OSError:
        ip = ""
    try:
        post(url, key, "/api/v1/ingest/assets", {"name": name, "type": "Server", "ip": ip, "status": "Online"}, method="PUT")
    except Exception as error:   # a missed heartbeat is not fatal
        print("heartbeat failed:", error)


def main():
    parser = argparse.ArgumentParser(description="Send security events from a log file to MIRSA.")
    parser.add_argument("--url", default=os.environ.get("MIRSA_URL", "http://localhost:8000"))
    parser.add_argument("--key", default=os.environ.get("MIRSA_AGENT_KEY"), help="agent API key (or set MIRSA_AGENT_KEY)")
    parser.add_argument("--log", required=True, help="log file to read, e.g. /var/log/auth.log")
    parser.add_argument("--follow", action="store_true", help="keep running and send new lines as they appear")
    parser.add_argument("--from-start", action="store_true", help="with --follow, read the existing file first instead of only new lines")
    parser.add_argument("--asset-name", default=socket.gethostname(), help="name this machine shows as in MIRSA")
    args = parser.parse_args()
    if not args.key:
        sys.exit("Provide the agent key with --key or MIRSA_AGENT_KEY.")

    heartbeat(args.url, args.key, args.asset_name)
    last_beat = time.time()
    batch = []

    def flush():
        nonlocal batch
        if batch:
            send_with_retry(args.url, args.key, batch[:500])
            batch = []

    with open(args.log, "r", errors="replace") as handle:
        inode = os.fstat(handle.fileno()).st_ino
        if args.follow and not args.from_start:
            handle.seek(0, os.SEEK_END)
        while True:
            line = handle.readline()
            if line:
                event = parse_line(line)
                if event:
                    batch.append(event)
                if len(batch) >= 50:
                    flush()
                continue
            flush()
            if not args.follow:
                break
            # Log rotation: if the path now points at a new file, reopen it
            try:
                if os.stat(args.log).st_ino != inode:
                    handle.close()
                    handle = open(args.log, "r", errors="replace")
                    inode = os.fstat(handle.fileno()).st_ino
            except FileNotFoundError:
                pass
            if time.time() - last_beat > 60:
                heartbeat(args.url, args.key, args.asset_name)
                last_beat = time.time()
            time.sleep(1)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("stopped")
