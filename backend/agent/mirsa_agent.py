#!/usr/bin/env python3
"""MIRSA log-reading agent.

Run this on a machine you want to monitor. It reads a log file (for example
/var/log/auth.log on Linux), turns SSH and sudo lines into security events and sends
them to your MIRSA server. It only READS the log and SENDS events. It changes nothing.

It can also (all optional):
  * watch websites:        --check-url https://example.com   (alerts when it is down or its certificate is about to expire)
  * read web server logs:  --log /var/log/nginx/access.log   (failed web logins become events)
  * carry out approved containment (block an address, isolate this host, lock an account) with --enforce.
    Without --enforce it only reports what it WOULD do ("dry-run"). Needs root on Linux.

Uses only the Python standard library, so there is nothing to install.

Easiest install: use the one-line command shown in the MIRSA console (curl ... | MIRSA_KEY=... sh).
By hand:
    python mirsa_agent.py --url http://localhost:8000 --key mirsa_xxxxx --log /var/log/auth.log --follow

Create the key in MIRSA first:  Company > Generate agent key  (or POST /api/v1/agents, see README.md).
"""
import argparse
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.error
import urllib.request

IP = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,39})"

# (pattern, builder). The first pattern that matches a line wins.
PATTERNS = [
    # --- web attacks seen in an access log (combined format) ---
    (re.compile(r"^" + IP + r" .*\"(?:GET|POST|PUT) (?P<path>\S*?(?:%27|'|union(?:\+|%20|\s)+select|<script|%3cscript|\.\.(?:/|%2f)|%2e%2e|etc(?:/|%2f)passwd|or(?:\+|%20)1=1)\S*) HTTP/[\d.]+\"", re.I),
     lambda m: ("Web Attack Attempt", "High", "Web", m["ip"], m["path"][:80], "Request that looks like an injection or traversal attack")),
    (re.compile(r"^" + IP + r" .*\"[A-Z]+ \S+ HTTP/[\d.]+\" \d+ \S+ \"[^\"]*\" \"[^\"]*(?P<tool>sqlmap|nikto|nmap|dirbuster|gobuster|masscan|wfuzz|hydra|acunetix)[^\"]*\"", re.I),
     lambda m: ("Web Scan Detected", "Medium", "Web", m["ip"], m["tool"].lower(), "Known scanning tool in the browser identity")),
    (re.compile(r"^" + IP + r" .*\"GET (?P<path>/(?:\.env|\.git\S*|wp-admin\S*|phpmyadmin\S*|admin\S*|backup\S*|config\S*|server-status)) HTTP/[\d.]+\" (?:401|403|404)"),
     lambda m: ("Web Probing", "Medium", "Web", m["ip"], m["path"][:60], "Request for a sensitive path that is not public")),
    # --- the Acme Lab application's own auth log ---
    (re.compile(r"ROLE_CHANGE user=(?P<user>\S+) to=(?P<role>\S+) by=(?P<by>\S+) ip=" + IP),
     lambda m: ("Privilege Escalation", "Critical", "Authentication", m["ip"], m["user"], "Role of " + m["user"] + " changed to " + m["role"] + " by " + m["by"])),
    (re.compile(r"LOGIN_OK user=(?P<user>\S+) ip=" + IP),
     lambda m: ("Successful Login", "Low", "Authentication", m["ip"], m["user"], "Successful login to the web application")),
    (re.compile(r"^" + IP + r" .*\"POST (?P<path>/(?:wp-login\.php|login|signin|sign-in|admin|user/login)\S*) HTTP/[\d.]+\" (?:401|403)"),
     lambda m: ("Failed Login Attempt", "Medium", "Web login", m["ip"], m["path"][:60], "Failed login on the website")),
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


# ---------------------------------------------------------------------
# website and certificate checks
# ---------------------------------------------------------------------
def check_site(url: str, timeout: int = 10):
    """Returns (is_up, detail, days_until_certificate_expires or None)."""
    days = None
    parsed = urllib.parse.urlparse(url)
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "MIRSA-Agent/1.12"})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            up, detail = response.status < 500, "HTTP %d" % response.status
    except urllib.error.HTTPError as error:
        up, detail = error.code < 500, "HTTP %d" % error.code
    except Exception as error:   # DNS failure, refused, timeout, bad certificate
        up, detail = False, str(error)[:120]
    if parsed.scheme == "https" and parsed.hostname:
        try:
            with socket.create_connection((parsed.hostname, parsed.port or 443), timeout=timeout) as raw:
                with ssl.create_default_context().wrap_socket(raw, server_hostname=parsed.hostname) as tls:
                    expires = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
                    days = int((expires - time.time()) // 86400)
        except Exception:
            pass   # an invalid certificate already shows up as "down"
    return up, detail, days


class SiteWatcher:
    """Turns repeated checks into a small number of events: one when a site goes down, a reminder every 15 minutes, one when the certificate is close to expiry (daily)."""
    def __init__(self):
        self.last_down = {}
        self.last_cert = {}

    def events_for(self, url, up, detail, days, now=None):
        now = now if now is not None else time.time()
        host = urllib.parse.urlparse(url).hostname or url
        out = []
        if not up and now - self.last_down.get(url, 0) >= 900:
            self.last_down[url] = now
            out.append({"title": "Website Down", "severity": "High", "category": "Availability", "source": "mirsa-agent", "target": host, "description": "Site check failed: " + detail})
        if up:
            self.last_down.pop(url, None)
        if days is not None and days <= 14 and now - self.last_cert.get(url, 0) >= 86400:
            self.last_cert[url] = now
            out.append({"title": "TLS Certificate Expiring", "severity": "High" if days <= 3 else "Medium", "category": "Certificate", "source": "mirsa-agent", "target": host,
                        "description": "Certificate expires in %d day(s)" % days})
        return out


# ---------------------------------------------------------------------
# enforcement of approved containment (Linux, root). Never uses a shell.
# ---------------------------------------------------------------------
CHAINS = {"block-ip": "MIRSA-BLOCK", "isolate-host": "MIRSA-ISOLATE"}
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def run(cmd):
    """Run a command (a list, never a shell string). Returns (exit_code, output)."""
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return done.returncode, (done.stdout + done.stderr).strip()
    except (OSError, subprocess.SubprocessError) as error:
        return 127, str(error)


def fw(ip):
    return "ip6tables" if ":" in ip else "iptables"


def ensure_chain(runner, tool, chain):
    if runner([tool, "-S", chain])[0] != 0:
        runner([tool, "-N", chain])
    for base in ("INPUT", "OUTPUT"):
        if runner([tool, "-C", base, "-j", chain])[0] != 0:
            runner([tool, "-I", base, "1", "-j", chain])


def apply_block(runner, ip):
    tool = fw(ip)
    ensure_chain(runner, tool, CHAINS["block-ip"])
    for flag in ("-s", "-d"):
        if runner([tool, "-C", CHAINS["block-ip"], flag, ip, "-j", "DROP"])[0] != 0:
            code, out = runner([tool, "-A", CHAINS["block-ip"], flag, ip, "-j", "DROP"])
            if code != 0:
                return False, out[:150]
    return True, "blocked"


def remove_block(runner, ip):
    tool = fw(ip)
    for flag in ("-s", "-d"):
        for _ in range(20):   # a rule may have been added more than once; stop when none is left
            if runner([tool, "-D", CHAINS["block-ip"], flag, ip, "-j", "DROP"])[0] != 0:
                break
    return True, "unblocked"


def apply_isolate(runner, server_ip):
    ensure_chain(runner, "iptables", CHAINS["isolate-host"])
    rules = [["-o", "lo", "-j", "ACCEPT"], ["-i", "lo", "-j", "ACCEPT"],
             ["-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"]]
    if server_ip:   # the agent must still be able to talk to MIRSA, so the host can be released again
        rules += [["-d", server_ip, "-j", "ACCEPT"], ["-s", server_ip, "-j", "ACCEPT"]]
    rules.append(["-j", "DROP"])
    runner(["iptables", "-F", CHAINS["isolate-host"]])
    for rule in rules:
        code, out = runner(["iptables", "-A", CHAINS["isolate-host"]] + rule)
        if code != 0:
            return False, out[:150]
    return True, "isolated"


def remove_isolate(runner):
    for base in ("INPUT", "OUTPUT"):
        for _ in range(20):
            if runner(["iptables", "-D", base, "-j", CHAINS["isolate-host"]])[0] != 0:
                break
    runner(["iptables", "-F", CHAINS["isolate-host"]])
    runner(["iptables", "-X", CHAINS["isolate-host"]])
    return True, "released"


def account_exists(name):
    try:
        import pwd
        pwd.getpwnam(name)
        return True
    except (ImportError, KeyError):
        return False


def safe_ip(value, server_ips):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast or str(ip) in server_ips)


def reconcile(desired, state, enforce, hostname, server_ips, runner=run, account_check=account_exists, me=None):
    """Compare what MIRSA wants with what this agent has applied. Returns (new_state, report_items).
    state is a dict like {"block-ip|203.0.113.9": true}. Without enforce nothing is changed (state "dry-run")."""
    me = me or os.environ.get("USER", "")
    wanted = {t["type"] + "|" + t["key"]: t for t in desired}
    report, new_state = [], dict(state)
    for key, item in wanted.items():
        kind, value = item["type"], item["key"]
        if kind == "isolate-host" and value.lower() != hostname.lower():
            continue   # that instruction is for another machine
        if kind == "block-ip" and not safe_ip(value, server_ips):
            report.append({"type": kind, "key": value, "state": "skipped", "detail": "address is not safe to block here"}); continue
        if kind == "disable-account" and (not USER_RE.match(value) or value in ("root", me) or not account_check(value)):
            report.append({"type": kind, "key": value, "state": "skipped", "detail": "account missing, protected or invalid"}); continue
        if not enforce:
            report.append({"type": kind, "key": value, "state": "dry-run", "detail": "enforcement is off (start the agent with --enforce)"}); continue
        if state.get(key):
            report.append({"type": kind, "key": value, "state": "enforced", "detail": "active"}); continue
        if kind == "block-ip":
            ok, detail = apply_block(runner, value)
        elif kind == "isolate-host":
            ok, detail = apply_isolate(runner, next(iter(server_ips), ""))
        else:
            code, out = runner(["usermod", "-L", value]); ok, detail = code == 0, ("account locked" if code == 0 else out[:150])
        if ok:
            new_state[key] = True
        report.append({"type": kind, "key": value, "state": "enforced" if ok else "failed", "detail": detail})
    for key in [k for k in state if k not in wanted]:   # no longer wanted: undo
        kind, value = key.split("|", 1)
        if kind == "block-ip":
            ok, detail = remove_block(runner, value)
        elif kind == "isolate-host":
            ok, detail = remove_isolate(runner)
        else:
            code, out = runner(["usermod", "-U", value]); ok, detail = code == 0, ("account unlocked" if code == 0 else out[:150])
        if ok:
            new_state.pop(key, None)
        report.append({"type": kind, "key": value, "state": "removed" if ok else "failed", "detail": detail})
    return new_state, report


def load_state(path):
    try:
        with open(path) as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def save_state(path, state):
    try:
        with open(path, "w") as handle:
            json.dump(state, handle)
    except OSError as error:
        print("could not save state:", error)


def sync_enforcement(args, state_path, server_ips):
    try:
        wanted = get(args.url, args.key, "/api/v1/ingest/enforcement")["items"]
    except Exception as error:
        print("enforcement check failed:", error)
        return
    state = load_state(state_path)
    runner = (lambda cmd: (0, "app-only")) if getattr(args, "app_only", False) else run
    state, report = reconcile(wanted, state, args.enforce, args.asset_name, server_ips, runner=runner)
    save_state(state_path, state)
    if getattr(args, "block_file", None) and args.enforce:
        try:   # lab/app-level enforcement: a plain list the protected web app reads
            ips = sorted(k.split("|", 1)[1] for k, v in state.items() if k.startswith("block-ip|") and v)
            with open(args.block_file, "w") as f:
                f.write("\n".join(ips) + ("\n" if ips else ""))
        except OSError as error:
            print("could not write block file:", error)
    if report:
        try:
            post(args.url, args.key, "/api/v1/ingest/enforcement", {"items": report})
        except Exception as error:
            print("could not report enforcement:", error)


def get(url, key, path):
    request = urllib.request.Request(url.rstrip("/") + path, headers={"X-API-Key": key})
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read() or b"{}")


def main():
    parser = argparse.ArgumentParser(description="Send security events from a log file to MIRSA, watch websites, and (optionally) carry out approved containment.")
    parser.add_argument("--url", default=os.environ.get("MIRSA_URL", "http://localhost:8000"))
    parser.add_argument("--key", default=os.environ.get("MIRSA_KEY") or os.environ.get("MIRSA_AGENT_KEY"), help="agent API key (or set MIRSA_KEY)")
    parser.add_argument("--log", help="log file to read, e.g. /var/log/auth.log (optional)")
    parser.add_argument("--follow", action="store_true", help="keep running and send new lines as they appear")
    parser.add_argument("--from-start", action="store_true", help="with --follow, read the existing file first instead of only new lines")
    parser.add_argument("--asset-name", default=socket.gethostname(), help="name this machine shows as in MIRSA")
    parser.add_argument("--check-url", action="append", default=[], help="a website to watch (repeat for several)")
    parser.add_argument("--check-interval", type=int, default=60, help="seconds between website checks")
    parser.add_argument("--block-file", help="also write approved blocked IPs to this file, for an application that checks it (used by the Acme Lab)")
    parser.add_argument("--app-only", action="store_true", help="enforce only through --block-file; never touch the firewall (no root needed; for the Acme Lab)")
    parser.add_argument("--enforce", action="store_true", help="carry out approved block / isolate / lock actions (needs root; Linux)")
    parser.add_argument("--state", default=os.environ.get("MIRSA_STATE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent-state.json")))
    args = parser.parse_args()
    if not args.key:
        sys.exit("Provide the agent key with --key or MIRSA_KEY.")
    if args.app_only:
        args.enforce = True
        if not args.block_file:
            sys.exit("--app-only needs --block-file.")
    if args.enforce and not args.app_only and hasattr(os, "geteuid") and os.geteuid() != 0:
        sys.exit("--enforce needs root (it changes firewall rules). Run with sudo, or leave --enforce off for dry-run reports.")
    if not args.log and not args.follow and not args.check_url:
        sys.exit("Nothing to do: give --log, --check-url or --follow.")

    host = urllib.parse.urlparse(args.url).hostname or ""
    try:
        server_ips = {i[4][0] for i in socket.getaddrinfo(host, None)}
    except OSError:
        server_ips = set()

    heartbeat(args.url, args.key, args.asset_name)
    last_beat = last_check = last_enforce = 0.0
    last_beat = time.time()
    batch, watcher = [], SiteWatcher()

    def flush():
        nonlocal batch
        if batch:
            send_with_retry(args.url, args.key, batch[:500])
            batch = []

    def housekeeping():
        nonlocal last_beat, last_check, last_enforce
        t = time.time()
        if t - last_beat > 60:
            heartbeat(args.url, args.key, args.asset_name)
            last_beat = t
        if args.check_url and t - last_check >= args.check_interval:
            last_check = t
            for url in args.check_url:
                batch.extend(watcher.events_for(url, *check_site(url)))
            flush()
        if t - last_enforce >= 30:
            last_enforce = t
            sync_enforcement(args, args.state, server_ips)

    handle, inode = None, None
    if args.log:
        if args.follow and not os.path.exists(args.log):   # the watched program may not have written anything yet
            os.makedirs(os.path.dirname(os.path.abspath(args.log)), exist_ok=True)
            open(args.log, "a").close()
        handle = open(args.log, "r", errors="replace")
        inode = os.fstat(handle.fileno()).st_ino
        if args.follow and not args.from_start:
            handle.seek(0, os.SEEK_END)
    try:
        while True:
            line = handle.readline() if handle else ""
            if line:
                event = parse_line(line)
                if event:
                    batch.append(event)
                if len(batch) >= 50:
                    flush()
                continue
            flush()
            housekeeping()
            if not args.follow:
                break
            if handle:   # log rotation: if the path now points at a new file, reopen it
                try:
                    if os.stat(args.log).st_ino != inode:
                        handle.close()
                        handle = open(args.log, "r", errors="replace")
                        inode = os.fstat(handle.fileno()).st_ino
                except FileNotFoundError:
                    pass
            time.sleep(1)
    finally:
        if handle:
            handle.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("stopped")
