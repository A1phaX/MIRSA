import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agent"))
from mirsa_agent import parse_line


def test_failed_password():
    e = parse_line("Nov 28 10:00:01 host sshd[123]: Failed password for invalid user bob from 203.0.113.9 port 4242 ssh2")
    assert (e["title"], e["source"], e["target"], e["severity"]) == ("Failed Login Attempt", "203.0.113.9", "bob", "Medium")


def test_accepted_login():
    e = parse_line("Nov 28 10:00:01 host sshd[123]: Accepted publickey for alice from 198.51.100.4 port 22 ssh2")
    assert e["title"] == "Successful Login" and e["target"] == "alice" and e["severity"] == "Low"


def test_sudo_failure_and_command():
    assert parse_line("sudo: pam_unix(sudo:auth): authentication failure; logname=x uid=1000 euid=0 tty=/dev/pts/0 ruser=x rhost=  user=carol")["title"] == "Unauthorized Access Attempt"
    e = parse_line("Nov 28 sudo:    carol : TTY=pts/0 ; PWD=/home/carol ; USER=root ; COMMAND=/usr/bin/apt update")
    assert e["title"] == "Administrative Change" and "apt update" in e["description"]


def test_unknown_lines_ignored():
    assert parse_line("Nov 28 10:00:01 host cron[1]: job finished") is None


# ---------------- v1.12: web logins, site checks, enforcement ----------------
from mirsa_agent import SiteWatcher, reconcile


def test_failed_web_login_in_access_log():
    e = parse_line('203.0.113.5 - - [28/Nov/2026:10:00:01 +0000] "POST /wp-login.php HTTP/1.1" 403 512 "-" "curl"')
    assert e["title"] == "Failed Login Attempt" and e["category"] == "Web login" and e["source"] == "203.0.113.5"
    assert parse_line('203.0.113.5 - - [x] "GET /index.html HTTP/1.1" 200 5 "-" "x"') is None
    assert parse_line('203.0.113.5 - - [x] "POST /login HTTP/1.1" 200 5 "-" "x"') is None   # a successful login is not a failure


def test_site_watcher_makes_few_events():
    w = SiteWatcher()
    first = w.events_for("https://a.example", False, "timeout", None, now=1_000_000)
    assert [e["title"] for e in first] == ["Website Down"]
    assert w.events_for("https://a.example", False, "timeout", None, now=1_000_100) == []          # no spam while it stays down
    assert len(w.events_for("https://a.example", False, "timeout", None, now=1_001_000)) == 1      # reminder after 15 minutes
    w.events_for("https://a.example", True, "HTTP 200", 40, now=1_001_100)
    cert = w.events_for("https://a.example", True, "HTTP 200", 2, now=1_002_000)
    assert cert[0]["title"] == "TLS Certificate Expiring" and cert[0]["severity"] == "High"
    assert w.events_for("https://a.example", True, "HTTP 200", 2, now=1_002_100) == []             # once a day


class FakeRunner:
    def __init__(self):
        self.calls, self.chains = [], set()
    def __call__(self, cmd):
        self.calls.append(cmd)
        if "-C" in cmd or (cmd[1] == "-S"):
            return 1, ""          # nothing exists yet
        return 0, ""


def test_dry_run_changes_nothing():
    r = FakeRunner()
    state, report = reconcile([{"type": "block-ip", "key": "203.0.113.9"}], {}, False, "web1", {"198.51.100.1"}, runner=r)
    assert r.calls == [] and report[0]["state"] == "dry-run" and state == {}


def test_enforce_blocks_then_unblocks():
    r = FakeRunner()
    state, report = reconcile([{"type": "block-ip", "key": "203.0.113.9"}], {}, True, "web1", set(), runner=r)
    assert report[0]["state"] == "enforced" and state == {"block-ip|203.0.113.9": True}
    assert ["iptables", "-A", "MIRSA-BLOCK", "-s", "203.0.113.9", "-j", "DROP"] in r.calls
    # applied twice does not add rules again, and removing the control undoes it
    state2, report2 = reconcile([], state, True, "web1", set(), runner=FakeRunner())
    assert state2 == {} and report2[0]["state"] == "removed"


def test_enforcement_refuses_dangerous_targets():
    r = FakeRunner()
    desired = [{"type": "block-ip", "key": "127.0.0.1"}, {"type": "block-ip", "key": "198.51.100.1"},       # loopback, and the MIRSA server itself
               {"type": "block-ip", "key": "1.2.3.4; rm -rf /"}, {"type": "disable-account", "key": "root"},
               {"type": "disable-account", "key": "bob; id"}, {"type": "isolate-host", "key": "other-host"}]
    state, report = reconcile(desired, {}, True, "web1", {"198.51.100.1"}, runner=r, account_check=lambda n: True, me="alice")
    assert r.calls == [] and state == {}
    assert [x["state"] for x in report] == ["skipped"] * 5          # the instruction for another host is silently ignored


def test_isolate_only_this_host_and_keeps_server_reachable():
    r = FakeRunner()
    state, report = reconcile([{"type": "isolate-host", "key": "WEB1"}], {}, True, "web1", {"198.51.100.1"}, runner=r)
    assert report[0]["state"] == "enforced"
    assert ["iptables", "-A", "MIRSA-ISOLATE", "-d", "198.51.100.1", "-j", "ACCEPT"] in r.calls
    assert r.calls[-1] == ["iptables", "-A", "MIRSA-ISOLATE", "-j", "DROP"]


def test_account_lock_uses_usermod_without_shell():
    r = FakeRunner()
    state, report = reconcile([{"type": "disable-account", "key": "bob"}], {}, True, "web1", set(), runner=r, account_check=lambda n: True, me="alice")
    assert r.calls == [["usermod", "-L", "bob"]] and report[0]["state"] == "enforced"
