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
