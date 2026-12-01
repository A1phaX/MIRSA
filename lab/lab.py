"""Control script for the attack lab.

  python lab.py setup  --url https://your-mirsa.onrender.com          create "Acme Lab" as a client, print its agent key and portal login
  python lab.py drill  --url ... [--source 203.0.113.50]             run all four attack scenarios against the local Acme Lab and save the report in MIRSA

You are asked for your MIRSA owner/admin username and password (the password is not echoed and is never stored).
Typical local run (three terminals):
  1) cd lab/acme && uvicorn app:app --port 9100
  2) python ../../backend/agent/mirsa_agent.py --url URL --key AGENT_KEY --log logs/access.log --follow --from-start --asset-name acme-web \\
        --app-only --block-file logs/blocklist.txt        (then add --log for auth.log in a second agent, or cat both into one file)
  3) python lab.py drill --url URL
"""
import argparse
import getpass
import json
import os
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "redteam"))
import attack  # noqa: E402


def call(url, path, method="GET", body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(url.rstrip("/") + path, data=data, method=method,
                               headers={"Content-Type": "application/json", **({"Authorization": "Bearer " + token} if token else {})})
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path} failed: {e.code} {e.read(300).decode('utf-8', 'replace')}")


def sign_in(url):
    user = os.environ.get("MIRSA_USER") or input("MIRSA username: ")
    pw = os.environ.get("MIRSA_PASSWORD") or getpass.getpass("MIRSA password: ")
    body = {"username": user, "password": pw}
    r = urllib.request.Request(url.rstrip("/") + "/api/v1/auth/login", data=json.dumps(body).encode(), method="POST", headers={"Content-Type": "application/json"})
    try:
        return json.loads(urllib.request.urlopen(r, timeout=30).read())["access_token"]
    except urllib.error.HTTPError as e:
        if "OTP_REQUIRED" not in e.read(300).decode("utf-8", "replace"):
            sys.exit("Sign-in failed: " + str(e.code))
    body["otp"] = input("Two-step code: ")
    return call(url, "/api/v1/auth/login", "POST", body)["access_token"]


def find_company(url, token):
    items = call(url, "/api/v1/companies", token=token)
    items = items.get("items", items) if isinstance(items, dict) else items
    for c in items:
        if c["name"].lower() == "acme lab":
            return c["id"]
    return None


def setup(a):
    token = sign_in(a.url)
    cid = find_company(a.url, token)
    if cid:
        print("Acme Lab already exists (company", cid, ")")
    else:
        out = call(a.url, "/api/v1/companies", "POST", {"name": "Acme Lab", "contact": "lab@example.invalid", "notes": "Simulated company for attack drills. Fake data only."}, token)
        cid = out["company"]["id"]
        print("Created Acme Lab. Portal login (shown once):", out["login"])
    key = call(a.url, f"/api/v1/companies/{cid}/agents", "POST", token=token)
    print("Agent key for the Acme Lab machine (shown once):", key["api_key"])


def drill(a):
    token = sign_in(a.url)
    cid = find_company(a.url, token)
    if not cid:
        sys.exit("Run 'python lab.py setup' first.")
    base = attack.check_target(a.target)
    results = []
    head, last = a.source.rsplit(".", 1)
    for i, name in enumerate(attack.SCENARIOS):
        source = head + "." + str(int(last) + i)   # each scenario comes from its own address, like separate attackers
        print("running", name, "from", source)
        results.append(attack.run_scenario(name, base, source, a.delay))
    report = {"company_id": cid, "target": base, "run_at": attack.now(), "scenarios": results}
    saved = call(a.url, "/api/v1/drills", "POST", report, token)
    print("Saved drill", saved["id"], "- open the Attack drills page in MIRSA (give the agent a minute to ship the logs).")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["setup", "drill"])
    ap.add_argument("--url", required=True)
    ap.add_argument("--target", default="http://127.0.0.1:9100")
    ap.add_argument("--source", default="203.0.113.50")
    ap.add_argument("--delay", type=float, default=0.3)
    a = ap.parse_args()
    {"setup": setup, "drill": drill}[a.command](a)


if __name__ == "__main__":
    main()
