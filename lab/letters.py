"""Email alerts: what both routers send to a pretend provider. About 5 minutes, because alerts are collected for one.

  python3 -B lab/letters.py                 OTHER=HOST before it if router b is on another host

Run on the Proxmox host. Each line starts with OK or FAILED. At the end, the settings are as before, and the same router
as before is active.
"""

import json
import sys
import time

import services
from changes import inside, settings, state, until
from names import ACTIVE, COMMAND, PROVIDER, ROUTERS
from outdated import in_step
from services import in_background, python, say

# as in services.py, but it prints who sent a mail and what is in it
MAIL = services.MAIL.replace('b"lab-message" in body', "__import__('json').dumps(body.decode()), sep='\\t'").replace(
    "settimeout(45)", "settimeout(600)"
)
TEST = """
import json, sys
sys.path.insert(0, "/opt/routemox")
from pathlib import Path
from routemox import alerts, settings
site = settings.load(Path("/etc/routemox/site.yaml").read_text())
try: alerts.test(site, sys.argv[1], Path("/etc/routemox")); print("SENT")
except alerts.Trouble as t: print(t.code, t.said)
"""
KEPT = "/var/lib/routemox/alerts.json"


class Box:
    """The provider's server while it runs, and the mails that it took."""

    def __enter__(self):
        self.server = in_background(PROVIDER, MAIL)
        time.sleep(1.5)
        return self

    def __exit__(self, *_):
        inside(PROVIDER, "pkill", "-f", "create_server")
        self.server.terminate()
        self.mails = [line.rstrip("\n").split("\t") for line in self.server.stdout.read().splitlines()]
        self.text = [json.loads(m[2]) for m in self.mails]


def number(mail):
    return next(line for line in mail.splitlines() if line.lower().startswith("message-id:"))


def waiting(router):
    """Is there something that this router has not mailed yet?"""
    done = json.loads(inside(ROUTERS[router], "cat", KEPT) or "{}").get("done", 0)
    last = inside(ROUTERS[router], "tail", "-n", "1", f"/var/lib/routemox/events/{router}.jsonl")
    return json.loads(last)["n"] > done


def main():
    here = next((r for r in ROUTERS if state(r)["role"] == ACTIVE), None)
    say(here is not None, f"router {here} is active")
    there = next(r for r in ROUTERS if r != here)
    before = inside(ROUTERS[here], COMMAND, "history").splitlines()[-1].split()[0]
    names = settings(here).get("dns", {})
    services.certificates()
    alerts = {"enabled": True, "to": ["someone@example.com"]}
    said = services.change(
        ROUTERS[here],
        {
            "dns": {**names, "names": [{"name": "mail", "address": services.OUTSIDE}]},
            "email": {"provider": "mail.home.arpa:587", "alerts": alerts},
        },
    )
    say(said.startswith("KEPT"), f"alerts are on: {said}")
    try:
        with Box() as box:
            for r in ROUTERS:
                said = python(ROUTERS[r], TEST, r)
                say(said == "SENT", f"a test from router {r}: {said}")
        say(
            [m[:2] for m in box.mails] == [["TLS", "LOGIN"]] * 2,
            f"both arrived, encrypted and with the login: {len(box.mails)}",
        )

        # the provider does not answer while something happens
        inside(ROUTERS[here], COMMAND, "handover")
        say(until(30, lambda: state(there)["role"] == ACTIVE), f"router {there} takes over")
        time.sleep(75)
        say(waiting(there), "its alert waits, because the provider does not answer")
        inside(ROUTERS[there], "systemctl", "kill", "--signal=KILL", "routemox-watch")
        with Box() as box:
            say(until(100, lambda: not waiting(there)), f"the alert of router {there} is out, also after a crash")
            time.sleep(70)
        found = [t for t in box.text if f"Router {there.upper()}" in t]
        say(len(found) == 1, f"once, and never again: {len(found)}")
        say(len({number(t) for t in box.text}) == len(box.text), "each mail has a number of its own")
        print("   ", *(line for t in box.text for line in t.splitlines() if line.startswith("Subject")), sep="\n    ")
    finally:
        until(60, in_step)
        inside(ROUTERS[there], COMMAND, "handover")
        until(30, lambda: state(here)["role"] == ACTIVE)
        until(60, in_step)
        inside(ROUTERS[here], COMMAND, "back", before)
        inside(ROUTERS[here], COMMAND, "confirm")
        say("alerts" not in settings(here).get("email", {}), "the settings are as before")
        say(
            until(15, lambda: inside(ROUTERS[here], "ls", KEPT).startswith("ls:")),
            "nothing is kept once alerts are off",
        )
    return 1 if services.failed else 0


if __name__ == "__main__":
    try:
        code = main()
    finally:
        services.tidy()
    sys.exit(code)
