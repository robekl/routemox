"""Automatic backup to a device in the home network, and two versions of the settings.

  python3 -B lab/copies.py                 OTHER=HOST before it if router b is on another host

Run on the Proxmox host. The home container is the other machine: it gets a user and an SSH server of its own for this,
and both are removed at the end. For the second part, each router is changed while the other one is off. It ends with
the settings it started with. Each line starts with OK or FAILED.
"""

import json
import subprocess
import sys
import time

import changes
from changes import address, inside, keep, say, settings, state, text, until
from drill import pct
from names import ACTIVE, COMMAND, HOME, HOME_NET, ROUTERS

USER, PORT, FOLDER = "keeper", 2222, "routemox"
THERE = f"/home/{USER}/{FOLDER}"
SERVER = f"""
set -e
if id {USER} >/dev/null 2>&1; then userdel -r {USER} 2>/dev/null; fi  # what an earlier run left would count too
useradd -m -s /usr/sbin/nologin {USER}
mkdir -p /run/sshd /root/copies /home/{USER}/.ssh
[ -f /root/copies/key ] || ssh-keygen -q -t ed25519 -N "" -f /root/copies/key
cat >/home/{USER}/.ssh/authorized_keys
printf '%s\\n' "Port {PORT}" "HostKey /root/copies/key" "PidFile /root/copies/pid" "PasswordAuthentication no" \
  "UsePAM yes" "Subsystem sftp internal-sftp" >/root/copies/config
"""
START = "/usr/sbin/sshd -f /root/copies/config"
STOP = "[ ! -f /root/copies/pid ] || kill $(cat /root/copies/pid)"
PREPARE = """
import sys
sys.path.insert(0, "/opt/routemox")
from pathlib import Path
from routemox import offsite, setup
from routemox.machine import run
setup.host_key(Path("/"), run, f"/etc/routemox/{offsite.KEY}")
print(offsite.authorized(Path("/etc/routemox", offsite.KEY + ".pub").read_text()))
"""
SCAN = """
import sys
sys.path.insert(0, "/opt/routemox")
from routemox import offsite
print(offsite.scan(sys.argv[1], int(sys.argv[2])) or "")
"""
ASK = """
import json, sys
sys.path.insert(0, "/opt/routemox")
from routemox import change, offsite
changes = change.Changes(sys.argv[1])
backup = changes.site().backup
sent = offsite.Offsite(changes).state(backup) if backup else {}
print(json.dumps({"apart": [e.id for e in changes.apart()], "sent": sent}))
"""


def ask(router):
    said = inside(ROUTERS[router], "python3", "-B", "-c", ASK, router)
    try:
        return json.loads(said)
    except ValueError:
        sys.exit(said)


def files():
    return inside(HOME, "sh", "-c", f"ls {THERE} 2>/dev/null").split()


def both_well():
    return until(
        60, lambda: all(state(r).get("failed") == [] and state(r).get("leases") == "hot-standby" for r in ROUTERS)
    )


def named(raw, *names):
    """These settings with more names for the DNS server"""
    more = [{"name": n, "address": f"{HOME_NET}.{90 + i}"} for i, n in enumerate(names)]
    return raw | {"dns": {**raw.get("dns", {}), "names": [*raw.get("dns", {}).get("names", []), *more]}}


def names(router):
    """The names for the DNS server in this router's settings, not in their text: other words may contain a name"""
    return [one["name"] for one in settings(router).get("dns", {}).get("names", [])]


def backup(active, idle, start):
    for router in ROUTERS.values():  # what an earlier run of this script did not send would come too
        inside(router, "rm", "-f", "/var/lib/routemox/backup.json")
    line = inside(ROUTERS[active], "python3", "-B", "-c", PREPARE)
    said = inside(HOME, "sh", "-c", SERVER, stdin=line) + inside(HOME, "sh", "-c", START)
    host = address(HOME)
    key = inside(ROUTERS[active], "python3", "-B", "-c", SCAN, host, str(PORT)).strip()
    if not say(key.startswith("ssh-ed25519 "), "the other machine shows its key"):
        sys.exit(said + key)
    place = {"enabled": True, "host": host, "port": PORT, "user": USER, "folder": FOLDER, "host_key": key}
    said = keep(active, start | {"backup": place}, "Backup on")
    say("KEPT" in said, "the backup is on")
    say(until(60, lambda: len(files()) == 1), "the first copy is there")
    hashes = [inside(c, "sha256sum", "/etc/routemox/backup/key").split()[0] for c in ROUTERS.values()]
    say(hashes[0] == hashes[1] and len(hashes[0]) == 64, "both routers have the same key")
    keep(active, named(start | {"backup": place}, "one"), "One name")
    say(until(60, lambda: len(files()) == 2), "a change is copied")
    newest = inside(HOME, "sh", "-c", f"cat {THERE}/{files()[-1]}")
    say(newest.split("\n", 1)[1].strip() == text(active).strip(), "the copy is what the router uses")

    inside(HOME, "sh", "-c", STOP)
    for name in ("two", "three"):
        keep(active, named(start | {"backup": place}, "one", name), name)
    say(until(60, lambda: ask(active)["sent"].get("problem") == "no-answer"), "without the other machine, it says so")
    say(len(files()) == 2 and state(active)["role"] == ACTIVE, "and the router goes on as before")
    inside(HOME, "sh", "-c", START)
    both_well()
    before = time.monotonic()
    inside(ROUTERS[active], COMMAND, "handover", "--anyway")
    say(until(20, lambda: state(idle).get("role") == ACTIVE), "a handover")
    ok = until(90, lambda: len(files()) == 4)
    say(ok, f"the new active router sent both missed copies {time.monotonic() - before:.0f} s later")
    say(until(10, lambda: set(ask(active)["sent"]["sent"]) == set(ask(idle)["sent"]["sent"])), "both routers know it")
    both_well()
    inside(ROUTERS[idle], COMMAND, "handover", "--anyway")
    until(20, lambda: state(active).get("role") == ACTIVE)
    both_well()


def apart(active, idle, start):
    """Each router is changed while the other one is off."""

    def off(router):
        subprocess.run(pct("stop", ROUTERS[router]), check=False)

    def on(router):
        subprocess.run(pct("start", ROUTERS[router]), check=False)

    def alone(router, *names):
        inside(ROUTERS[router], "sh", "-c", "cat >/root/new.yaml", stdin=json.dumps(named(start, *names)))
        said = ""

        def tried():
            nonlocal said
            said = inside(ROUTERS[router], COMMAND, "change", "/root/new.yaml", "--anyway")
            return said.startswith("WAITING")

        ok = until(30, tried) and "KEPT" in inside(ROUTERS[router], COMMAND, "confirm")
        return ok or sys.exit(said)

    before = [one["name"] for one in start.get("dns", {}).get("names", [])]
    old = ask(active)["apart"]  # from an earlier run that was cut off
    off(idle)
    alone(active, "first")
    off(active)
    on(idle)
    until(60, lambda: state(idle).get("role") == ACTIVE and state(idle).get("failed") == [])
    alone(idle, "second")
    alone(idle, "third")
    on(active)
    say(both_well(), "both routers are back")
    say(
        until(40, lambda: text("a") == text("b") and names("a") == [*before, "third"]),
        "the longer line of changes counts on both",
    )
    found = [[i for i in ask(r)["apart"] if i not in old] for r in ROUTERS]
    if not say(len(found[0]) == 1 and found[0] == found[1], "both say which change does not count"):
        return
    now = next(r for r in ROUTERS if state(r).get("role") == ACTIVE)
    said = inside(ROUTERS[now], COMMAND, "back", found[0][0]) + inside(ROUTERS[now], COMMAND, "confirm")
    say("KEPT" in said, "the other settings can be used")
    say(text("a") == text("b") and names("a") == [*before, "first"], "on both routers")
    say(not {*ask("a")["apart"], *ask("b")["apart"]} - {*old}, "and nobody is asked again")
    if now != active:
        both_well()
        inside(ROUTERS[now], COMMAND, "handover", "--anyway")
        until(20, lambda: state(active).get("role") == ACTIVE)


def main():
    active = next(r for r in ROUTERS if state(r).get("role") == ACTIVE)
    idle = next(r for r in ROUTERS if r != active)
    start = settings(active)
    say(both_well(), f"both routers are well, and {active} is active")
    try:
        backup(active, idle, start)
        keep(active, start, "Backup off")
        apart(active, idle, start)
    finally:
        for router in ROUTERS.values():
            subprocess.run(pct("start", router), check=False, capture_output=True)
        both_well()
        now = next((r for r in ROUTERS if state(r).get("role") == ACTIVE), active)
        keep(now, start, "Lab: back to the start")
        say(settings("a") == settings("b") == start, "the settings are what they were")
        inside(HOME, "sh", "-c", f"{STOP}; userdel -r {USER} 2>/dev/null; rm -r /root/copies")
    return 1 if changes.failed else 0


if __name__ == "__main__":
    sys.exit(main())
