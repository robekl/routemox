"""Try the DNS blacklist: getting it, copying it, a damaged one, and whether DNS and the role stay. About 2 minutes.

  python3 -B lab/blocking.py                  both routers are on this host
  OTHER=NAME python3 -B lab/blocking.py       router b is on the host NAME

Run on the Proxmox host. Each line starts with OK or FAILED. It downloads the real list. The settings must be those from
after an installation, with the blacklist on.
"""

import json
import subprocess
import sys
import threading
import time

import changes
from changes import inside, keep, say, settings, state, until
from names import ACTIVE, COMMAND, HOME, HOME_GATEWAY, ROUTERS

STATE, LIST = "/var/lib/routemox/blocklist.json", "/var/lib/unbound/routemox-list.zone"
# Asks for a name every 50 ms. Prints the longest wait, how many got no answer, and the last code.
ASK = """
import socket, sys, time
name, server, seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
question = b"\\1\\2\\1\\0\\0\\1\\0\\0\\0\\0\\0\\0" + labels + b"\\0\\0\\1\\0\\1"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
worst = lost = 0; end = time.time() + seconds; code = None
while time.time() < end:
    began = time.time(); s.sendto(question, (server, 53))
    try: code = s.recv(512)[3] & 15
    except OSError: lost += 1
    worst = max(worst, time.time() - began); time.sleep(0.05)
print(round(worst, 2), lost, code)
"""


def ask(name, seconds=0.01):
    """(longest wait, lost, the last code): 3 means that the name does not exist"""
    said = inside(HOME, "python3", "-c", ASK, name, HOME_GATEWAY, str(seconds)).split()
    return float(said[0]), int(said[1]), None if said[2] == "None" else int(said[2])


def forget(router, line):
    """The watch service remembers when it last asked for a list, so that a full disk does not make it ask for ever."""
    inside(ROUTERS[router], "sh", "-c", f"{line}; systemctl restart routemox-watch")


def known(router):
    try:
        return json.loads(inside(ROUTERS[router], "cat", STATE))
    except ValueError:  # it is not there
        return {}


def active():
    return next((r for r in ROUTERS if state(r).get("role") == ACTIVE), None)


def main():
    here = active()
    if not say(here is not None, f"router {here} is active"):
        return 1
    other = next(r for r in ROUTERS if r != here)
    for r in ROUTERS:
        forget(r, f"rm -f {STATE}")
    began = time.time()
    waits = []
    watching = threading.Thread(target=lambda: waits.append(ask(f"routemox.{domain()}", 25)))
    watching.start()
    say(until(30, lambda: known(here).get("names")), f"router {here} has a list after {time.time() - began:.0f} s")
    say(
        until(90, lambda: known(other).get("id") == known(here).get("id")),
        f"router {other} has the same one after {time.time() - began:.0f} s",
    )
    watching.join()
    [(worst, lost, _)] = waits
    say(lost == 0 and worst < 5, f"longest wait for DNS meanwhile {worst} s, without an answer: {lost}")
    say(active() == here, "the role stayed")
    listed = inside(ROUTERS[here], "sed", "-n", "2000p", LIST).split()[0].removeprefix("*.")
    say(ask(listed)[2] == 3 and ask(f"x.{listed}")[2] == 3, "a name on the list does not exist, nor does one below it")
    say(ask("debian.org")[2] == 0, "other names work")
    inside(ROUTERS[here], "sh", "-c", f"cp {LIST} {LIST}.good; echo 'damaged ??? (' >>{LIST}")
    code = inside(ROUTERS[here], "unbound-control", "auth_zone_reload", "list.rpz.")
    say("ok" not in code.split(), "Unbound refuses a damaged list")
    note = json.dumps({**known(here), "id": "old", "at": 1, "asked": 0})
    forget(here, f"mv {LIST}.good {LIST}; echo '{note}' >{STATE}")
    say(until(30, lambda: known(here).get("id") != "old"), "an old list is replaced by itself")
    say(until(10, lambda: ask(listed)[2] == 3), "and works")
    for on in (False, True):
        switch(here, on)
        good = until(10, lambda on=on: ask(listed)[2] == 3 if on else ask(f"routemox.{domain()}")[2] == 0)
        say(good and (on or ask(listed)[2] != 3), f"switched {'on' if on else 'off'}")
    said = [inside(n, "journalctl", "-u", "unbound", "--since", "-2min", "-o", "cat") for n in ROUTERS.values()]
    say(not any("fatal" in s or "Failed" in s for s in said), "Unbound never stopped")
    say(active() == here, "the role stayed")
    say(not inside(ROUTERS[here], COMMAND, "services").strip(), "every service runs")
    memory = inside(ROUTERS[here], "sh", "-c", "grep VmRSS /proc/$(pidof unbound)/status").split()
    print(f"    memory of Unbound: {int(memory[1]) // 1024} MB")
    for r, n in ROUTERS.items():
        used = int(inside(n, "sh", "-c", "free -b | awk '/Mem/{print $3}'")) // 1_000_000
        print(f"    memory of router {r}: {used} MB")
    return 1 if changes.failed else 0


def switch(router, on):
    """The settings as they are, with the blacklist on or off, tried on both routers and kept."""
    raw = settings(router)
    dns = {k: v for k, v in raw.get("dns", {}).items() if k != "blocking"}
    raw["dns"] = dns if on else {**dns, "blocking": {"enabled": False}}
    keep(router, raw, "Blacklist")


def domain():
    return json.loads(inside(ROUTERS["a"], "cat", "/etc/routemox/live.json"))["name"].split(".", 1)[1]


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as error:
        sys.exit(f"FAILED {error}")
