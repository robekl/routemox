"""Maintenance mode: a router stays on standby through restarts and faults, and may be off. About 5 minutes, because
routers restart three times.

  python3 -B lab/upkeep.py                 OTHER=HOST before it if router b is on another host

Run on the Proxmox host. A device pings the pretend internet all the time. Each line starts with OK or FAILED. At the
end, no router is in maintenance, and the same one as before is active. With two hosts, that is router a, and router b's
way to the internet is cut twice: then router a must become active again.
"""

import json
import os
import re
import subprocess
import sys
import time

import changes
from changes import Traffic, inside, say, state, until
from drill import pct, sh
from hosts import tunnel
from names import ACTIVE, COMMAND, IDLE, ROUTERS
from outdated import in_step, report

from lab import INSIDE, WAN

OTHER = os.environ.get("OTHER")


def command(router, *words):
    return inside(ROUTERS[router], COMMAND, *words).split("\n")


def known(which):
    """Do both routers say so?"""
    return all((report(r).get("maintenance") or {}).get("router") == which for r in ROUTERS)


def cable(way):
    """Router b's internet cable: the tunnel between the hosts, or only the VLAN in it that leads to the modem."""
    card = next(line for line in sh(*pct("config", ROUTERS["b"])).splitlines() if "name=wan," in line)
    if tag := re.search(r"\btag=(\d+)", card):
        line = f"bridge vlan {'add' if way == 'up' else 'del'} dev {tunnel(INSIDE)} vid {tag[1]}"
    else:
        line = f"ip link set {tunnel(WAN)} {way}"
    subprocess.run(("ssh", "-o", "BatchMode=yes", f"root@{OTHER}", line), check=True)


def without_internet(traffic, which, *words):
    """Router b cannot reach the internet, and nobody can see that while it is idle. which: in maintenance before and
    after. words: the command on router a that hands over."""
    if state("a")["role"] != ACTIVE:
        command("b", "handover")
        until(60, in_step)
        time.sleep(3)
    cable("down")
    try:
        began = time.time()
        said = command("a", *words)
        say(said[0] == "REFUSED" and "no-internet-there" in said[1], f"router b has no internet: {said[:2]}")
        say(state("a")["role"] == ACTIVE and known(which), f"router a is active again, in maintenance: {which}")
        time.sleep(3)
        say(traffic.gap(began) < 30, f"longest silence {traffic.gap(began):.2f} s, until the role was back")
    finally:
        cable("up")
    say(until(60, in_step), "both are well again")
    time.sleep(3)


def turn(router, way):
    subprocess.run(pct(way, ROUTERS[router]), check=True)


def written(since):
    """What both timelines say about it."""
    lines = [
        json.loads(line)
        for r in ROUTERS
        for line in inside(ROUTERS[r], "cat", f"/var/lib/routemox/events/{r}.jsonl").splitlines()
    ]
    return [
        (e["kind"], e["which"])
        for e in sorted(lines, key=lambda e: e["at"])
        if e["kind"].startswith("maintenance-") and e["at"] / 1000 >= since
    ]


def main():
    if not say(until(60, in_step), "both routers are well at the start"):
        return 1
    started = time.time()
    try:
        with Traffic() as traffic:
            if OTHER:
                without_internet(traffic, None, "maintenance", "a")
            first = next(r for r in ROUTERS if state(r)["role"] == ACTIVE)
            second = next(r for r in ROUTERS if r != first)

            began = time.time()
            said = command(second, "maintenance", first)
            say(said[0] == "REFUSED", f"the idle router cannot send the active one into maintenance: {said[:2]}")
            said = command(first, "maintenance", first)
            say(said[0] == "SET" and state(second)["role"] == ACTIVE, f"the active router hands over first: {said[:2]}")
            say(until(5, lambda: known(first)), "both routers know")
            said = command(second, "maintenance", second)
            say(said[0] == "REFUSED", f"never both: {said[:2]}")
            until(60, in_step)
            said = command(second, "handover")
            say(said[0] == "REFUSED" and "in-maintenance" in said[1], f"no handover to it: {said[:2]}")
            done = subprocess.run(pct("exec", ROUTERS[second], COMMAND, "safe-to-update"), check=False)
            say(done.returncode == 1, "automatic updates wait")
            say(traffic.gap(began) < 2, f"longest silence {traffic.gap(began):.2f} s, from the handover")

            began = time.time()
            turn(first, "shutdown")
            time.sleep(5)
            say(state(second)["maintenance"]["router"] == first, "it is off, and the other one still knows")
            turn(first, "start")
            say(until(90, in_step), "it is back")
            say(state(first)["role"] == IDLE and known(first), "on standby, and still in maintenance")
            say(traffic.gap(began) < 0.2, f"longest silence {traffic.gap(began):.2f} s meanwhile")

            began = time.time()
            turn(second, "shutdown")
            say(until(20, lambda: report(first).get("role") == ACTIVE), "the other one stops: it takes over")
            turn(second, "start")
            say(until(90, in_step) and known(first), "the other one is back")
            say(state(first)["role"] == ACTIVE, "the one in maintenance stays active")
            say(traffic.gap(began) < 10, f"longest silence {traffic.gap(began):.2f} s")
            if OTHER:
                without_internet(traffic, first, "handover")

            began = time.time()
            said = command(first, "maintenance", first)
            say(said[0] == "SET" and state(second)["role"] == ACTIVE, f"asked again, it hands over: {said[:2]}")
            turn(first, "shutdown")
            said = command(second, "maintenance", "off")
            say(said[0] == "SET", f"ended while it is off: {said[:2]}")
            turn(first, "start")
            say(until(90, in_step) and until(5, lambda: known(None)), "it is back and knows that it has ended")
            say(traffic.gap(began) < 2, f"longest silence {traffic.gap(began):.2f} s, from the handover")
            command(second, "handover")
            say(until(5, lambda: report(first).get("role") == ACTIVE), f"router {first} is active, as at the start")
    finally:
        if not known(None):
            active = next(r for r in ROUTERS if report(r).get("role") == ACTIVE)
            command(active, "maintenance", "off")
    time.sleep(2)
    told = written(started)
    say(told == [("maintenance-on", first), ("maintenance-off", first)], f"in the timeline, each once: {told}")
    return 1 if changes.failed else 0


if __name__ == "__main__":
    sys.exit(main())
