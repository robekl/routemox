"""Force a failover to a router with a fault, and to one that is silent.

  python3 -B lab/forced.py                 OTHER=HOST before it if router b is on another host

Run on the Proxmox host. A device pings the pretend internet all the time. Each line starts with OK or FAILED. At the
end, the same router as before is active.
"""

import subprocess
import sys
import time

import changes
from changes import Traffic, inside, say, state, until
from drill import pct
from names import ACTIVE, COMMAND, ROUTERS

DNS = "unbound"


def main():
    active = next(r for r in ROUTERS if state(r).get("role") == ACTIVE)
    other = next(r for r in ROUTERS if r != active)
    here, there = ROUTERS[active], ROUTERS[other]

    def both_well():
        return until(
            60, lambda: all(state(r).get("failed") == [] and state(r).get("leases") == "hot-standby" for r in ROUTERS)
        )

    def handover(container, *how):
        began = time.time()
        said = inside(container, COMMAND, "handover", *how).split()
        return (said or [""])[0], began, round(time.time() - began, 1)

    say(both_well(), f"both routers are well, and {active} is active")
    try:
        with Traffic() as traffic:
            inside(there, "systemctl", "stop", DNS)
            say(until(20, lambda: state(other).get("failed") == ["dns"]), f"DNS does not work on router {other}")
            time.sleep(5)
            say(handover(here, "--anyway")[0] == "REFUSED", "an ordinary handover is refused")
            word, began, took = handover(here, "--force")
            say(word == "MOVED", f"forced: {word} after {took} s")
            gap = traffic.gap(began)
            say(gap < 5, f"longest silence {gap:.1f} s")
            time.sleep(15)  # longer than two looks of the health check
            now = state(other)
            say(now.get("role") == ACTIVE and now.get("failed") == ["dns"], "it stays active in spite of the fault")
            say(now.get("forced") is True, "and says that it was chosen")
            inside(there, "systemctl", "start", DNS)
            say(until(100, lambda: state(other).get("forced") is False), "that ends once DNS has worked for a while")
            say(state(other)["role"] == ACTIVE, "it is still active")
            both_well()
            inside(there, "systemctl", "stop", DNS)
            say(until(30, lambda: state(active).get("role") == ACTIVE), "a new fault leads to a failover again")
            inside(there, "systemctl", "start", DNS)
            both_well()

            # the watch service says every second that this router is there. Without it, the router seems silent
            inside(there, "systemctl", "stop", "routemox-watch")
            time.sleep(6)
            say(handover(here)[0] == "REFUSED", "a silent router is refused")
            word, began, took = handover(here, "--force")
            say(word == "MOVED", f"forced, it takes over: {word} after {took} s, silence {traffic.gap(began):.1f} s")
            inside(there, "systemctl", "start", "routemox-watch")
            both_well()
            say(handover(there)[0] == "MOVED", "and back")
            both_well()

            subprocess.run(pct("stop", there), check=False)
            say(until(20, lambda: handover(here)[0] == "REFUSED"), "with the other router off, it is refused")
            for _ in range(3):  # in a moment between, this router would answer its own question
                word, began, took = handover(here, "--force")
                time.sleep(3)
                say(word == "TAKEN-BACK", f"forced, this router comes back: {word} after {took} s")
                gap = traffic.gap(began)
                say(5 < gap < 15, f"nobody was active for {gap:.1f} s")
                until(20, lambda: state(active).get("role") == ACTIVE)
            subprocess.run(pct("start", there), check=False)
            say(both_well(), "both routers are well again")
    finally:
        subprocess.run(pct("start", there), check=False, capture_output=True)
        inside(there, "systemctl", "start", DNS, "routemox-watch")
        both_well()
        if state(active).get("role") != ACTIVE:
            inside(there, COMMAND, "handover", "--anyway")
        say(until(20, lambda: state(active).get("role") == ACTIVE), f"router {active} is active, as before")
    return 1 if changes.failed else 0


if __name__ == "__main__":
    sys.exit(main())
