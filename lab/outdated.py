"""Replace a library that services use, as an update does, and see which router restarts. About 6 minutes, because a
router waits until everything has been calm for 2 minutes.

  python3 -B lab/outdated.py                 OTHER=HOST before it if router b is on another host
  python3 -B lab/outdated.py alone           "Restart now" on the page, while the other router is off. About 2 minutes

Run on the Proxmox host. A device pings the pretend internet all the time. Each line starts with OK or FAILED. At the
end of the first one, the other router is active.
"""

import json
import subprocess
import sys
import time

import changes
from changes import Traffic, inside, say, state, until
from drill import pct
from names import ACTIVE, COMMAND, IDLE, ROUTERS

LIBRARY = "/usr/lib/x86_64-linux-gnu/libcrypto.so.3"

# what the button does, with the same refusals. Prints the job, or nothing if the restart was faster
BUTTON = """
import sys, time
sys.path.insert(0, "/opt/routemox")
from routemox.control import Control, Refused
c = Control(sys.argv[1])
try:
    c.restart({}, {})
except Refused as error:
    sys.exit("REFUSED " + " ".join(r.code for r in error.refusals))
time.sleep(20)
print(c.job)
"""


def replace(router):
    """The same content in a new file, and the watch service looks at once. It also forgets the last restart."""
    inside(ROUTERS[router], "sh", "-c", f"cp -p {LIBRARY} {LIBRARY}.new && mv {LIBRARY}.new {LIBRARY}")
    inside(
        ROUTERS[router], "sh", "-c", "rm -f /var/lib/routemox/restarted-for-update; systemctl restart routemox-watch"
    )


def started(router):
    """When the container started, in seconds of the host's clock. 0 while it is away."""
    try:
        return time.time() - float(inside(ROUTERS[router], "cut", "-d ", "-f1", "/proc/uptime"))
    except ValueError:
        return 0


def report(router):
    try:
        return state(router)
    except ValueError:  # it is away
        return {}


def in_step():
    found = {r: report(r) for r in ROUTERS}
    return {s.get("role") for s in found.values()} == {ACTIVE, IDLE} and all(
        s.get("failed") == [] and s.get("leases") == "hot-standby" for s in found.values()
    )


def restarts(router, before, seconds):
    began = time.time()
    done = until(seconds, lambda: started(router) > before + 5)
    say(done, f"router {router} restarted by itself after {time.time() - began:.0f} s")
    say(until(60, in_step), f"both are well again after {time.time() - began:.0f} s")
    say(report(router).get("stale") == [], "nothing old is running there any more")


def alone():
    """The pause when a router restarts that nobody can stand in for."""
    if not say(until(60, in_step), "both routers are well at the start"):
        return 1
    active = next(r for r in ROUTERS if state(r)["role"] == ACTIVE)
    idle = next(r for r in ROUTERS if r != active)
    press = lambda: inside(ROUTERS[active], "python3", "-B", "-c", BUTTON, active)  # noqa: E731
    with Traffic() as traffic:
        say(press().startswith("REFUSED in-a-pair"), "refused while the other router stands by")
        subprocess.run(pct("shutdown", ROUTERS[idle]), check=True)
        try:
            replace(active)
            say(until(30, lambda: report(active).get("stale")), "it says that services are outdated")
            time.sleep(15)
            began, before = time.time(), started(active)
            said = press()
            say(not said.startswith("REFUSED"), f"the button: {said.strip() or 'accepted'}")
            say(until(60, lambda: started(active) > before + 5), "it restarted")
            say(until(60, lambda: report(active).get("internet")), "it has internet access again")
            say(until(10, lambda: report(active).get("stale") == []), "nothing old is running there any more")
            time.sleep(5)
            say(traffic.gap(began) < 30, f"longest silence {traffic.gap(began):.2f} s")
        finally:
            subprocess.run(pct("start", ROUTERS[idle]), check=True)
        say(until(90, in_step), "both are well again")
    return 1 if changes.failed else 0


def main():
    if not say(until(60, in_step), "both routers are well at the start"):
        return 1
    active = next(r for r in ROUTERS if state(r)["role"] == ACTIVE)
    idle = next(r for r in ROUTERS if r != active)
    first = time.time()
    with Traffic() as traffic:
        began, before = time.time(), started(idle)
        replace(idle)
        restarts(idle, before, 180)
        say(traffic.gap(began) < 0.2, f"longest silence {traffic.gap(began):.2f} s")

        began, before = time.time(), started(active)
        replace(active)
        say(until(20, lambda: state(active).get("stale")), f"the active one says: {state(active).get('stale')}")
        time.sleep(10)
        say(abs(started(active) - before) < 5 and state(active)["role"] == ACTIVE, "it goes on working")
        said = inside(ROUTERS[active], COMMAND, "handover").strip()
        say(said.startswith("MOVED"), f"hand over: {said}")
        time.sleep(60)
        say(abs(started(active) - before) < 5, "it does not restart right after that")
        restarts(active, before, 180)
        say(traffic.gap(began) < 2, f"longest silence {traffic.gap(began):.2f} s, from handing over")
    for r in ROUTERS:
        told = [
            json.loads(line) for line in inside(ROUTERS[r], "cat", f"/var/lib/routemox/events/{r}.jsonl").splitlines()
        ]
        since = [e for e in told if e["kind"] == "stopped" and e["at"] / 1000 >= first]
        say([e.get("why") for e in since] == ["update"], f"the timeline of router {r} knows why")
    return 1 if changes.failed else 0


if __name__ == "__main__":
    sys.exit(alone() if sys.argv[1:] == ["alone"] else main())
