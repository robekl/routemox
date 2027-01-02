"""Change the settings of the two lab routers in every way, and see that traffic never notices.

  python3 -B lab/changes.py            changes, undo, and refusals. About 130 s
  python3 -B lab/changes.py apart      a change while the other router is off. About 40 s

Run on the Proxmox host, with OTHER=HOST before it if router b is on another host. It ends with the settings it started
with. Each line starts with OK or FAILED.
"""

import itertools
import json
import re
import subprocess
import sys
import threading
import time

from drill import pct
from names import ACTIVE, COMMAND, HOME, HOME_NET, ROUTERS, SITE

EXPIRE = """
import json, pathlib, time
path = pathlib.Path("/var/lib/routemox/pending.json")
path.write_text(json.dumps({**json.loads(path.read_text()), "until": time.time()}))
"""
failed = False


def inside(container, *command, stdin=None):
    done = subprocess.run(pct("exec", container, *command), input=stdin, capture_output=True, text=True, check=False)
    return done.stdout + done.stderr


def address(container):
    """Its IPv4 address. `hostname -I` promises no order, and the device has IPv6 addresses too"""
    said = inside(container, "ip", "-4", "-json", "address", "show", "dev", "eth0", "scope", "global")
    return next(a["local"] for card in json.loads(said) for a in card.get("addr_info", ()) if a)


def say(ok, what):
    global failed
    failed |= not ok
    print(f"{'OK' if ok else 'FAILED'} {what}", flush=True)
    return ok


def state(name):
    """What the router reports. Nothing while its container is off or starting."""
    try:
        return json.loads(inside(ROUTERS[name], "cat", "/run/routemox/status.json"))
    except ValueError:
        return {}


def text(name):
    return inside(ROUTERS[name], "cat", "/etc/routemox/site.yaml")


def until(seconds, true):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if true():
            return True
        time.sleep(0.5)
    return False


def keep(router, new, label):
    """Try these settings on both routers and keep them. Returns what was said."""
    inside(ROUTERS[router], "sh", "-c", "cat >/root/new.yaml", stdin=json.dumps(new))
    said = inside(ROUTERS[router], COMMAND, "change", "/root/new.yaml", "--label", label)
    return said + inside(ROUTERS[router], COMMAND, "confirm")


def settings(router):
    return json.loads(inside(ROUTERS[router], COMMAND, "settings"))


# without its own limit (-w): with one, ping ends as soon as a router says that there is no way (ping(8))
PING = ("ping", "-D", "-n", "-i", "0.02", "198.51.100.1")


class Traffic:
    """A ping from a device to the pretend internet every 20 ms."""

    def __enter__(self):
        command = ("pct", "exec", str(HOME), "--", "timeout", "900", *PING)
        self.process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
        self.times = []
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()
        time.sleep(1)
        return self

    def read(self):
        for line in self.process.stdout:
            if m := re.match(r"\[([\d.]+)\].*time=", line):
                self.times.append(float(m[1]))

    def __exit__(self, *_):
        subprocess.run(("pct", "exec", str(HOME), "--", "sh", "-c", "kill -INT $(pidof ping)"), check=False)
        self.process.wait()
        self.reader.join()

    def gap(self, since):
        if self.process.poll() is not None:
            sys.exit("ping has ended, so nothing was measured")
        times = [*(t for t in self.times if t >= since), time.time()]  # until now, or ping may have ended long ago
        return max((b - a for a, b in itertools.pairwise(times)), default=99)


def main():
    active = next((n for n in ROUTERS if state(n).get("role") == ACTIVE), None)
    idle = "b" if active == "a" else "a"
    here, there = ROUTERS[active], ROUTERS[idle]
    start = text(active)
    print(f"router {active} is active")

    def change(new, *more):
        inside(here, "sh", "-c", "cat >/root/new.yaml", stdin=new)
        return inside(here, COMMAND, "change", "/root/new.yaml", *more)

    apart = sys.argv[1:] == ["apart"]
    numbers = [int(line.split()[0]) for line in inside(here, COMMAND, "history").splitlines()]
    with Traffic() as traffic:

        def timed(what, act, word, both=True):
            # the last step may have restarted something
            if both:
                until(20, lambda: all(state(n).get("failed") == [] for n in ROUTERS))
                time.sleep(1.5)
            began, clock = time.time(), time.monotonic()
            said = act()
            took = time.monotonic() - clock
            time.sleep(0.3)
            ok = said.startswith(word) and (not both or text("a") == text("b")) and traffic.gap(began) < 0.2
            say(ok, f"{what}: {took:.1f} s, longest silence {traffic.gap(began):.2f} s")
            if not ok:
                sys.exit(said)

        if any(f"\n{part}:" in start for part in ("dns", "port_forwards")):
            sys.exit("First go back to settings without names and port forwards: routemox back 1")
        named = start + f"dns: {{names: [{{name: nas, address: {HOME_NET}.9}}]}}\n"
        if not apart:
            network = "\n  lab: {vlan: 40, third_octet: 40, ipv6_subnet: 2}"
            with_network = re.sub(r"\n(\S|\Z)", network + r"\n\1", start[start.index("networks:") :], count=1)
            with_network = start[: start.index("networks:")] + with_network
            timed("add a network", lambda: change(with_network, "--label", "Lab network"), "WAITING")
            shown = inside(here, "ip", "-br", "address")
            say("gw40" in shown and f"{SITE}.40.1/24" in shown, "its gateway address is there")
            say("vlan40" in inside(there, "ip", "-br", "address"), "the idle router has it too")
            timed("confirm", lambda: inside(here, COMMAND, "confirm"), "KEPT")

            forward = with_network + f"port_forwards:\n  - {{name: test, port: 4040, to: {HOME_NET}.77}}\n"
            timed("add a port forward", lambda: change(forward), "WAITING")
            # only this chain: counters and the attackers' networks elsewhere may contain the same digits
            chain = ("nft", "list", "chain", "inet", "routemox", "prerouting")
            say("dport 4040" in inside(here, *chain), "it is in the firewall")
            # two minutes would be a long wait: move the deadline
            began = time.time()
            for router in (here, there):
                inside(router, "python3", "-c", EXPIRE)
            ok = until(15, lambda: text("a") == text("b") and "4040" not in text("a"))
            say(ok and traffic.gap(began) < 0.2, "nobody confirms: both went back by themselves")
            say("dport 4040" not in inside(here, *chain), "the firewall went back too")

            timed("cancel after another try", lambda: change(forward) and inside(here, COMMAND, "cancel"), "WENT-BACK")

            inside(there, "sh", "-c", "echo nonsense >/etc/unbound/unbound.conf.d/zz-broken.conf")
            timed("the idle router cannot use it: refused", lambda: change(named), "REFUSED")
            say("nas" not in text(active), "the active router was never touched")
            inside(there, "rm", "/etc/unbound/unbound.conf.d/zz-broken.conf")

            timed("undo the network", lambda: inside(here, COMMAND, "undo", str(numbers[-1] + 1)), "WAITING")
            inside(here, COMMAND, "confirm")
            say("vlan40" not in inside(here, "ip", "-br", "address"), "it is gone")

        else:
            subprocess.run(pct("stop", there), check=False)
            until(6, lambda: change(named).count("--anyway"))
            timed("change alone", lambda: change(named, "--anyway"), "WAITING", both=False)
            inside(here, COMMAND, "confirm")
            subprocess.run(pct("start", there), check=False)
            began = time.monotonic()
            ok = until(40, lambda: text("a") == text("b"))
            say(ok, f"the other router caught up {time.monotonic() - began:.0f} s after its start")
            until(20, lambda: state(idle).get("leases") == "hot-standby")
            timed("back to the start", lambda: inside(here, COMMAND, "back", str(numbers[-1])), "WAITING")
            inside(here, COMMAND, "confirm")
    say(state(active).get("role") == ACTIVE, "the same router is still active")
    ids = [set(inside(r, "ls", "/var/lib/routemox/history").split()) for r in (here, there)]
    say(ids[0] == ids[1], f"both have the same history, {len(ids[0])} entries")
    print(inside(here, COMMAND, "history"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
