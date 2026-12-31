"""Two routers on two hosts: pull each cable, cut the power, and measure what a device notices.

  python3 -B lab/cables.py OTHER                  list the tests
  python3 -B lab/cables.py OTHER TEST ...         run these, one after the other. 25 to 80 s each

Run on the host with router a, the provider and the devices; OTHER has router b. Needs `lab/hosts.py join OTHER`.
Pulling a cable turns off the tunnel for that network on the other host. "Power" turns off all three at once, then
kills the router's container: from outside, that is what a host without power looks like. Each line starts with OK
or FAILED.
"""

import json
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import subprocess  # noqa: E402

from drill import CLIENT, HOME, PROVIDER, ROUTERS, SERVER, TARGETS, longest_gap  # noqa: E402
from hosts import tunnel  # noqa: E402
from names import ACTIVE, COMMAND, IDLE  # noqa: E402

from lab import INSIDE, SYNC, WAN  # noqa: E402
from routemox.installer.run import ssh  # noqa: E402

failed = False


def say(ok, what):
    global failed
    failed |= not ok
    print(f"{'OK' if ok else 'FAILED'} {what}", flush=True)


class Lab:
    def __init__(self, other):
        self.other = other
        # one connection for everything, so a command takes milliseconds
        self.prefix = (*ssh(other)[:-1], "-o", "ControlMaster=auto", "-o", "ControlPath=/run/rmx-lab-%h")
        self.prefix += ("-o", "ControlPersist=120", f"root@{other}")

    def there(self, line):
        return subprocess.run((*self.prefix, line), capture_output=True, text=True, check=False).stdout

    def inside(self, router, line):
        """Run a shell line in a router."""
        if router == "b":
            return self.there(f"pct exec {ROUTERS['b']} -- sh -c '{line}'")
        command = ("pct", "exec", str(ROUTERS["a"]), "--", "sh", "-c", line)
        return subprocess.run(command, capture_output=True, text=True, check=False).stdout

    def role(self, router):
        return self.inside(router, "cat /run/routemox/role").strip()

    def roles(self):
        return {r: self.role(r) for r in ROUTERS}

    def cable(self, state, *networks, of="b"):
        """Of router b: the tunnel to its host. Of router a: its place in the bridge. Neither card notices."""
        if of == "b":
            self.there("; ".join(f"ip link set {tunnel(n)} {state}" for n in networks))
        for n in networks if of == "a" else ():
            card = f"veth{ROUTERS['a']}i{(WAN, INSIDE, SYNC).index(n)}"
            # refused for the internet card of an idle router: that one is off, and starts connected anyway
            subprocess.run(
                ("bridge", "link", "set", "dev", card, "state", {"up": "3", "down": "0"}[state]), check=False
            )

    def cable_is(self, state, *networks, of="b"):
        """Is it really so? The place in the bridge: 3 forwards, 0 is off (BR_STATE_ in linux/if_bridge.h)."""
        if of == "b":
            found = self.there("; ".join(f"cat /sys/class/net/{tunnel(n)}/flags" for n in networks)).split()
            return len(found) == len(networks) and all(int(f, 16) & 1 == (state == "up") for f in found)  # IFF_UP
        cards = (f"veth{ROUTERS['a']}i{(WAN, INSIDE, SYNC).index(n)}" for n in networks)
        found = [Path(f"/sys/class/net/{c}/brport/state").read_text().strip() for c in cards]
        return found == [{"up": "3", "down": "0"}[state]] * len(networks)

    def gets_an_address(self):
        """A device asks for an address again, without using it. dhclient stays in the background once it has one."""
        line = "timeout 25 dhclient -1 -sf /bin/true -lf /tmp/lab.leases -pf /tmp/lab.pid eth0"
        clean = "; e=$?; pkill -f '^dhclient .*/tmp/lab[.]leases'; rm -f /tmp/lab.leases /tmp/lab.pid; exit $e"
        command = ("pct", "exec", str(HOME), "--", "sh", "-c", line + clean)
        return subprocess.run(command, capture_output=True, check=False).returncode == 0

    def until(self, seconds, true):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if true():
                return True
            time.sleep(0.3)
        return False

    def in_step(self):
        """Both routers are well, know each other's leases, and hear each other."""
        states = []
        for router in ROUTERS:
            told = self.inside(router, "cat /run/routemox/status.json /run/routemox/partner.json")
            try:
                states += [json.loads(t) for t in told.replace("}{", "}\n{").splitlines()]
            except ValueError:
                return False
        fresh = max(s["at"] for s in states) - min(s["at"] for s in states) < 4
        return len(states) == 4 and fresh and all(s["leases"] == "hot-standby" and not s["failed"] for s in states)

    def make_active(self, router):
        other = "b" if router == "a" else "a"
        ready = self.until(60, self.in_step)
        for r in ROUTERS:
            self.inside(r, "rm -f /var/lib/routemox/tried")
        if self.role(router) != ACTIVE:
            self.until(20, lambda: "MOVED" in self.inside(other, f"{COMMAND} handover"))
        return ready and self.until(10, lambda: self.roles() == {router: ACTIVE, other: IDLE} and self.in_step())


class Traffic:
    """The device: pings and open connections, IPv4 and IPv6, for a fixed time."""

    def __init__(self, seconds):
        self.seconds, self.result = seconds, {}
        self.began = time.time()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()
        self.marks = []
        time.sleep(2)

    def run(self):
        targets = json.dumps({str(k): v for k, v in TARGETS.items()})
        command = ("pct", "exec", str(HOME), "--", "python3", "-c", CLIENT, str(self.seconds), targets)
        self.result.update(json.loads(subprocess.run(command, capture_output=True, text=True, check=False).stdout))

    def mark(self, label, most, least=0):
        """From now on, the longest silence may be this many seconds. least: and must be, or nothing was interrupted"""
        self.marks.append((time.time(), label, most, least))

    def wait_until(self, second):
        time.sleep(max(0, self.began + second - time.time()))

    def report(self, done=0):
        """done: when what was measured had ended"""
        self.thread.join()
        late = max(done, *(t for t, *_ in self.marks)) - self.began - self.seconds
        if late > 0:
            say(False, f"the measurement ended {late:.0f} s too early")
        measured = {k for k, v in self.result.items() if v}
        say(measured >= {"ping4", "ping6", "tcp4", "tcp6"}, f"the device measured: {sorted(measured)}")
        ends = [t for t, *_ in self.marks[1:]] + [self.began + self.seconds - 0.5]
        for (start, label, most, least), end in zip(self.marks, ends, strict=True):
            gaps = {
                k: round(longest_gap(v, start - 0.2, end), 1)
                for k, v in self.result.items()
                if not k.startswith("error")
            }
            late = {k: g for k, g in gaps.items() if g > most}
            say(not late and min(gaps.values(), default=0) >= least, f"{label}: longest silence in seconds {gaps}")
        broken = {k: v for k, v in self.result.items() if k.startswith("error")}
        say(not broken, f"open connections: {broken or 'none broken'}")


def pull(lab, active, *networks, of="b", address=False, out, back, most_out, most_back, expect):
    """Pull cables of the host of router `of`, wait, and put them back. address: does DHCP still work?"""
    say(lab.make_active(active), f"start: router {active} is active")
    traffic = Traffic(2 + out + back)
    traffic.mark("cable out", most_out)
    lab.cable("down", *networks, of=of)
    say(lab.cable_is("down", *networks, of=of), "the cable is out")
    if address:
        traffic.wait_until(2 + 10)  # Kea needs almost 10 seconds to notice that the other one stopped
        say(lab.gets_an_address(), "a device gets an address by DHCP")
    traffic.wait_until(2 + out - 1)
    roles = lab.roles()
    say([r for r, role in roles.items() if role == ACTIVE] == list(expect), f"with the cable out: {roles}")
    traffic.wait_until(2 + out)
    traffic.mark("cable back in", most_back)
    lab.cable("up", *networks, of=of)
    say(lab.cable_is("up", *networks, of=of), "the cable is in again")
    traffic.wait_until(2 + out + back - 1)
    roles = lab.roles()
    say(sorted(roles.values()) == [IDLE, ACTIVE], f"with the cable back in: {roles}")
    traffic.report()


def power(lab):
    say(lab.make_active("b"), "start: router b is active")
    traffic = Traffic(45)
    traffic.mark("the active router's host loses power", 7)
    lab.there("; ".join(f"ip link set {tunnel(n)} down" for n in (WAN, INSIDE, SYNC)) + f"; pct stop {ROUTERS['b']}")
    traffic.wait_until(20)
    say(lab.role("a") == ACTIVE, "router a is active")
    traffic.mark("the host comes back", 0.5)
    lab.there("; ".join(f"ip link set {tunnel(n)} up" for n in (WAN, INSIDE, SYNC)) + f"; pct start {ROUTERS['b']}")
    traffic.wait_until(43)
    say(lab.roles() == {"a": ACTIVE, "b": IDLE}, f"router b is idle: {lab.roles()}")
    traffic.report()


def restart(lab, router):
    """The active router's container is restarted in an orderly way, as it is when its host is."""
    other = "b" if router == "a" else "a"
    say(lab.make_active(router), f"start: router {router} is active")
    traffic = Traffic(35)
    traffic.mark(f"router {router} is restarted", 5)
    if router == "b":
        lab.there(f"pct reboot {ROUTERS['b']}")
    else:
        subprocess.run(("pct", "reboot", str(ROUTERS["a"])), check=False)
    traffic.wait_until(33)
    say(lab.roles() == {other: ACTIVE, router: IDLE}, f"router {router} is idle: {lab.roles()}")
    traffic.report()


TESTS = {
    "power": power,
    "restart": lambda lab: restart(lab, "b"),
    "a-restart": lambda lab: restart(lab, "a"),
    # the active router's host
    "active-inside": lambda lab: pull(lab, "b", INSIDE, out=12, back=14, most_out=7, most_back=0.5, expect="a"),
    "active-internet": lambda lab: pull(lab, "b", WAN, out=38, back=8, most_out=34, most_back=0.5, expect="a"),
    "active-link": lambda lab: pull(lab, "b", SYNC, out=12, back=12, most_out=0.5, most_back=0.5, expect="b"),
    # the inside cable carries the link between the routers too, as the installer suggests
    "active-inside-link": lambda lab: pull(
        lab, "b", INSIDE, SYNC, out=16, back=16, most_out=9, most_back=0.5, expect="a"
    ),
    # one cable for everything
    "active-all": lambda lab: pull(
        lab, "b", WAN, INSIDE, SYNC, out=14, back=16, most_out=7, most_back=0.5, expect="ab"
    ),
    # the same for router a's host. Its DHCP server is the one that normally answers
    "a-inside": lambda lab: pull(
        lab, "a", INSIDE, of="a", address=True, out=30, back=14, most_out=8, most_back=0.5, expect="b"
    ),
    "a-inside-link": lambda lab: pull(
        lab, "a", INSIDE, SYNC, of="a", address=True, out=30, back=16, most_out=9, most_back=0.5, expect="b"
    ),
    # long enough for the first look whether the other router still runs, after 30 seconds
    "a-inside-link-look": lambda lab: pull(
        lab, "a", INSIDE, SYNC, of="a", out=56, back=14, most_out=12, most_back=0.5, expect="b"
    ),
    # the idle router's host: a device should notice nothing at all
    "idle-inside": lambda lab: pull(lab, "a", INSIDE, out=12, back=14, most_out=0.5, most_back=0.5, expect="a"),
    "idle-internet": lambda lab: pull(lab, "a", WAN, out=8, back=8, most_out=0.5, most_back=0.5, expect="a"),
    "idle-inside-link": lambda lab: pull(
        lab, "a", INSIDE, SYNC, out=16, back=16, most_out=0.5, most_back=0.5, expect="a"
    ),
    "idle-all": lambda lab: pull(
        lab, "a", WAN, INSIDE, SYNC, out=14, back=16, most_out=0.5, most_back=0.5, expect="ab"
    ),
    "idle-link": lambda lab: pull(lab, "a", SYNC, out=12, back=12, most_out=0.5, most_back=0.5, expect="a"),
}


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    lab, chosen = Lab(sys.argv[1]), sys.argv[2:]
    if not chosen:
        sys.exit("\n".join(TESTS))
    server = subprocess.Popen(("pct", "exec", str(PROVIDER), "--", "python3", "-c", SERVER))
    try:
        for name in chosen:
            print(f"\n{name}", flush=True)
            TESTS[name](lab)
    finally:
        lab.cable("up", WAN, INSIDE, SYNC)
        lab.cable("up", WAN, INSIDE, SYNC, of="a")
        server.kill()
        subprocess.run(("pct", "exec", str(PROVIDER), "--", "pkill", "-f", "7007"), check=False)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
