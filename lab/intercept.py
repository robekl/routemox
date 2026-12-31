"""Try intercepting DNS and NTP: questions to servers outside, over IPv4 and IPv6, and what is left out.

  python3 -B lab/intercept.py                 OTHER=HOST before it if router b is on another host

Run on the Proxmox host. The query is for the router's own name, which nobody else knows. Each line starts with OK or
FAILED. At the end, the settings are as before.
"""

import copy
import sys
from concurrent.futures import ThreadPoolExecutor

import changes
from blocking import LIST
from changes import inside, keep, say, settings, state
from names import ACTIVE, GUEST, HOME, HOME_NET, ROUTERS

# The pretend provider itself, so that no query leaves the lab for the real network around it.
OUTSIDE = ("203.0.113.1", "2001:db8:77::1")


def answered(container, server, name, *more):
    """dig refuses an answer that comes from another address than the one it asked."""
    said = inside(container, "dig", f"@{server}", name, "+time=1", "+tries=1", *more)
    return next((word.rstrip(",") for word in said.split("status: ")[1:2] for word in word.split()[:1]), None)


def everywhere(container, name):
    """What came back over IPv4 and IPv6, UDP and TCP."""
    ways = [(server, *way) for server in OUTSIDE for way in ((), ("+tcp",))]
    with ThreadPoolExecutor() as pool:
        return list(pool.map(lambda way: answered(container, way[0], name, *way[1:]), ways))


# asks a time server, and says how far its clock is from this one in seconds, or nothing
CLOCK = """
import socket, struct, sys, time
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1.5)
s.connect((sys.argv[1], 123))
s.send(b"\\x23" + bytes(47))
try:
    said = s.recv(100)
    if said[0] >> 6 == 3 or not 0 < said[1] < 16:  # it says itself that its clock is not right (RFC 5905, section 7.3)
        print("unsure")
    else:
        print(round(struct.unpack("!I", said[40:44])[0] - 2208988800 - time.time()))
except OSError:
    print("nothing")
"""


def clocks(container):
    """What the pretend provider's address answers over IPv4 and IPv6. It has no time server."""
    return [inside(container, "python3", "-c", CLOCK, server).strip() for server in OUTSIDE]


def here_only(found):
    """Did the router answer all of them, or none? None: some."""
    known = {answer == "NOERROR" for answer in found}
    return known.pop() if len(known) == 1 else None


def main():
    here = next((r for r in ROUTERS if state(r).get("role") == ACTIVE), None)
    if not say(here is not None, f"router {here} is active"):
        return 1
    before = settings(here)
    own = f"routemox.{before.get('domain', 'home.arpa')}"
    mac = inside(HOME, "cat", "/sys/class/net/eth0/address").strip()

    def intercept_time(**more):
        new = copy.deepcopy(before)
        new["time"] = {**new.get("time", {}), "intercept": {"enabled": True, **more}}
        say("KEPT" in keep(here, new, "Intercepting NTP"), f"NTP, settings: {more}")

    def intercept(**more):
        new = copy.deepcopy(before)
        new.setdefault("dns", {})["intercept"] = {"enabled": True, **more}
        if "devices_left_out" in more:
            new["reservations"] = [{"name": "laptop", "mac": mac, "address": f"{HOME_NET}.240"}]
        said = keep(here, new, "Intercepting DNS")
        say("KEPT" in said, f"settings: {said.split()[:3]}")

    try:
        say(here_only(everywhere(HOME, own)) is False, "off: the router does not answer")
        intercept()
        for name, container in (("home", HOME), ("guest", GUEST)):
            found = everywhere(container, own)
            say(here_only(found), f"on: {name} is answered over IPv4 and IPv6, UDP and TCP: {found}")
        listed = inside(ROUTERS[here], "sed", "-n", "2000p", LIST).split()[0].removeprefix("*.")
        say(answered(HOME, OUTSIDE[0], listed) == "NXDOMAIN", "a name on the blacklist is blocked there too")
        words = inside(ROUTERS[here], "cat", "/etc/unbound/unbound.conf.d/routemox.conf").split()
        at = [
            w for w in dict.fromkeys(words) if "/" not in w and w.startswith((f"{HOME_NET}.", "fd77:7777:7777:a::"))
        ] + [f"{HOME_NET}.3"]
        found = [answered(HOME, server, own) for server in at]
        say(
            len(at) == 5 and here_only(found),
            f"the routers' own addresses still answer: {dict(zip(at, found, strict=True))}",
        )
        intercept(networks_left_out=["guest"])
        say(here_only(everywhere(GUEST, own)) is False, "guest left out: the router does not answer there")
        say(here_only(everywhere(HOME, own)), "and home is answered")
        intercept(devices_left_out=["laptop"])
        say(
            here_only(everywhere(HOME, own)) is False,
            "a device left out: the router does not answer it, also over IPv6",
        )
        say(here_only(everywhere(GUEST, own)), "and guest is answered")

        say(clocks(HOME) == ["nothing"] * 2, "NTP, off: nobody answers")
        idle = next(r for r in ROUTERS if r != here)
        intercept_time(networks_left_out=["guest"])
        found = clocks(HOME)
        say(all(c in ("-1", "0", "1") for c in found), f"on: the router answers, seconds from this clock: {found}")
        say(clocks(GUEST) == ["nothing"] * 2, "guest left out: nobody answers there")
        own_clock = inside(ROUTERS[idle], "python3", "-c", CLOCK, OUTSIDE[0]).strip()
        say(own_clock == "nothing", f"a question of the idle router itself is not intercepted: {own_clock}")
    finally:
        said = keep(here, before, "As before")
    say("KEPT" in said and settings(here) == before, "the settings are as before")
    say(state(here).get("role") == ACTIVE, "the role stayed")
    return 1 if changes.failed else 0


if __name__ == "__main__":
    sys.exit(main())
