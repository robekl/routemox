"""The provider gives the routers another IPv6 block, and takes it away. About 4 minutes.

  python3 -B lab/blocks.py                  OTHER=HOST before it if router b is on another host
  python3 -B lab/blocks.py long             also no block at all, for longer than a gap may last. About 16 minutes

Run on the Proxmox host. A device must get an address of the new block at once, stop using the old one for new
connections, and reach the internet with the new one, also after a handover. Each line starts with OK or FAILED. At the
end, the provider is as before.
"""

import json
import sys
import time

import changes
from changes import inside, say, until
from drill import TARGETS, role
from names import ACTIVE, COMMAND, HOME, PROVIDER, ROUTERS

import lab

FILE = "/etc/kea/kea-dhcp6.conf"
LONG_SECONDS = 660  # NO_BLOCK_SECONDS in routemox/live.py, and a minute


def active():
    return next((n for n in ROUTERS.values() if role(n) == ACTIVE), None)


def provide(block):
    """block: what the routers get from now on, or None"""
    conf = json.loads(lab.PROVIDER_FILES[FILE])
    [subnet] = conf["Dhcp6"]["subnet6"]
    if block:
        subnet["reservations"][0]["prefixes"] = [block]
    else:
        del subnet["reservations"], subnet["pd-pools"]
    inside(PROVIDER, "sh", "-c", f"cat >{FILE}", stdin=json.dumps(conf, indent=2))
    inside(PROVIDER, "systemctl", "restart", "kea-dhcp6-server")
    time.sleep(2)
    inside(active(), "networkctl", "reconfigure", "wan")  # a provider says so only at the next renewal


def addresses():
    """{address of a provider's block: how long it is preferred} on the device at home"""
    [card] = json.loads(inside(HOME, "ip", "-6", "-json", "address", "show", "dev", "eth0", "scope", "global"))
    start = lab.BLOCKS.split("::")[0]
    found = [a for a in card["addr_info"] if a]  # ip leaves an empty entry for an address of another scope
    return {a["local"]: a["preferred_life_time"] for a in found if a["local"].startswith(start)}


def uses(block):
    """Are only the addresses of this block preferred?"""
    start = block.split("::")[0].removesuffix("00")  # a /56 has the last two digits for the networks
    found = addresses()
    good = [a for a, left in found.items() if a.startswith(start)]
    return any(found[a] for a in good) and not any(left for a, left in found.items() if a not in good)


def reaches():
    return ", 0% packet loss" in inside(HOME, "ping", "-6", "-c", "3", "-W", "2", "-q", TARGETS[6])


def hand_over():
    before = active()
    inside(before, COMMAND, "handover")
    return until(30, lambda: active() not in (None, before))


def main(long):
    first, other = lab.BLOCK, "2001:db8:7700:200::/56"
    try:
        say(uses(first) and reaches(), "at first, the device uses the provider's block")
        for block in (other, first):
            provide(block)
            say(until(40, lambda b=block: uses(b)), f"it uses {block}, and the one before no longer")
            say(until(10, reaches), "it reaches the IPv6 internet")
            say(hand_over(), "the other router takes over")
            time.sleep(5)
            say(until(30, lambda b=block: uses(b) and reaches()), "nothing has changed for the device")
        if long:
            provide(None)
            time.sleep(120)
            say(uses(first), "without a block for 2 minutes, which may be a gap, its address stays")
            time.sleep(LONG_SECONDS - 120)
            found = addresses()
            say(found and not any(found.values()), "after 11 minutes, it still has the address, but no longer uses it")
            provide(first)
            say(until(60, lambda: uses(first) and reaches()), "the block is back, and the device uses it")
    finally:
        provide(first)
        until(40, lambda: uses(first))
    return changes.failed


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] == ["long"]))
