"""Give the pair a fixed internet address, measure failovers with it, and go back to DHCP. About 100 s.

  python3 -B lab/fixed.py              OTHER=HOST before it if router b is on another host

Run on the Proxmox host. The address is one the pretend provider never hands out. Each line starts with OK or FAILED.
"""

import json
import re
import sys

import changes
import drill
from changes import COMMAND, ROUTERS, inside, say, state, text, until
from names import ACTIVE, IDLE

FIXED = {"address": "203.0.113.20/24", "gateway": "203.0.113.1"}


def active():
    return next((n for n in ROUTERS if state(n).get("role") == ACTIVE), None)


def in_step():
    found = [state(n) for n in ROUTERS]
    return {s.get("role") for s in found} == {ACTIVE, IDLE} and all(
        s.get("failed") == [] and s.get("leases") == "hot-standby" for s in found
    )


def addresses(name):
    return re.findall(r"inet ([\d./]+)", inside(ROUTERS[name], "ip", "-4", "-o", "address", "show", "dev", "wan"))


def way_out(name):
    return inside(ROUTERS[name], "ip", "-4", "route", "show", "default", "dev", "wan")


def change(connection, what):
    here = active()
    new = json.loads(inside(ROUTERS[here], COMMAND, "settings"))
    main = {k: v for k, v in new["connections"]["main"].items() if k not in FIXED}
    new["connections"] = {"main": {**main, **connection}}
    inside(ROUTERS[here], "sh", "-c", "cat >/root/new.yaml", stdin=json.dumps(new))
    said = inside(ROUTERS[here], COMMAND, "change", "/root/new.yaml", "--label", what)
    ok = until(30, lambda: state(active() or here).get("internet"))
    kept = inside(ROUTERS[here], COMMAND, "confirm")
    say(ok and kept.startswith("KEPT") and text("a") == text("b"), f"{what}: {(said + kept).split()[:6]}")


def main():
    if not say(until(60, in_step), "both routers are well at the start"):
        return 1
    change(FIXED, "fixed address")
    first = active()
    say(addresses(first) == [FIXED["address"]], f"router {first} has only the fixed address: {addresses(first)}")
    say(FIXED["gateway"] in way_out(first) and "proto static" in way_out(first), way_out(first).strip())
    until(60, in_step)
    (dead, _, orderly, _), broken = drill.main()
    for gaps, most, what in ((dead, (5, 8), "stopped dead"), (orderly, (2, 5), "gave up in order")):
        ok = gaps["ping4"] < most[0] and gaps["ping6"] < most[1]  # a good second above what was measured before
        say(ok, f"{what}: silent for {gaps['ping4']} s over IPv4 and {gaps['ping6']} s over IPv6")
    say(not broken, f"open connections continue {broken or ''}".rstrip())
    now = active()
    say(until(60, in_step) and addresses(now) == [FIXED["address"]], f"router {now} has it now: {addresses(now)}")
    other = next(n for n in ROUTERS if n != now)
    say(not way_out(other).strip(), f"router {other}, which is idle, has no way out of its own on the internet side")
    change({}, "DHCP again")
    now = active()
    say(addresses(now) != [FIXED["address"]] and "proto dhcp" in way_out(now), way_out(now).strip())
    say(until(60, in_step), "both routers are well at the end")
    return 1 if changes.failed else 0


if __name__ == "__main__":
    sys.exit(main())
