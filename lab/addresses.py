"""Give the two lab routers other addresses while they run, and see that traffic never notices.

  python3 -B lab/addresses.py          everything. About 6 minutes
  python3 -B lab/addresses.py octets   only third octets and VRRP numbers. About 1 minute

Run on the Proxmox host, with OTHER=HOST before it if router b is on another host. It ends with the settings it started
with. Each line starts with OK or FAILED.

It first turns IPv6 off. The routers' IPv6 addresses for VRRP never change, so with IPv6 they would go on hearing each
other, and the hardest case would not be tested: all that one router hears comes from an address that changes.
"""

import json
import subprocess
import sys
import time

import changes
from changes import Traffic, inside, say, settings, state, text, until
from drill import pct
from names import ACTIVE, COMMAND, HOME, ROUTERS

NEW = {"a": 4, "b": 5}  # the last number of each router's new address
MOVE = 0.5  # the longest silence that counts as none, in seconds


def main():
    active = next((n for n in ROUTERS if state(n).get("role") == ACTIVE), None)
    idle = "b" if active == "a" else "a"
    here, there = ROUTERS[active], ROUTERS[idle]
    first = inside(here, COMMAND, "history").splitlines()[-1].split()[0]
    print(f"router {active} is active")

    def became_active(since):
        log = inside(there, "journalctl", "-q", "-u", "keepalived", "--since", f"@{since:.0f}", "--no-pager")
        return log.count("MASTER STATE")

    def at(router, network):
        """This router's address with the length of the network, as the settings say it."""
        n = settings(active)["networks"][network]
        base = settings(active)["inside_addresses"].split(".")
        last = NEW[router] if n.get("router_addresses") else {"a": 2, "b": 3}[router]
        return f"{base[0]}.{base[1]}.{n['third_octet']}.{last}"

    def are_there(wanted=True):
        for router, container in ROUTERS.items():
            shown = inside(container, "ip", "-4", "-br", "address")
            if any((f" {at(router, n)}/" in shown) != wanted for n in settings(active)["networks"]):
                return False
        return True

    def step(traffic, what, *command):
        until(30, lambda: all(state(n).get("failed") == [] for n in ROUTERS))
        time.sleep(1.5)
        began = time.time()
        said = inside(here, COMMAND, *command)
        time.sleep(5)  # longer than a router waits before it becomes active: a little over 3 seconds
        gap = traffic.gap(began)
        accepted = said.startswith(("WAITING", "WENT-BACK", "KEPT"))
        say(accepted, f"{what}: accepted" + ("" if accepted else f", but: {said}"))
        say(gap < MOVE, f"{what}: longest silence {gap:.2f} s")
        say(became_active(began) == 0, f"{what}: the idle router stayed idle")
        say(state(active).get("role") == ACTIVE, f"{what}: the active router stayed active")
        say(text("a") == text("b"), f"{what}: both have the same settings")
        say(are_there(), f"{what}: both have their addresses")

    new = settings(active)
    for n in new["networks"].values():
        n.pop("ipv6_subnet", None)
    changes.keep(active, new, "No IPv6")
    base = new["inside_addresses"].split(".")
    for n in new["networks"].values():
        n["router_addresses"] = [f"{base[0]}.{base[1]}.{n['third_octet']}.{NEW[r]}" for r in ("a", "b")]
    inside(here, "sh", "-c", "cat >/root/new.yaml", stdin=json.dumps(new))
    if sys.argv[1:] != ["octets"]:
        with Traffic() as traffic:
            step(traffic, "other addresses", "change", "/root/new.yaml", "--label", "Router addresses")
            step(traffic, "cancel", "cancel")
            step(traffic, "other addresses again", "change", "/root/new.yaml", "--label", "Router addresses")
            step(traffic, "confirm", "confirm")
            for router in ROUTERS:
                address = at(router, "home")
                done = subprocess.run(
                    pct("exec", HOME, "ping", "-c1", "-W2", address), capture_output=True, check=False
                )
                say(done.returncode == 0, f"a device reaches router {router} at its new address")
            number = inside(here, COMMAND, "history").splitlines()[-1].split()[0]
            step(traffic, "undo", "undo", number)
            step(traffic, "confirm the undo", "confirm")

            # the way back is refused in one step if a router would get what the other one has
            swapped = json.loads(json.dumps(new))
            for n in swapped["networks"].values():
                n["router_addresses"] = [f"{base[0]}.{base[1]}.{n['third_octet']}.{last}" for last in (3, 2)]
            inside(here, "sh", "-c", "cat >/root/swapped.yaml", stdin=json.dumps(swapped))
            said = inside(here, COMMAND, "change", "/root/swapped.yaml", "--anyway")
            say(said.startswith("REFUSED"), "swapping the two addresses is refused")

            # the other router returns with the old settings, after the firewall no longer knows its old address
            subprocess.run(pct("stop", there), check=False)
            until(20, lambda: "--anyway" in inside(here, COMMAND, "change", "/root/new.yaml"))
            inside(here, COMMAND, "change", "/root/new.yaml", "--anyway", "--label", "Router addresses, alone")
            inside(here, COMMAND, "confirm")
            inside(here, "nft", "flush", "set", "inet", "routemox", "moved_router")
            began = time.time()
            subprocess.run(pct("start", there), check=False)
            say(
                until(60, lambda: text("a") == text("b")),
                f"the other router caught up after {time.time() - began:.0f} s",
            )
            time.sleep(10)
            say(state(active).get("role") == ACTIVE, "the same router is still active")
            print(f"   it became active {became_active(began)} times, longest silence {traffic.gap(began):.2f} s")
            say(
                until(40, lambda: state(idle).get("role") == "BACKUP" and are_there()),
                "it is idle, with its new address",
            )
    # The device keeps its addresses here. A number set by hand gives its gateway another MAC address.
    last = list(settings(active)["networks"])[-1]
    guest = settings(active)["networks"][last]
    octet = guest["third_octet"] + 100
    elsewhere = {"third_octet": octet}
    if guest.get("router_addresses"):  # they move along, or they would be outside the network
        elsewhere["router_addresses"] = [f"{base[0]}.{base[1]}.{octet}.{NEW[r]}" for r in ("a", "b")]
    with Traffic() as traffic:
        for what, name, news in (
            ("another third octet", last, elsewhere),
            ("another VRRP number", last, {"vrrp_id": 200}),
            ("another VRRP number for the device's network", "home", {"vrrp_id": 201}),
        ):
            changed = settings(active)
            changed["networks"][name].update(news)
            inside(here, "sh", "-c", "cat >/root/moved.yaml", stdin=json.dumps(changed))
            step(traffic, what, "change", "/root/moved.yaml")
            step(traffic, f"{what}, cancel", "cancel")
    # Every address changes, the device's too, so nothing is said about its traffic.
    moved = settings(active)
    for n in moved["networks"].values():
        n["third_octet"] += 100
        n.pop("router_addresses", None)
    inside(here, "sh", "-c", "cat >/root/moved.yaml", stdin=json.dumps(moved))
    until(30, lambda: all(state(n).get("failed") == [] for n in ROUTERS))
    began = time.time()
    said = inside(here, COMMAND, "change", "/root/moved.yaml")
    say(said.startswith("WAITING"), "every third octet changes" + ("" if said.startswith("WAITING") else f": {said}"))
    time.sleep(5)
    say(became_active(began) == 0, "the idle router stayed idle")
    inside(here, COMMAND, "cancel")
    time.sleep(5)
    say(became_active(began) == 0 and state(active).get("role") == ACTIVE, "there and back, the roles stayed the same")
    until(30, lambda: all(state(n).get("failed") == [] for n in ROUTERS))
    inside(here, "sh", "-c", "rm -f /root/new.yaml /root/swapped.yaml /root/moved.yaml")
    print(inside(here, COMMAND, "back", first))
    print(inside(here, COMMAND, "confirm"))
    say(text("a") == text("b") and "router_addresses" not in text("a"), "back to the start")
    return 1 if changes.failed else 0


if __name__ == "__main__":
    sys.exit(main())
