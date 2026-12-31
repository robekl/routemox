"""DHCP reservations, lease times, and DNS names for DHCP clients: made-up devices ask for an address. About a minute.

  python3 -B lab/clients.py                 OTHER=HOST before it if router b is on another host

Run on the Proxmox host. Each line starts with OK or FAILED. At the end, the settings are as before.
"""

import copy
import re
import sys
import time

import changes
from changes import inside, keep, say, settings, state, until
from intercept import answered
from names import ACTIVE, GUEST, GUEST_GATEWAY, HOME, HOME_GATEWAY, HOME_NET, ROUTERS

LOG = "journalctl -u routemox-watch --since -3min -o cat | grep names: | sort -u"
PHONE, BOX = "ff:00:00:00:01:4c:41:42", "01:4c:41:42:01"  # what dhclient sends as its client ID
CARDS = {}  # name of the card: its container


def device(container, card, *command):
    """dhclient with a card, and so a MAC address, of its own. -sf /bin/true: the address is not put on the card."""
    if card not in CARDS:
        inside(container, "ip", "link", "add", card, "link", "eth0", "type", "macvlan", "mode", "bridge")
        inside(container, "ip", "link", "set", card, "up")
        CARDS[card] = container
    files = ("-sf", "/bin/true", "-cf", f"/run/{card}.conf", "-lf", f"/run/{card}.leases", "-pf", f"/run/{card}.pid")
    return inside(container, "timeout", "15", "dhclient", *command, *files, card)


def asks(container, card, name, *more):
    """Returns the address that the device got. more: what else it sends"""
    sends = "".join(f"send {s};\n" for s in (f'host-name "{name}"', *more))
    inside(container, "sh", "-c", f"cat >/run/{card}.conf", stdin=sends)
    said = device(container, card, "-1", "-v")
    if not (told := re.search(r"bound to (\S+)", said)):
        sys.exit(f"{card} got no address: {said[-500:]}")
    return told[1]


def look(name, server=HOME_GATEWAY, container=HOME):
    return inside(container, "dig", "+short", "+time=1", "+tries=1", f"@{server}", *name.split()).split()


def soon(wanted, name, seconds=15, **where):
    began = time.monotonic()
    ok = until(seconds, lambda: look(name, **where) == wanted)
    return ok, f"after {time.monotonic() - began:.1f} s"


def main():
    here = next((r for r in ROUTERS if state(r).get("role") == ACTIVE), None)
    if not say(here is not None, f"router {here} is active"):
        return 1
    before = settings(here)
    domain = before.get("domain", "home.arpa")
    try:
        laptop = asks(HOME, "lab1", "Kim's Laptop")
        full = f"kim-s-laptop.{domain}"
        ok, when = soon([laptop], full)
        say(laptop and ok, f"a new device has a name: {full}, {laptop}, {when}")
        say(look(f"-x {laptop}") == [f"{full}."], "and the way back")
        for r, last in zip(ROUTERS, (2, 3), strict=True):
            ok, when = soon([laptop], full, server=f"{HOME_NET}.{last}")
            say(ok, f"router {r} itself answers too, {when}")

        guest = asks(GUEST, "lab2", "kim-s-laptop")
        time.sleep(5)
        say(guest and look(full) == [laptop], f"a guest at {guest} with the same name does not get it")
        asks(GUEST, "lab3", "guests-phone")
        say(until(15, lambda: look(f"guests-phone.{domain}")), "another guest has a name")

        own = look(f"routemox.{domain}")
        for card, name in (("lab4", "routemox"), ("lab5", "wpad")):
            asks(HOME, card, name)
        time.sleep(5)
        say(own and look(f"routemox.{domain}") == own, "nobody can take the router's name")
        say(answered(HOME, HOME_GATEWAY, f"wpad.{domain}") == "NXDOMAIN", "nobody can be wpad")

        inside(ROUTERS[here], "unbound-control", "reload_keep_cache")
        gone = answered(HOME, HOME_GATEWAY, full)
        ok, when = soon([laptop], full, seconds=40)
        say(ok, f"after a reload of Unbound ({gone}) the name is back, {when}")
        inside(ROUTERS[here], "systemctl", "restart", "unbound")
        ok, when = soon([laptop], full)
        say(ok, f"after a restart of Unbound, {when}")

        new = copy.deepcopy(before)
        new.setdefault("dns", {})["dhcp_names"] = {"networks_left_out": ["guest"]}
        say("KEPT" in keep(here, new, "No names for guests"), "leave the guest network out")
        say(until(15, lambda: not look(f"guests-phone.{domain}")), "the guest's name is gone")
        say(soon([laptop], full)[0], "the one at home is there")

        new = copy.deepcopy(before)
        new.setdefault("reservations", []).extend(
            [
                {"name": "lab-phone", "client_id": PHONE, "network": "home", "note": "only its name"},
                {"name": "lab-box", "client_id": BOX, "address": f"{HOME_NET}.77"},
            ]
        )
        new["networks"]["home"]["lease_minutes"] = 5
        say("KEPT" in keep(here, new, "Reservations by client ID, and a shorter lease"), "reserve by client ID")
        full = f"lab-phone.{domain}"
        for card in ("lab6", "lab7"):  # the same client ID with another MAC address
            phone = asks(HOME, card, "some-name", f"dhcp-client-identifier {PHONE}", "dhcp-lease-time 60")
            ok, when = soon([phone], full)
            say(ok, f"{card} has the reserved name and an automatic address: {phone}, {when}")
        lasts = re.findall(r"dhcp-lease-time (\d+)", inside(HOME, "cat", "/run/lab7.leases"))
        say(lasts and set(lasts) == {"300"}, f"its lease lasts 5 minutes, although it asked for one: {lasts} s")
        box = asks(HOME, "lab8", "other", f"dhcp-client-identifier {BOX}")
        say(box == f"{HOME_NET}.77", f"a client ID has its reserved address: {box}")
        asks(GUEST, "lab9", "x", f"dhcp-client-identifier {PHONE}")
        time.sleep(5)
        say(look(full) == [phone], "a guest with the same client ID does not get the name")

        full = f"kim-s-laptop.{domain}"
        device(HOME, "lab1", "-r")
        ok, when = soon([guest], full)
        say(ok, f"a device that gives its address back loses its name to the guest who wanted it too, {when}")
        device(GUEST, "lab2", "-r")
        say(soon([], full)[0], "the guest gives it back as well")
        asked = answered(GUEST, GUEST_GATEWAY, full)
        say(asked == "NXDOMAIN", f"and nobody has it now: {asked}")
    finally:
        for card, container in CARDS.items():
            device(container, card, "-r")
            inside(container, "ip", "link", "delete", card)
        if settings(here) != before:
            say("KEPT" in keep(here, before, "As before"), "the settings are as before")
    for r in ROUTERS:
        said = inside(ROUTERS[r], "sh", "-c", LOG)
        say(not said.strip(), f"router {r} had no trouble: {said.strip()[:200]}")
    return 1 if changes.failed else 0


if __name__ == "__main__":
    sys.exit(main())
