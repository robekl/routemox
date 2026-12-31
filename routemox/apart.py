"""Both routers are active at once: notice it, and decide which one gives up.

It happens when they cannot hear each other on the inside networks but both still run, for example because the inside
cable of one host is out. Then both use the same address and MAC on the internet side, and connections break.

Each router knows it from the other one's report over the link between them. If the link is gone too, each sends a small
sign on the internet side once a second and listens for the other one's. Both the report and the sign say how many
devices this router reaches. Each counts once, when it notices, and keeps to that number, so both compare the same two
numbers and come to the same decision.
"""

import hashlib
import hmac
import json
import socket
import time
from pathlib import Path

from routemox import health
from routemox.generate.common import WAN
from routemox.link import KEY
from routemox.machine import run
from routemox.reach import arp_question

WAIT_SECONDS = 3  # a handover looks like this for a moment too
NO_NUMBER_SECONDS = 10  # the other router does not say how many it reaches
SEEN_SECONDS = 3
SILENT_SECONDS = 5  # the other router stopped, or only the link
# How long to stay out at least, by how often coming back was in vain. If the other router can be reached inside and it
# still was, VRRP does not get through, and coming back at once would repeat without end.
STAY_OUT_SECONDS = (0, 60, 300, 1800)
# Without the link there is no way to see whether the other one still runs, other than being active for a few seconds.
# By how often that was in vain.
LOOK_AGAIN_SECONDS = (30, 300)
# Many devices were asleep when the two compared, and now this one reaches more. So many more, for so long:
MORE_DEVICES, MORE_SECONDS = 2, 30
MINUTES_APART = 60  # the clocks of two hosts may differ, for example after a power cut
MOST_DEVICES = 200


def gives_up(router, mine, theirs, lasted):
    """Should this router give up? mine, theirs: devices each reaches, or None if not known yet. lasted: seconds."""
    if mine is None or lasted < WAIT_SECONDS:
        return False
    if theirs is None:
        return router == "b" and lasted >= NO_NUMBER_SECONDS
    return (mine, router == "a") < (theirs, router != "a")


def may_return(given_up, seen, now):
    """After giving up: is it time to be a normal idle router again?

    given_up: at, answered (devices), heard (when the link last worked, or None), more_since (when this one began to
    reach more, or None), vain: how often it came back in vain, for each reason.
    seen: partner (its report if it is fresh, or None), partner_inside (it answers on an inside network)

    Returns the reason, or None."""

    def step(seconds, why):
        return seconds[min(given_up["vain"].get(why, 0), len(seconds) - 1)]

    out = now - given_up["at"]
    if seen["partner"] and seen["partner"]["role"] != "MASTER":
        return "nobody"
    if seen["partner_inside"]:
        return "inside" if out >= step(STAY_OUT_SECONDS, "inside") else None
    more = given_up["more_since"] is not None and now - given_up["more_since"] >= MORE_SECONDS
    if more and out >= step(STAY_OUT_SECONDS, "more"):
        return "more"
    if seen["partner"]:
        return None
    if given_up["heard"] is not None:
        return "silent" if now - given_up["heard"] >= SILENT_SECONDS else None
    return "look" if out >= step(LOOK_AGAIN_SECONDS, "look") else None


# ---- the sign on the internet side

# In the unused end of an ARP request: a frame has at least 60 bytes, and the request needs only 42.
FRAME, REQUEST = 60, 42
MARK = b"rmx"
NO_NUMBER = 0xFFFF


def _seal(key, text):
    return hmac.new(key, text, hashlib.sha256).digest()[:8]


def sign(mac, address, router, reach, key, now):
    """An ordinary question for the modem's address, which it may answer, with our sign behind it: who sends it, how
    many devices it reaches, the minute, and a seal made with the key that only our two routers have."""
    number = NO_NUMBER if reach is None else min(reach, NO_NUMBER - 1)
    text = router.encode() + number.to_bytes(2, "big") + (int(now / 60) & 0xFFFF).to_bytes(2, "big")
    return (arp_question(mac, address) + MARK + text + _seal(key, text)).ljust(FRAME, b"\0")


def read_sign(frame, mac, key, now):
    """(router, devices it reaches or None), or None if this is not a sign of one of our two routers."""
    end = frame[REQUEST:]
    text, seal = end[3:8], end[8:16]
    if frame[6:12] != mac or not end.startswith(MARK) or not hmac.compare_digest(seal, _seal(key, text)):
        return None
    if ((int(now / 60) - int.from_bytes(text[3:5], "big") + MINUTES_APART) & 0xFFFF) > 2 * MINUTES_APART:
        return None  # an old one, sent again by somebody
    number = int.from_bytes(text[1:3], "big")
    return text[:1].decode(), None if number == NO_NUMBER else number


class Rival:
    """Is the other router active on the internet side?"""

    def __init__(self, router, key=Path("/") / KEY):
        self.router, self.key_file = router, key
        self.socket, self.seen, self.reach = None, None, None

    def look(self, now, address, reach):
        """Show our own sign, and look for the other one's. Returns (is it there, devices it reaches or None)."""
        try:
            key = self.key_file.read_bytes()
            if self.socket is None:
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
                s.bind((WAN, 0))
                s.setblocking(False)
                self.socket = s
            mac = self.socket.getsockname()[4]
            self.socket.send(sign(mac, address, self.router, reach, key, now))
            while True:
                # our own frames come back too, with our own letter
                found = read_sign(self.socket.recv(128), mac, key, now)
                if found and found[0] != self.router:
                    self.seen, self.reach = now, found[1]
        except BlockingIOError:
            pass
        except OSError:  # the card is down, or there is no key
            self.close()
        there = self.seen is not None and now - self.seen <= SEEN_SECONDS
        return there, self.reach if there else None

    def close(self):
        if self.socket:
            self.socket.close()
        self.socket = self.seen = None


# ---- who answers on the inside networks


def devices(site, leases, neighbors, now):
    """{network's name: addresses to ask}. leases: from Kea. neighbors: `ip -j -4 neigh`"""
    found = {n.name: set() for n in site.networks.values()}
    addresses = [r.address for r in site.reservations if r.address]
    addresses += [x["ip-address"] for x in leases if x.get("state", 0) == 0 and x["cltt"] + x["valid-lft"] > now]
    addresses += [x["dst"] for x in neighbors]
    own = {a for n in site.networks.values() for a in (n.gateway, n.router("a"), n.router("b"))}
    for address in list(dict.fromkeys(map(socket.inet_aton, map(str, addresses))))[:MOST_DEVICES]:
        for n in site.networks.values():
            if (ip := n.subnet.network_address.__class__(address)) in n.subnet and ip not in own:
                found[n.name].add(str(ip))
    return found


def ask(wanted, seconds=0.4):
    """Which addresses answer, and with which MAC address? wanted: {card: addresses}"""
    sockets, answered = [], {}
    try:
        for card, addresses in wanted.items():
            try:
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
                sockets.append(s)
                s.bind((card, 0))
                s.setblocking(False)
                for address in addresses:
                    s.send(arp_question(s.getsockname()[4], address))
            except OSError:
                continue  # a card that is not there reaches nobody
        until = time.monotonic() + seconds
        while time.monotonic() < until and sum(map(len, wanted.values())) > len(answered):
            for s in sockets:
                try:
                    frame = s.recv(128)
                except OSError:
                    continue
                if frame[12:14] == b"\x08\x06" and frame[20:22] == b"\0\2":
                    address = socket.inet_ntoa(frame[28:32])
                    if any(address in addresses for addresses in wanted.values()):
                        answered[address] = frame[22:28].hex(":")
            time.sleep(0.005)
    finally:
        for s in sockets:
            s.close()
    return answered


def look_inside(site, partner, now, known):
    """(devices that answer, devices asked, does the other router answer?)

    known: a list with the leases from the last time Kea answered. It does not run after giving up."""
    try:
        known[:] = health.kea("lease4-get-all").get("arguments", {}).get("leases", [])
    except (OSError, ValueError):
        pass
    neighbors = json.loads(run("ip", "-j", "-4", "neigh", "show").stdout or "[]")
    wanted = devices(site, known, neighbors, now)
    routers = {n.name: str(n.router(partner)) for n in site.networks.values()}
    cards = {n.interface: {*wanted[n.name], routers[n.name]} for n in site.networks.values()}
    answered = ask(cards)
    asked = {a for addresses in wanted.values() for a in addresses}
    return len(answered.keys() & asked), len(asked), bool(answered.keys() & set(routers.values()))
