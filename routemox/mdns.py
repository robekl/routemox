"""Passes mDNS on between networks, so that a phone finds a printer or a television in another one (RFC 6762).

mDNS stays in one network by design. This takes each packet from one network and sends it to those that may have it.
What may pass follows the firewall:

- A query goes to the networks that this one may reach, and to one with a device that an exception names. Only its
  questions pass: a query may also carry what the device has found already, or its own addresses (sections 7.1 and
  8.2).
- A response goes to the networks that may reach this one, as it is. With an exception, only that device's own.

It runs on both routers, and only the active one passes anything on. It has no rights of its own.
"""

import hashlib
import json
import selectors
import socket
import struct
import sys
import time
from pathlib import Path

CONFIG = Path("/etc/routemox/mdns.json")
ROLE = Path("/run/routemox/role")
PORT = 5353
GROUPS = {socket.AF_INET: "224.0.0.251", socket.AF_INET6: "ff02::fb"}  # section 3
TTL = 255  # section 11
LARGEST = 9000  # bytes (section 17)
HEADER = 12  # bytes of a DNS header (RFC 1035, section 4.1.1)
LONGEST_NAME = 255  # bytes (RFC 1035, section 3.1)
MOST_JUMPS = 10  # in one name
MOST_QUESTIONS = 100  # far more than an app asks at once
RESPONSE, OPCODE, TRUNCATED = 0x80, 0x78, 0x02  # in the third byte
UNICAST = 0x80  # in a question's class: "answer to me alone" (RFC 6762, section 5.4)
# The same packet from the same sender again so soon is not passed on. It could be going round in circles, if something
# else connects these networks too.
AGAIN_SECONDS = 1
MOST_PACKETS, MOST_BYTES = 200, 100_000  # from one network in a second
LOOK_SECONDS = 5


def name_end(data, start):
    """Where the name that starts here ends, or None if it is none. A name may go on in an earlier one (RFC 1035,
    section 4.1.4). Anything else could keep this service, or a careless device, busy for ever."""
    end, size, at, limit, jumps = None, 1, start, len(data), 0
    while at < limit and size <= LONGEST_NAME:
        length = data[at]
        if length == 0:
            return end or at + 1
        if length < 64:
            at, size = at + 1 + length, size + 1 + length
        elif length >= 192 and jumps < MOST_JUMPS:
            to = int.from_bytes(data[at : at + 2]) & 0x3FFF
            if to < HEADER:
                return None
            # from here on, all of it has to be before this name, because the rest of the packet may be cut off
            end, at, limit, jumps = end or at + 2, to, start, jumps + 1
        else:
            return None
    return None


def questions(data):
    """A query with nothing but its questions, and all of them ask for an answer to everybody: one that is sent to this
    router alone would not get further. None if there is none."""
    out, count, at = bytearray(data), int.from_bytes(data[4:6]), HEADER
    out[2] &= ~TRUNCATED
    out[6:HEADER] = bytes(6)  # no answers, authorities or additional records
    if not 0 < count <= MOST_QUESTIONS:
        return None
    for _ in range(count):
        end = name_end(out, at)
        if end is None or end + 4 > len(out):  # type and class
            return None
        at = end + 4
        out[at - 2] &= ~UNICAST  # before the next name is checked, which may go on here
    return bytes(out[:at])


class Passing:
    """Who gets what. No sockets here."""

    def __init__(self, config):
        self.reach = {tuple(pair) for pair in config["reach"]}  # (from, to)
        self.devices = {tuple(d) for d in config["devices"]}  # (from, to, address of the device)
        self.networks = tuple(config["networks"])
        self.partner = set(config["partner"])  # the other router's addresses: it may be active for a moment too
        self.second, self.packets, self.bytes = 0, {}, {}
        self.seen = {}

    def on(self, network, sender, data, now):
        """(the networks that this goes to, what to send)"""
        sender = sender.split("%")[0]  # "fe80::3%vlan20": without the card
        if sender in self.partner or not HEADER <= len(data) <= LARGEST or not self.may(network, len(data), now):
            return [], b""
        if data[2] & OPCODE:  # must be ignored (RFC 6762, section 18.3)
            return [], b""
        others = [n for n in self.networks if n != network]
        if data[2] & RESPONSE:
            to = [n for n in others if (n, network) in self.reach or (n, network, sender) in self.devices]
        else:
            asked = self.reach | {(source, to) for source, to, _ in self.devices}
            to, data = [n for n in others if (network, n) in asked], questions(data)
        if not to or not data or self.again((network, sender, hashlib.blake2b(data, digest_size=16).digest()), now):
            return [], b""
        return to, data

    def may(self, network, size, now):
        if not 0 <= now - self.second < 1:
            self.second, self.packets, self.bytes = now, {}, {}
            self.seen = {k: at for k, at in self.seen.items() if 0 <= now - at < AGAIN_SECONDS}
        self.packets[network] = self.packets.get(network, 0) + 1
        self.bytes[network] = self.bytes.get(network, 0) + size
        return self.packets[network] <= MOST_PACKETS and self.bytes[network] <= MOST_BYTES

    def again(self, mark, now):
        if 0 <= now - self.seen.get(mark, -AGAIN_SECONDS) < AGAIN_SECONDS:
            return True
        self.seen[mark] = now
        return False


def listen(card, family):
    """A socket for one card. Another one on the same port may be there for each other card."""
    index = socket.if_nametoindex(card)
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, card.encode())
    if family == socket.AF_INET:
        group = socket.inet_aton(GROUPS[family]) + struct.pack("@4si", b"\0\0\0\0", index)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, group)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, TTL)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
    else:
        group = socket.inet_pton(family, GROUPS[family]) + struct.pack("@I", index)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, group)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, TTL)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
    s.bind(("", PORT))
    s.setblocking(False)
    return s


def main():
    config = json.loads(CONFIG.read_text())
    passing, chosen, sockets = Passing(config), selectors.DefaultSelector(), {}
    cards = {n["card"]: socket.if_nametoindex(n["card"]) for n in config["networks"].values()}
    for name, n in config["networks"].items():
        for family in (socket.AF_INET, *([socket.AF_INET6] if n["ipv6"] else [])):
            sockets[name, family] = listen(n["card"], family)
            chosen.register(sockets[name, family], selectors.EVENT_READ, (name, family))
    looked, active = 0, False
    while True:
        for key, _ in chosen.select(LOOK_SECONDS):
            network, family = key.data
            try:
                data, sender = key.fileobj.recvfrom(LARGEST + 1)
            except OSError:
                continue
            now = time.monotonic()
            if now - looked >= 1:
                looked, active = now, ROLE.exists() and ROLE.read_text() == "MASTER"
            found, data = passing.on(network, sender[0], data, now) if active else ((), b"")
            for to in found:
                if (to, family) in sockets:
                    try:
                        sockets[to, family].sendto(data, (GROUPS[family], PORT))
                    except OSError as error:  # the card is down, or the packet does not fit
                        print(f"{to}: {error}", flush=True)
        if not cards.items() <= {name: index for index, name in socket.if_nameindex()}.items():
            sys.exit("a card was made again")  # systemd starts this again


if __name__ == "__main__":
    main()
