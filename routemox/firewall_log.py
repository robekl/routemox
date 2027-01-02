"""Writes down what the firewall blocked, and why. See "Firewall log" in docs/reference/firewall.md.

The firewall hands the first bytes of a blocked packet to one program ("log group" in nft(8)). Anybody on the internet
can choose what is in them. So this program asks the kernel for the packets, which needs the right to administer the
network, and then starts again without any right: what reads them may do nothing.

The firewall limits how many it hands over, and this program how many lines it writes, or a flood would push older
messages out of the journal. Whatever is left out is counted, and the count is written down.
"""

import contextlib
import errno
import json
import os
import re
import socket
import struct
import sys
import time
from pathlib import Path

from routemox import foreign
from routemox.connection import ERROR, NETFILTER, REQUEST, attribute, attributes, normal

CONFIG = Path("/etc/routemox/firewall-log.json")
COUNTED = Path("/run/routemox/firewall-counted.json")  # what the firewall has counted, from live.py
UNIT = "routemox-firewall-log"
STATE = f"run/{UNIT}/blocked.json"
GROUP = 13  # of the kernel's; only one program can have it
BYTES = 128  # of each packet: enough for addresses and ports
BUFFER = 1 << 20
LATE_SECONDS = 1  # after that, the kernel hands over what it has collected
INSIDE, INTERNET = "inside", "internet"
SIDES = INSIDE, INTERNET
REASONS = {  # the codes in the log, and what the page says
    "no-rule": "No rule allows it.",
    "wrong-source": "The sender’s address does not belong to where it came from.",
    "private-address": "This network may not reach private addresses behind the WAN.",
    "to-attacker": "The destination is a known attacker.",
    "from-attacker": "The sender is a known attacker.",
    "blocked-device": "The device is blocked from the internet.",
    "mapping-too-long": "It asked for an open port for a longer time than is allowed.",
}
MINUTE, HOUR, DAY = 60, 3600, 86400
# In an hour: for each side, and for each device or address, so that a noisy television does not hide the others
LINES_AN_HOUR, LINES_OF_ONE = 300, 60
MOST_OPEN = 1000
MOST_SHOWN, SHOWN_OF_ONE = 50, 10  # on the page
LONGEST = 65_536  # bytes of the file for the page

# linux/netfilter/nfnetlink_log.h
PACKET, SETUP = 0x400, 0x401
COMMAND, MODE, WAIT = 1, 2, 4  # NFULA_CFG_CMD, _MODE, _TIMEOUT
BIND, WITH_PACKET = 1, 2  # NFULNL_CFG_CMD_BIND, NFULNL_COPY_PACKET
CARD_IN, CARD_OUT, SENDER, DATA, PREFIX = 4, 5, 8, 9, 10
ACKNOWLEDGE = 4
SYNC_LINK = "(sync)"  # in brackets like the VPN, so no network can have such a name
PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}


def subscribe():
    """A socket that gets what the firewall blocked"""
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETFILTER)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, BUFFER)
    s.bind((0, 0))
    mode = struct.pack(">IBB", BYTES, WITH_PACKET, 0)
    data = struct.pack(">BBH", 0, 0, GROUP) + attribute(COMMAND, bytes([BIND])) + attribute(MODE, mode)
    data += attribute(WAIT, struct.pack(">I", 100 * LATE_SECONDS))
    s.send(struct.pack("=IHHII", 16 + len(data), SETUP, REQUEST | ACKNOWLEDGE, 1, 0) + data)
    while True:
        answer = s.recv(LONGEST)
        if struct.unpack_from("=H", answer, 4)[0] == ERROR:
            code = -struct.unpack_from("=i", answer, 16)[0]
            if code:
                raise OSError(code, "the kernel does not hand over what the firewall blocks")
            return s


def without_rights(s):
    """Start this program again with the same socket and no rights (setpriv(1)). With NoNewPrivileges= in its unit, it
    cannot get any back."""
    s.set_inheritable(True)
    command = ("setpriv", "--inh-caps=-all", "--ambient-caps=-all", sys.executable, "-m", "routemox.firewall_log")
    os.execvp(command[0], (*command, str(s.fileno())))  # noqa: S606


def packets(data):
    """What is in one answer of the kernel: [attributes]"""
    at, found = 0, []
    while at + 20 <= len(data):
        length, kind = struct.unpack_from("=IH", data, at)
        if length < 20:
            break
        if kind == PACKET:
            found.append(attributes(data[at + 20 : at + length]))
        at += (length + 3) & ~3
    return found


def addressed(data):
    """(protocol, source, its port, destination, its port) of an IP packet, or None. A port is None where there is
    none."""
    try:
        if data[0] >> 4 == 4:  # noqa: PLR2004
            start, protocol, later = (data[0] & 15) * 4, data[9], int.from_bytes(data[6:8]) & 0x1FFF
            source, to = (socket.inet_ntop(socket.AF_INET, data[i : i + 4]) for i in (12, 16))
        else:
            start, protocol, later = 40, data[6], 0
            source, to = (socket.inet_ntop(socket.AF_INET6, data[i : i + 16]) for i in (8, 24))
        name = PROTOCOLS.get(protocol, str(protocol))
        ports = [None, None]
        if name in ("tcp", "udp") and not later:  # only the first part of a packet has the ports
            ports = struct.unpack_from(">HH", data, start)
        return name, source, ports[0], to, ports[1]
    except (IndexError, ValueError, struct.error):
        return None


def card(data):
    """The name of a network card"""
    with contextlib.suppress(OSError, struct.error):
        return socket.if_indextoname(struct.unpack(">I", data)[0])
    return None


def at(address, port):
    return address if port is None else f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


class Log:
    def __init__(self, config, write=print, card=card):
        """config: {"cards": {card: the name of its network}, "wan", "internet": whether it gets what came from there,
        which is only counted otherwise}"""
        self.cards, self.wan, self.write, self.card = config["cards"], config["wan"], write, card
        self.only_counted = () if config["internet"] else (INTERNET,)
        self.open = {}  # what was written down in the last minute: {key: how often again since then}
        self.hour, self.lines = None, {}  # {side, or (side, who): lines in this hour}
        self.left = dict.fromkeys(SIDES, 0)
        # {side: what the firewall had counted}, {side: {second: packets taken}}, {side: perhaps left out}
        self.total, self.taken = dict.fromkeys(SIDES), {side: {} for side in SIDES}
        self.missing, self.counted_at = dict.fromkeys(SIDES, 0), None
        self.shown, self.hours, self.since = {}, {}, None

    def place(self, name):
        return INTERNET if name == self.wan else self.cards.get(name, SYNC_LINK) if name else "router"

    def room(self, side, who, now):
        """Is there room for one more line in this hour?"""
        if self.hour != now // HOUR:
            self.hour, self.lines = now // HOUR, {}
        used = {side: self.lines.get(side, 0) + 1, (side, who): self.lines.get((side, who), 0) + 1}
        if used[side] > LINES_AN_HOUR or used[side, who] > LINES_OF_ONE:
            return False
        self.lines |= used
        return True

    def take(self, packet, now):
        """One packet that the firewall handed over"""
        found = addressed(packet.get(DATA, b""))
        reason = packet.get(PREFIX, b"").rstrip(b"\0").decode("ascii", "replace")
        came = self.place(self.card(packet.get(CARD_IN, b"")) or "gone")
        side = INTERNET if came == INTERNET else INSIDE
        self.taken[side][int(now)] = self.taken[side].get(int(now), 0) + 1
        if not found or reason not in REASONS:
            self.left[side] += 1
            return
        protocol, source, port, to, to_port = found
        sender = packet.get(SENDER, b"")[4:10]  # after its length
        mac = sender.hex(":") if side == INSIDE and len(sender) == 6 else None  # noqa: PLR2004
        goes = self.place(self.card(packet.get(CARD_OUT, b"")))
        key = (reason, came, goes, protocol, mac or source, to, to_port)
        if side == INSIDE:
            self.show(key, source, now)
        if key in self.open:
            self.open[key][0] += 1
            self.open[key][1] = port
        elif len(self.open) < MOST_OPEN and self.room(side, key[4], now):
            self.open[key] = [0, port, source]
            self.line(key, source, port, 1)
        else:
            self.left[side] += 1

    def line(self, key, source, port, count):
        reason, came, goes, protocol, who, to, to_port = key
        mac = f" mac={who}" if who != source else ""
        self.write(
            f"BLOCKED reason={reason} from={came} to={goes} protocol={protocol} source={at(source, port)} "
            f"destination={at(to, to_port)}{mac} packets={count}"
        )

    def show(self, key, source, now):
        """For the page: what devices tried"""
        before = self.shown.pop(key, (0, None, None))
        self.shown[key] = before[0] + 1, source, int(now)  # at the end: the newest
        of_one = [k for k in self.shown if k[4] == key[4]]
        if len(of_one) > SHOWN_OF_ONE:
            del self.shown[of_one[0]]
        elif len(self.shown) > MOST_SHOWN:
            del self.shown[next(iter(self.shown))]

    def counted(self, totals):
        """totals: {"at", side: the packets that the firewall itself has counted}. It starts from 0 when its rules
        change.

        A packet arrives here up to a second later than it is counted. So what seems to be missing is believed only as
        far as the next numbers say so too, and may be a little less than it was."""
        when = totals.get("at")
        if type(when) not in (int, float) or when == self.counted_at:
            return
        self.counted_at = when
        for side in SIDES:
            total, before = totals.get(side), self.total[side]
            if type(total) is not int:
                continue
            new = 0 if before is None else total - before if total >= before else total
            self.total[side] = total
            came = sum(n for second, n in self.taken[side].items() if second < when + LATE_SECONDS)
            self.taken[side] = {second: n for second, n in self.taken[side].items() if second >= when + LATE_SECONDS}
            if before is None or total < before:
                self.missing[side] = 0
            if before is None:
                continue  # what came before this program started
            if side not in self.only_counted:
                balance = self.missing[side] + new - came
                left = max(0, min(self.missing[side], balance))
                self.left[side] += left
                self.missing[side] = balance - left
            if side == INTERNET and new:
                self.hours[int(when // HOUR)] = self.hours.get(int(when // HOUR), 0) + new

    def minute(self, now):
        """What came again since the last minute, and what was left out"""
        for key, (count, port, source) in list(self.open.items()):
            side = INTERNET if key[1] == INTERNET else INSIDE
            if not count:
                del self.open[key]
            elif self.room(side, key[4], now):
                self.line(key, source, port, count)
                self.open[key][0] = 0
            else:
                self.left[side] += count
                del self.open[key]
        for side in SIDES:
            if self.left[side]:
                self.write(f"LEFT-OUT from={side} packets={self.left[side]}")
                self.left[side] = 0
        self.hours = {hour: n for hour, n in self.hours.items() if hour > now // HOUR - 24}
        self.shown = {key: one for key, one in self.shown.items() if now - one[2] < DAY}

    def state(self, now):
        """For the page"""
        attempts = [
            {
                **{"reason": key[0], "from": key[1], "to": key[2], "protocol": key[3]},
                **{"mac": key[4] if key[4] != source else None, "source": source, "destination": key[5]},
                **{"port": key[6], "packets": count, "last": last},
            }
            for key, (count, source, last) in reversed(self.shown.items())
        ]
        since = max(self.since or now, now - DAY)  # it remembers nothing from before its start
        return {"at": int(now), "since": int(since), "attempts": attempts, "internet": sum(self.hours.values())}


def read(root=Path("/")):
    """What this router's program wrote for the page: {"at", "since", "attempts", "internet"}. It may have been
    taken over, so only what has the right form counts."""
    found = foreign.read(root / STATE, LONGEST)
    if not foreign.number(found.get("at")):
        return {}
    given = found.get("attempts")
    attempts = [one for one in map(attempt, given if isinstance(given, list) else ()) if one][:MOST_SHOWN]
    numbers = {part: foreign.number(found.get(part)) or 0 for part in ("at", "since", "internet")}
    return {**numbers, "attempts": attempts}


def attempt(given):
    reason = given.get("reason") if isinstance(given, dict) else None
    if not isinstance(reason, str) or reason not in REASONS:
        return None
    one = {part: foreign.line(given.get(part), 40) for part in ("from", "to", "protocol")}
    one |= {
        part: a if isinstance(a := given.get(part), str) and normal(a) else None for part in ("source", "destination")
    }
    mac = given.get("mac")
    one["mac"] = mac if isinstance(mac, str) and re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac) else None
    one |= {part: foreign.number(given.get(part)) for part in ("port", "packets", "last")}
    return {"reason": reason, **one}


def read_json(file):
    try:
        found = json.loads(file.read_text())
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def listen(s, log, state=Path("/") / STATE, counted=COUNTED, clock=time.time, goes_on=lambda: True):
    s.settimeout(1)
    last, log.since = None, clock()
    while goes_on():
        try:
            for packet in packets(s.recv(LONGEST)):
                log.take(packet, clock())
        except TimeoutError:
            pass
        except OSError as error:
            if error.errno != errno.ENOBUFS:  # more came than fits: the firewall's numbers say how many
                raise
        now = clock()
        if last is None or not 0 <= now - last < MINUTE:
            last = now
            log.counted(read_json(counted))
            log.minute(now)
            new = state.with_suffix(".new")
            with contextlib.suppress(OSError):  # a full disk: the journal still has it
                new.write_text(json.dumps(log.state(now)))
                new.replace(state)


def main(given):
    if not given:
        return without_rights(subscribe())
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETFILTER, fileno=int(given[0]))
    listen(s, Log(json.loads(CONFIG.read_text()), lambda line: print(line, flush=True)))


if __name__ == "__main__":
    main(sys.argv[1:])
