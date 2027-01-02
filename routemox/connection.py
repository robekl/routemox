"""Finds one open connection in the kernel's table, for a sensor on the WAN side such as Suricata: it sees only the
router's public address, and wants to know which device is behind it.

The kernel shows its connections only to a program with CAP_NET_ADMIN, which could also change the firewall. So this is
a program of its own: only monitor.py reaches it, over a socket with a group for the two of them, and it takes nothing
but a protocol, two addresses and two ports. It asks for exactly one connection, which takes the kernel no longer with
many of them, and it never changes anything.
"""

import contextlib
import errno
import json
import socket
import struct

from routemox.ondemand import CONNECTION_SOCKET, answer_each, given_socket

PROTOCOLS = {"tcp": 6, "udp": 17}
LONGEST = 1000  # bytes of a question
ANSWER_SECONDS = 2
START_SECONDS = 5  # systemd may have to start this program first
NOT_THERE = {errno.ENOENT, errno.ENETUNREACH, errno.EHOSTUNREACH}

# linux/netlink.h, rtnetlink.h, netfilter/nfnetlink.h and netfilter/nfnetlink_conntrack.h
ROUTES, NETFILTER = 0, 12  # which part of the kernel a netlink socket talks to
REQUEST, NESTED, PLAIN = 1, 0x8000, 0x3FFF
ERROR, ROUTE, GET_ROUTE, CONNECTION, GET_CONNECTION = 2, 24, 26, 0x100, 0x101
TO, OWN_ADDRESS, LOCAL = 1, 7, 2  # RTA_DST, RTA_PREFSRC, RTN_LOCAL
ASKED, ANSWERED = 1, 2  # CTA_TUPLE_ORIG, CTA_TUPLE_REPLY: how the packets of each direction look
ADDRESSES, PROTOCOL = 1, 2  # CTA_TUPLE_IP, CTA_TUPLE_PROTO
NUMBER, PORT, TO_PORT = 1, 2, 3  # CTA_PROTO_NUM, _SRC_PORT, _DST_PORT
PLACES = {socket.AF_INET: (1, 2), socket.AF_INET6: (3, 4)}  # CTA_IP_V4_SRC and _DST, and those for IPv6


def attribute(kind, data):
    """netlink(7): length and kind, then the data, filled up to a multiple of 4"""
    return struct.pack("=HH", 4 + len(data), kind) + data + bytes(-len(data) % 4)


def attributes(data):
    """{kind: data}"""
    found, at = {}, 0
    while at + 4 <= len(data):
        length, kind = struct.unpack_from("=HH", data, at)
        if length < 4:
            break
        found[kind & PLAIN] = data[at + 4 : at + length]
        at += (length + 3) & ~3
    return found


def packed(way):
    """way: (family, protocol, address, port, to which address, to which port)"""
    family, protocol, address, port, to, to_port = way
    addresses = zip(PLACES[family], (address, to), strict=True)
    ports = attribute(PORT, port.to_bytes(2)) + attribute(TO_PORT, to_port.to_bytes(2))
    return attribute(
        NESTED | ADDRESSES, b"".join(attribute(k, socket.inet_pton(family, a)) for k, a in addresses)
    ) + attribute(NESTED | PROTOCOL, attribute(NUMBER, bytes([protocol])) + ports)


def unpacked(family, data):
    parts = attributes(data)
    addresses, protocol = attributes(parts[ADDRESSES]), attributes(parts[PROTOCOL])
    source, to = (socket.inet_ntop(family, addresses[k]) for k in PLACES[family])
    port, to_port = (int.from_bytes(protocol[k]) for k in (PORT, TO_PORT))
    return (family, protocol[NUMBER][0], source, port, to, to_port)


def talk(part, kind, data):
    """One question to the kernel. Returns what follows the header of its answer, or None if there is no such thing."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, part) as s:
        s.settimeout(ANSWER_SECONDS)
        s.bind((0, 0))
        s.sendto(struct.pack("=IHHII", 16 + len(data), kind, REQUEST, 1, 0) + data, (0, 0))
        answer = s.recv(65536)
    length, kind = struct.unpack_from("=IH", answer)
    if kind != ERROR:
        return answer[16:length]
    code = -struct.unpack_from("=i", answer, 16)[0]
    if code in NOT_THERE:
        return None
    raise OSError(code, "netlink")


def way_to(family, address, talk):
    """(is it an address of this router itself, the address with which the router reaches it)"""
    to = socket.inet_pton(family, address)
    answer = talk(ROUTES, GET_ROUTE, struct.pack("=8BI", family, 8 * len(to), *[0] * 7) + attribute(TO, to))
    if answer is None:
        return False, None
    own = attributes(answer[12:]).get(OWN_ADDRESS)
    return answer[7] == LOCAL, own and socket.inet_ntop(family, own)


def find(protocol, outside, outside_port, wan, wan_port, talk=talk):
    """{"address", "port", "opened_from", "own"} of the side at home, or None. own: the connection is this router's.
    wan: the address on this side as the sensor saw it. Without one, the address that the WAN has now."""
    family = socket.AF_INET6 if ":" in outside else socket.AF_INET
    wan = wan or way_to(family, outside, talk)[1]
    if not wan:
        return None
    seen = (family, PROTOCOLS[protocol], outside, outside_port, wan, wan_port)
    # The kernel finds a connection by either of its directions (nf_conntrack_find_get). What comes from outside is the
    # first one if the connection was opened there, and the answer to it otherwise.
    asked = struct.pack("=BBH", family, 0, 0) + attribute(NESTED | ASKED, packed(seen))
    answer = talk(NETFILTER, GET_CONNECTION, asked)
    if answer is None:
        return None
    parts = attributes(answer[4:])
    first, back = (unpacked(family, parts[k]) for k in (ASKED, ANSWERED))
    here, by = (back, "internet") if first == seen else (first, "inside")
    return {"address": here[2], "port": here[3], "opened_from": by, "own": way_to(family, here[2], talk)[0]}


def normal(address):
    """In the form in which everything else is written, or None"""
    for family in PLACES:
        with contextlib.suppress(OSError, ValueError):
            return socket.inet_ntop(family, socket.inet_pton(family, address))
    return None


def checked(given):
    """A question, if it is one"""
    protocol, outside, outside_port, wan, wan_port = given
    ports = all(type(p) is int and 0 < p < 65536 for p in (outside_port, wan_port))  # noqa: PLR2004
    addresses = [a for a in (outside, wan) if a is not None]
    good = all(isinstance(a, str) and normal(a) == a for a in addresses) and len({":" in a for a in addresses}) == 1
    if protocol not in PROTOCOLS or not ports or not good or outside is None:
        raise ValueError(given)
    return given


def answer(connection, find=find):
    connection.settimeout(ANSWER_SECONDS)
    with connection.makefile("rb") as file:
        asked = file.readline(LONGEST)
    try:
        found = find(*checked(json.loads(asked)))
    except OSError as error:  # the kernel's, and not that of somebody who gave up
        print(f"The kernel does not answer: {error}", flush=True)
        return
    connection.sendall(json.dumps(found).encode())


def ask(*question, path=CONNECTION_SOCKET):
    """For monitor.py: what `find` says. OSError if nobody answers."""
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(START_SECONDS)
        s.connect(path)
        s.sendall(json.dumps(question).encode() + b"\n")
        said = b""
        while part := s.recv(LONGEST):
            said += part
    if not said:
        raise OSError("no answer")
    return json.loads(said)


if __name__ == "__main__":
    answer_each(given_socket(), answer)
