"""A few DNS questions to a server of one's choice. For the router's own DNS server, health.py has a simpler one."""

import ipaddress
import secrets
import socket
import ssl
import struct

A, NS, TXT, AAAA = 1, 2, 16, 28
SECONDS = 3


class Malformed(ValueError):
    pass


def question(name, kind):
    """RFC 1035, section 4.1. With "recursion desired", which the servers of a domain ignore"""
    parts = [p.encode() for p in name.rstrip(".").split(".")]
    if not all(0 < len(p) < 64 for p in parts):
        raise Malformed(name)
    asked = b"".join(bytes([len(p)]) + p for p in parts) + b"\0" + struct.pack(">HH", kind, 1)
    return secrets.token_bytes(2) + struct.pack(">5H", 0x0100, 1, 0, 0, 0) + asked


def read_name(packet, at):
    """(name, where it ends). A name may point back to an earlier one (section 4.1.4)."""
    parts, end = [], None
    for _ in range(128):  # more than any name has, so a loop of pointers ends too
        length = packet[at]
        if length >= 0xC0:
            end = end or at + 2
            at = struct.unpack(">H", packet[at : at + 2])[0] & 0x3FFF
        elif length == 0:
            return ".".join(parts).lower(), end or at + 1
        else:
            parts.append(packet[at + 1 : at + 1 + length].decode("ascii", "replace"))
            at += 1 + length
    raise Malformed("name")


def read(packet, asked, kind):
    """The answers of this kind: names, addresses or texts. None if this is no answer to the question."""
    found = records(packet, asked, kind)
    return None if found is None else [value for _, value in found]


def records(packet, asked, kind):
    """`read`, but each with the name that it belongs to: after an alias, that is another one than the name asked for"""
    try:
        if packet[:2] != asked[:2] or not packet[2] & 0x80 or packet[12 : len(asked)].lower() != asked[12:].lower():
            return None
        count, at, found = struct.unpack(">H", packet[6:8])[0], len(asked), []
        for _ in range(count):
            owner, at = read_name(packet, at)
            its_kind, _, _, length = struct.unpack(">HHIH", packet[at : at + 10])
            at += 10
            data, start, at = packet[at : at + length], at, at + length
            if len(data) != length:
                raise Malformed("cut off")
            if its_kind != kind:
                continue
            if kind == A:
                found.append((owner, str(ipaddress.IPv4Address(data))))
            elif kind == AAAA:
                found.append((owner, str(ipaddress.IPv6Address(data))))
            elif kind == NS:
                found.append((owner, read_name(packet, start)[0]))
            else:  # one text in several pieces (RFC 7208, section 3.3)
                pieces, i = [], 0
                while i < length:
                    pieces.append(data[i + 1 : i + 1 + data[i]])
                    i += 1 + data[i]
                found.append((owner, b"".join(pieces).decode("ascii", "replace")))
        return found
    except (IndexError, struct.error, ValueError):
        return None


def ask(name, kind, server="127.0.0.1"):
    """The answers, or None without one"""
    asked = question(name, kind)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(SECONDS)
            s.connect((server, 53))  # so that only this server can answer
            s.send(asked)
            return read(s.recv(4096), asked, kind)
    except OSError:
        return None


def ask_over_tls(name, kind, server, hostname, port):
    """[(name, answer)] from a server for DNS over TLS (RFC 7858), or None without an answer"""
    asked = question(name, kind)
    try:
        with (
            socket.create_connection((server, port), SECONDS) as s,
            ssl.create_default_context().wrap_socket(s, server_hostname=hostname) as secure,
        ):
            secure.sendall(struct.pack(">H", len(asked)) + asked)  # over TCP, the length comes first
            with secure.makefile("rb") as answer:
                return records(answer.read(int.from_bytes(answer.read(2))), asked, kind)
    except OSError:
        return None


def servers(name, ask=ask, through=("127.0.0.1",)):
    """The addresses of the servers that decide about this name: those of the nearest domain above it. through: DNS
    servers that know the way, one after the other until one answers"""

    def first(name, kind):
        return next((found for server in through if (found := ask(name, kind, server)) is not None), None) or []

    parts = name.split(".")
    for i in range(len(parts) - 1):
        if names := first(".".join(parts[i:]), NS):
            return [a for n in names for a in first(n, A)]
    return []
