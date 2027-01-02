"""Runs a packet through one chain of a generated firewall, rule by rule, the way nftables would.

It knows only the expressions Routemox writes and stops on any other, so a new kind of rule cannot pass untested.
"""

import ipaddress
import re
import shlex
from dataclasses import dataclass, field


@dataclass
class Packet:
    iif: str
    dst: str
    src: str
    oif: str = ""
    proto: str = "tcp"
    dport: int = 0
    sport: int = 40000
    state: str = "new"
    dnat: bool = False
    icmp: str = ""
    back: str = ""  # the card that leads to the source; normally the one it came from
    mac: str = "02:00:00:00:00:99"
    sets: tuple = ()  # the addresses that are in every set right now, or ("name", address) for one set
    noted: list = field(default_factory=list)  # the sets that this packet was added to
    locals: tuple = ()  # the addresses of the router
    target: str = ""  # the address that neighbor discovery asks about
    payload: bytes = b""  # what follows the UDP header
    own: bool = True  # is `dst` an address of the card it came in on?
    group: bool = False  # is `dst` a broadcast or multicast address?
    over: tuple = ()  # the limits, and the sets with a limit for each, that are used up
    counted: list = field(default_factory=list)  # the counters that this packet was added to

    @property
    def version(self):
        return ipaddress.ip_address(self.dst).version


def chain(text, name):
    body = re.search(rf"^  chain {name} \{{\n(.*?)^  \}}", text, re.S | re.M)[1]
    return [line.split("  # ")[0].strip() for line in body.splitlines()]


def tokens(rule):
    out, group = [], None
    for t in shlex.split(rule.replace(", ", " ")):
        if t == "{":
            group = []
        elif t == "}":
            out.append(group)
            group = None
        elif group is not None:
            group.append(t)
        else:
            out.append(t)
    return out


def _in(value, wanted):
    return value in (wanted if isinstance(wanted, list) else [wanted])


def _address(value, wanted):
    address = ipaddress.ip_address(value)
    nets = [ipaddress.ip_network(w) for w in (wanted if isinstance(wanted, list) else [wanted])]
    return any(address.version == n.version and address in n for n in nets)


def _port(value, wanted):
    for w in wanted if isinstance(wanted, list) else [wanted]:
        first, _, last = w.partition("-")
        if int(first) <= value <= int(last or first):
            return True
    return False


def verdict(rule, p):
    """accept, drop, reject, reset, a translation target, or None when the rule does not match or only notes
    something."""
    t = tokens(rule)
    ok = True
    while t:
        word = t.pop(0)
        if word in ("accept", "drop", "masquerade"):
            return word if ok else None
        if word in ("return", "log"):
            return word if ok else None
        if word == "jump":  # only to the chains for the log, which decide nothing
            p.noted += [t[0]] if ok else []
            return None
        if word == "reject":
            assert t[0] == "with" and (t[1] == "icmpx" or t[1:] == ["tcp", "reset"]), rule
            assert t[1] != "tcp" or not ok or p.proto == "tcp", rule  # nft refuses such a rule without the protocol
            return ("reset" if t[1] == "tcp" else word) if ok else None
        if word == "update" and "limit" in t[1]:
            ok &= {4: "ip6", 6: "ip"}[p.version] not in t[1] and t[0].removeprefix("@") in p.over
            del t[:2]
            continue
        if word in ("update", "delete"):
            # what is noted says for which version of IP the rule is
            ok &= {4: "ip6", 6: "ip"}[p.version] not in t[1]
            p.noted += [("-" if word == "delete" else "") + t[0].removeprefix("@")] if ok else []
            return None
        if word == "snat":
            assert t[:2] == ["ip", "to"], rule
            assert not ok or p.version == 4, rule
            return t[2] if ok else None
        if word == "dnat":
            assert t[:2] in (["ip", "to"], ["ip6", "to"]), rule
            assert not ok or t[0] == ("ip" if p.version == 4 else "ip6"), rule
            return t[2] if ok else None
        if word in ("iif", "iifname"):
            not_equal = t[0] == "!="
            if not_equal:
                t.pop(0)
            ok &= _in(p.iif, t.pop(0)) != not_equal
        elif word == "oifname":
            ok &= _in(p.oif, t.pop(0))
        elif word == "fib":
            what, result = t.pop(0), t.pop(0)
            if result == "type":  # an address of the router, on whatever card
                kind = t.pop(0)
                assert what == "daddr" and kind in ("local", ["broadcast", "multicast"]), rule
                ok &= p.dst in p.locals if kind == "local" else p.group
                continue
            if result == ".":  # fib daddr . iif type != local: not an address of the card it came in on
                assert (what, t[:4]) == ("daddr", ["iif", "type", "!=", "local"]), rule
                del t[:4]
                ok &= not p.own
                continue
            assert result == "oifname", rule
            card = {"saddr": p.back or p.iif, "daddr": p.oif}[what]  # empty: no way there (nft(8), "fib expressions")
            not_equal = t[0] == "!="
            if not_equal:
                t.pop(0)
            ok &= _in(card, t.pop(0)) != not_equal
        elif word == "ether":
            assert t.pop(0) == "saddr", rule
            ok &= p.mac != ""  # a card without MAC addresses fits neither (nft(8), "ether")
            if t[0] == "!=":
                ok &= not _in(p.mac, t[1])
                del t[:2]
            else:
                ok &= (t.pop(0).removeprefix("@"), p.mac) in p.sets
        elif word in ("ip", "ip6"):
            version = 4 if word == "ip" else 6
            what = t.pop(0)
            if what == "hoplimit":
                t.pop(0)
                ok &= p.version == version
                continue
            address = p.src if what == "saddr" else p.dst
            assert what in ("saddr", "daddr"), rule
            ok &= p.version == version
            if t[0] == "&":
                mask, equals, wanted = t[1:4]
                assert equals == "=="
                del t[:4]
                ok &= p.version == version and int(ipaddress.ip_address(address)) & int(
                    ipaddress.ip_address(mask)
                ) == int(ipaddress.ip_address(wanted))
            elif t[0] == "!=":
                t.pop(0)
                ok &= not _address(address, t.pop(0))
            else:
                wanted = t.pop(0)
                if str(wanted).startswith("@"):
                    ok &= address in p.sets or (wanted[1:], address) in p.sets
                else:
                    ok &= _address(address, wanted)
        elif word in ("tcp", "udp"):
            ok &= p.proto == word
            if t[:2] == ["flags", "syn"]:
                del t[:2]
                ok &= p.state == "new"
                continue
            if t[:2] == ["option", "maxseg"]:
                assert t[2:4] == ["size", "set"] and t[4].isdigit(), rule
                p.noted += ["mss"] if ok else []
                return None
            # only one: nft wants the protocol again before each (measured, "udp sport 1 dport 2" is an error)
            if t and t[0] in ("dport", "sport"):
                ok &= _port(p.dport if t.pop(0) == "dport" else p.sport, t.pop(0))
        elif word == "icmpv6" and t[0] == "taddr":
            ok &= p.target != "" and _address(p.target, t[1])
            del t[:2]
        elif word in ("icmp", "icmpv6"):
            assert t.pop(0) == "type"
            wanted = t.pop(0)
            ok &= p.proto == word and _in(p.icmp, wanted)
        elif word == "ct":
            what = t.pop(0)
            if what == "state":
                wanted = t.pop(0)
                ok &= p.state in (wanted if isinstance(wanted, list) else wanted.split(","))
            else:
                assert (what, t.pop(0)) == ("status", "dnat")
                ok &= p.dnat
        elif word == "meta":
            what, wanted = t.pop(0), t.pop(0)
            ok &= {"l4proto": p.proto, "nfproto": f"ipv{p.version}"}[what] == wanted
        elif word.startswith("@th,"):  # bits of the packet, counted from the UDP header
            first, size = (int(n) // 8 for n in word.split(",")[1:])
            value = p.payload[first - 8 : first - 8 + size]
            above = t[0] == ">"
            if above:
                t.pop(0)
            number, wanted = int.from_bytes(value, "big"), int(t.pop(0))
            ok &= len(value) == size and (number > wanted if above else number == wanted)
        elif word == "counter":
            assert t.pop(0) == "name"
            p.counted += [t[0]] if ok else []
            t.pop(0)
        elif word == "limit" and t[0] == "name":
            ok &= t[1] in p.over
            del t[:2]
        elif word == "limit":
            assert t.pop(0) == "rate"
            t.pop(0)
        else:
            raise AssertionError(f"unknown expression {word!r} in {rule!r}")
    if re.search(r"counter name \w+$", rule):
        return None  # it only counts
    raise AssertionError(f"no verdict in {rule!r}")


def run(text, name, packet):
    head, *rules = chain(text, name)
    for rule in rules if head.startswith("type ") else (head, *rules):  # one that others jump to has no such line
        result = verdict(rule, packet)
        if result:
            return result
    return "drop" if "policy drop" in head else None
