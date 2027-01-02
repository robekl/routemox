"""The firewall. What may pass is first worked out as a list of Allow entries, then written as nftables rules.

Everything not allowed is dropped. The same list decides IPv4 and IPv6.
"""

import re
from dataclasses import dataclass
from socket import AF_INET, AF_INET6

from routemox import firewall_log, mdns
from routemox.generate import tailscale, wireguard
from routemox.generate.common import (
    CONNECTION_COPY_PORT,
    DHCP_COPY_PORT,
    GATEWAY_LINK_LOCAL,
    HEADER,
    HEARTBEAT_PORT,
    INSIDE,
    PORT_MAPPING_PORT,
    SYNC,
    VRRP,
    WAN,
    braces,
    lines,
    link_local,
    quoted,
)
from routemox.machine import COMMAND
from routemox.settings import ROUTERS, VPN, Ports, Target, other

# in brackets, so no network can have such a name
INTERNET = "(internet)"
MOVED = "moved_router"  # a set in the table, see `moved`
MOVED_SECONDS = 600  # longer than a change can wait: 4 minutes for trying it and 2 for confirming it (change.py)
ROUTER = "(router)"
# The sets for the lists of known attackers: (name, version of IP, sources). attackers.py fills them.
ATTACKERS = (
    ("attackers4", 4, ("spamhaus", "dshield", "link")),  # new connections from them
    ("attackers6", 6, ("spamhaus", "dshield", "link")),
    # New connections to them. Only this list says that nobody should have any traffic with these networks.
    ("forbidden4", 4, ("spamhaus",)),
    ("forbidden6", 6, ("spamhaus",)),
)
# Sets that the firewall fills itself: which device wanted to reach one of them, and which one. The first is apart, or a
# single device that tries very many would leave no place for the others.
SUSPECTS, REACHED = "suspects", {4: "reached4", 6: "reached6"}
REMEMBER, MOST_REACHED = 86400, 1000  # seconds; entries in each set
# Devices that may not use the internet, filled by blocked.py, and the addresses at which they were seen
BLOCKED, BLOCKED_AT = "blocked", {4: "blocked4", 6: "blocked6"}
LEARNED_SECONDS, MOST_LEARNED = 3600, 5000
STANDBY = "standing_by"  # on the idle router: the gateways' cards, see `standby`
# The addresses that devices use, filled by the firewall itself. seen.py reads them at least every 5 minutes. Each
# network has sets of its own, so that a device that uses very many addresses takes room only from its own network.
SEEN_SECONDS, MOST_SEEN = 900, 2000
# Source addresses that no host on the internet has (IANA Special-Purpose Address Registries, read in December 2026).
# Documentation addresses are left out: the lab uses them as its internet.
IMPOSSIBLE = ("0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/3")  # the last one: multicast and reserved
PRIVATE = (
    *("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"),
    *("169.254.0.0/16", "192.0.0.0/24", "198.18.0.0/15"),
)
LOCAL_IPV6 = "fc00::/7"
POSSIBLE_IPV6 = ("::", "2000::/3", "64:ff9b::/96", LOCAL_IPV6, "fe80::/10")
LOW_HALF = "::ffff:ffff:ffff:ffff"  # the part of an IPv6 address a device keeps when the provider's block changes


COUNTERS = ("dropped_to_router", "dropped_passing", "wrong_source", "from_attackers", "to_attackers")
# For the firewall log. Each device, and each address on the internet, has a limit of its own. So has each side, or a
# flood from the internet would hide what devices at home try.
LOG_COUNTERS = {side: f"blocked_{side}" for side in firewall_log.SIDES}
LOG_LIMITS = {side: f"log_{side}_all" for side in firewall_log.SIDES}
LOG_EACH, LOG_ALL = "6/minute burst 10 packets", "10/second burst 50 packets"
LOG_FILE = "/etc/routemox/firewall-log.nft"
LOG_SETS = {"log_devices": "ether_addr", "log_senders4": "ipv4_addr", "log_senders6": "ipv6_addr"}
MOST_LOGGED, LOG_SECONDS = 4096, 120
SAME_HOME = "ffff:ffff:ffff:ffff::"  # one attacker has at least a /64 (RFC 6177)


@dataclass(frozen=True)
class Allow:
    """New connections from one place to another. Replies are always allowed."""

    source: str  # a network's name, or INTERNET
    to: str  # a network's name, INTERNET or ROUTER
    ports: Ports | None = None  # None: everything
    target: Target | None = None  # None: every device there
    ipv4: bool = True
    ipv6: bool = True
    label: str = ""


def between(settings):
    """Every kind of traffic the routers pass on."""
    result = []
    for n in settings.places.values():
        if n.internet:
            # the addresses in the tunnel are only good at home, and IPv6 has no translation here
            result.append(Allow(n.name, INTERNET, ipv6=n.name != VPN))
        result += [Allow(n.name, target) for target in n.can_reach]
    for e in settings.exceptions:
        for ports in e.ports or (None,):
            result.append(
                Allow(e.source, e.target.network, ports, e.target, ipv6=bool(e.target.ipv6_suffix), label=e.name)
            )
    for f in settings.port_forwards:
        # IPv4 forwards are let through by the address translation itself; IPv6 has none, so the port is opened
        if f.enabled and f.ipv6:
            ports = Ports(f.protocol, f.target_port, f.target_port)
            inside = [n.name for n in _hairpin(settings) if n.name != f.target.network]
            for source in (INTERNET, *inside):
                result.append(Allow(source, f.target.network, ports, f.target, ipv4=False, label=f.name))
    return result


def _hairpin(settings):
    """The networks that may use port forwards at the public address, as anyone on the internet may."""
    if not settings.wan.hairpin_nat:
        return []
    return [n for n in settings.places.values() if n.internet and n.name not in settings.wan.hairpin_left_out]


def to_router(settings):
    """What devices may use on the router itself."""
    result = []
    for n in settings.places.values():
        wanted = [("udp", 53), ("tcp", 53), ("udp", 123)]
        if n.web_page:
            wanted += [("tcp", port) for port, on in ((443, settings.https), (80, settings.http)) if on]
        if n.email and settings.email:
            wanted.append(("tcp", 25))
        if n.ssh and settings.ssh_keys:
            wanted.append(("tcp", 22))
        result += [Allow(n.name, ROUTER, Ports(protocol, port, port)) for protocol, port in wanted]
    return result


def files(settings, router):
    # Debian's nftables.service loads this file before any card is up. Its own example rules are replaced.
    boot = "#!/usr/sbin/nft -f\n" + HEADER + lines('include "/etc/routemox/firewall.nft"')
    log = [
        "# the firewall log; without the kernel's module for it, everything else works",
        f"ExecStartPost=-/usr/sbin/nft --file {LOG_FILE}",
    ]
    return {
        "/etc/routemox/firewall.nft": table(settings, router),
        **({LOG_FILE: _log_statements()} if settings.firewall_log else {}),
        "/etc/nftables.conf": boot,
        # Debian's service empties the firewall when it stops, and an update stops and starts it
        "/etc/systemd/system/nftables.service.d/routemox.conf": HEADER
        + lines(
            "[Service]",
            "ExecStop=",
            "# the lists of known attackers; the firewall works without them too",
            "ExecStartPost=-/usr/sbin/nft --file /var/lib/routemox/attackers.nft",
            "# devices that may not use the internet: how long still is worked out now",
            f"ExecStartPost=-{COMMAND} load-blocked",
            *(log if settings.firewall_log else ()),
        ),
    }


def _ports(ports):
    if ports is None:
        return ""
    span = ports.first if ports.first == ports.last else f"{ports.first}-{ports.last}"
    return f"{ports.protocol} dport {span} "


def _comment(label):
    return f"  # {label}" if label else ""


def _passed_on(settings, allow):
    def side(place):
        return f'"{WAN}"' if place == INTERNET else quoted(settings.places[place].interfaces)

    base = f"iifname {side(allow.source)} oifname {side(allow.to)} "
    tail = f"{_ports(allow.ports)}accept{_comment(allow.label)}"
    if allow.target is None:
        return [f"{base}{'' if allow.ipv6 else 'meta nfproto ipv4 '}{tail}"]
    result = []
    if allow.ipv4:
        result.append(f"{base}ip daddr {allow.target.address} {tail}")
    if allow.ipv6:
        result.append(f"{base}ip6 daddr & {LOW_HALF} == {allow.target.ipv6_suffix} {tail}")
    return result


# Where a packet to the sender, or this packet, would go. Works for the provider's addresses too, not known here.
_FROM, _TO = "fib saddr oifname", "fib daddr oifname"


def _to_router(settings, allow, router):
    """Only at the router's addresses on the device's own network, so a network kept away from another one cannot use
    the router's address there either."""
    n = settings.places[allow.source]
    base = f"iifname {quoted(n.interfaces)} "
    tail = f"{_ports(allow.ports)}accept"
    # The source counts too: a network that may reach all of another one could otherwise use the idle router's address
    # there, through the active router.
    four, six = [n.gateway, n.router(router)], [n.gateway_ipv6, n.router_ipv6(router)] if n.local_ipv6 else []
    if n.name == VPN:  # the router's name leads there, see `records` in dns.py
        first = next(iter(settings.networks.values()))
        four.append(first.gateway)
        six += [first.gateway_ipv6] if six and first.ipv6_subnet is not None else []
    if settings.page_name and allow.ports.protocol == "tcp" and allow.ports.first in (80, 443):
        four.append(settings.way_in.gateway)  # the name of the certificate leads there from every network
    result = [f"{base}ip saddr {n.subnet} ip daddr {braces(dict.fromkeys(four))} {tail}"]
    if n.ipv6_subnet is not None:
        addresses = braces(dict.fromkeys((*six, GATEWAY_LINK_LOCAL)))
        result.append(f"{base}ip6 saddr fe80::/10 ip6 daddr {addresses} {tail}")
        result.append(f"{base}{_FROM} {quoted(n.interfaces)} ip6 daddr {addresses} {tail}")
    return result


def _allowed(settings, version, side):
    """The rest of a rule that leaves out the addresses which someone allowed"""
    nets = [n for n in settings.attackers.allow if n.version == version]
    return f"{side} != {braces(nets)} " if nets else ""


def _noted(settings, reason, rules):
    """With the firewall log on, each of these rules that blocks something has another one before it, for the log."""
    if not settings.firewall_log:
        return list(rules)
    result = []
    for rule in rules:
        if found := re.search(r"(counter name \w+ )?(drop|reject\b.*)$", rule):
            result.append(f"{rule[: found.start()]}jump {_log_chain(reason)}")
        result.append(rule)
    return result


def _log_chain(reason):
    return f"log_{reason.replace('-', '_')}"


def _log(settings):
    """{chain: its rules}, one for each reason: a log statement has a fixed text. They only look, and the packet goes
    on to the rule that blocks it. The log statement itself comes from `_log_statements`.

    A rule with a set must only leave packets out: when the set is full, the rest of that rule does not count, and the
    limit for all is left."""
    if not settings.firewall_log:
        return {}
    wan, home = f'iifname "{WAN}"', f'iifname != "{WAN}"'
    inside, internet = (LOG_COUNTERS[side] for side in firewall_log.SIDES)
    limits = {side: f'limit name "{name}" return' for side, name in LOG_LIMITS.items()}
    devices, four, six = LOG_SETS
    each = f"limit rate over {LOG_EACH} }} return"
    from_internet = [
        f"{wan} update @{four} {{ ip saddr {each}",
        f"{wan} update @{six} {{ ip6 saddr & {SAME_HOME} {each}",
        f"{wan} {limits[firewall_log.INTERNET]}",
    ]
    tunnel = f"iifname {quoted(settings.vpn.interfaces)}" if settings.vpn else ""
    from_tunnel = [f"{tunnel} update @{four} {{ ip saddr {each}", f"{tunnel} update @{six} {{ ip6 saddr {each}"]
    rules = [
        "fib daddr type { broadcast, multicast } return",  # devices send that all the time, and nobody misses it
        f"{home} counter name {inside}",
        f"{wan} counter name {internet}",
        f"{home} update @{devices} {{ ether saddr {each}",
        *(from_tunnel if settings.vpn else ()),  # a device in the tunnel has no MAC address
        f"{home} {limits[firewall_log.INSIDE]}",
        *(from_internet if settings.firewall_log.internet else [f"{wan} return"]),
    ]
    return {_log_chain(reason): rules for reason in firewall_log.REASONS}


def _log_statements():
    """Apart from the table: nft loads a file completely or not at all. On a host without the module
    `nfnetlink_log`, the kernel refuses these, and the firewall has to be there all the same."""
    about = f"group {firewall_log.GROUP} snaplen {firewall_log.BYTES}"
    return HEADER + lines(
        *(
            f'add rule inet routemox {_log_chain(reason)} log prefix "{reason}" {about}'
            for reason in firewall_log.REASONS
        )
    )


def _attackers(settings):
    """New connections from known attackers. Answers from them to a connection from inside are let through, and so is
    neighbor discovery, which conntrack does not follow: the provider itself could be on a list."""
    if not settings.attackers.on:
        return []
    rules = [
        f'iifname "{WAN}" ct state new {ip} saddr @attackers{version} {_allowed(settings, version, f"{ip} saddr")}'
        "counter name from_attackers drop"
        for version, ip in ((4, "ip"), (6, "ip6"))
    ]
    return _noted(settings, "from-attacker", rules)


def _forbidden(settings):
    """New connections from inside to networks that belong to criminals. The device is remembered first, in a rule of
    its own: when the set is full, the rest of that rule does not count."""
    if not settings.attackers.spamhaus:
        return []
    result = []
    for version, ip in ((4, "ip"), (6, "ip6")):
        base = f'oifname "{WAN}" {ip} daddr @forbidden{version} {_allowed(settings, version, f"{ip} daddr")}'
        result += [
            f"{base}update @{SUSPECTS} {{ ether saddr counter }}",
            f"{base}update @{REACHED[version]} {{ ether saddr . {ip} daddr counter }}",
            f"{base}counter name to_attackers reject with icmpx admin-prohibited",
        ]
    return _noted(settings, "to-attacker", result)


def _private_places(settings):
    """Only a network that may open the web page also reaches private addresses behind the WAN: the modem's own page, or
    the network of another router in front of this one. A guest has no business there."""
    result = []
    for n in settings.places.values():
        if n.internet and not n.web_page:
            base, no = f'iifname {quoted(n.interfaces)} oifname "{WAN}" ', "reject with icmpx admin-prohibited"
            result += [f"{base}ip daddr {braces(PRIVATE)} {no}", f"{base}ip6 daddr {LOCAL_IPV6} {no}"]
    return _noted(settings, "private-address", result)


def _too_long(settings):
    """NAT-PMP requests for more time than is allowed. miniupnpd shortens the time for PCP only, and grants NAT-PMP any
    (its natpmp.c and pcpserver.c, 2.3.9). In a request, version 0 is NAT-PMP, and the time is the last of its 12 bytes
    (RFC 6886, section 3.3). This comes before the rule for known connections, or a second request would get past it."""
    if not settings.port_mapping.enabled:
        return []
    longest = settings.port_mapping.seconds[1]
    rule = f"udp dport {PORT_MAPPING_PORT} @th,64,8 0 @th,128,32 > {longest} drop"
    return _noted(settings, "mapping-too-long", [rule])


def _blocked(settings):
    """A blocked device neither sends to the internet nor gets anything from there, open connections included.

    What it sends shows which addresses it has, and what comes for these is dropped. Only an address of its network
    counts, or the device could cut off devices in other networks with forged ones. The first packet that it may send
    again frees its address, so a connection from a fixed port goes on after a pause. A TCP connection is ended with a
    reset, because most systems keep an open one despite an ICMP error (RFC 5461, section 2.1)."""
    out, back = f'oifname "{WAN}"', f'iifname "{WAN}"'
    device, (four, six) = f"{out} ether saddr @{BLOCKED}", BLOCKED_AT.values()
    rules = []
    for n in settings.networks.values():
        cards = quoted(n.interfaces)
        routers = braces([n.gateway, *map(n.router, ROUTERS)])
        rules.append(
            f"iifname {cards} {device} ip saddr {n.subnet} ip saddr != {routers} update @{four} {{ ip saddr }}"
        )
        if n.ipv6_subnet is not None:
            rules.append(f"iifname {cards} {device} {_FROM} {cards} update @{six} {{ ip6 saddr }}")
    ways = (("ip", four), ("ip6", six))
    return [
        *rules,
        *_noted(
            settings,
            "blocked-device",
            (f"{device} meta l4proto tcp reject with tcp reset", f"{device} reject with icmpx admin-prohibited"),
        ),
        *(f"{out} {ip} saddr @{name} delete @{name} {{ {ip} saddr }}" for ip, name in ways),
        *(f"{back} {ip} daddr @{name} drop" for ip, name in ways),
    ]


def seen_sets(n):
    """{4 or 6: the name of the set with the addresses that devices use in this network}"""
    versions = (4,) if n.ipv6_subnet is None else (4, 6)
    return {v: f"seen{v}_{n.vlan or 'untagged'}" for v in versions}


def _seen(settings):
    """Notes which addresses devices use. Only what begins a connection, or belongs to none such as neighbor discovery,
    so what is open costs nothing more. A new IPv6 address shows before its first use, because a device asks first
    whether somebody has it: from no address, with the new one as the target."""
    rules, possible = [], braces(("2000::/3", LOCAL_IPV6))
    for n in settings.networks.values():
        cards, sets = quoted(n.interfaces), seen_sets(n)
        base = f"iifname {cards} ct state {{ new, untracked }}"
        rules.append(f"{base} ip saddr {n.subnet} update @{sets[4]} {{ ether saddr . ip saddr }}")
        if 6 in sets:  # noqa: PLR2004
            six = f"update @{sets[6]} {{ ether saddr ."
            rules.append(f"{base} ip6 saddr {possible} {_FROM} {cards} {six} ip6 saddr }}")
            # without VLANs, this one is seen on the card itself: the others take only what is for their own groups
            asked = quoted((*n.interfaces, *([INSIDE] if n.vlan is None else [])))
            rules.append(
                f"iifname {asked} ip6 saddr :: icmpv6 type nd-neighbor-solicit icmpv6 taddr {possible} "
                f"{six} icmpv6 taddr }}"
            )
    return rules


def _strangers(settings):
    """What is dropped of the new packets from the internet, before anything else looks at them. That is before address
    translation too, when the destination is still this router's own address."""
    rules = [*_private(settings), *_attackers(settings)]
    base = f'iifname "{WAN}" '
    return (
        [
            # also errors from the provider's own routers, which often have private addresses
            "ct state established,related accept",
            f"{base}udp sport 67 udp dport 68 accept",  # the provider's DHCP servers
            *rules,
        ]
        if rules
        else []
    )


def _private(settings):
    """Source addresses that nobody on the internet has. If this router's own address is private too, private neighbors
    are normal."""
    if not settings.wan.drop_private_sources:
        return []
    base, gone = f'iifname "{WAN}" ', "counter name wrong_source drop"
    rules = [
        f"{base}ip saddr {braces(IMPOSSIBLE)} {gone}",
        f"{base}ip saddr {braces(PRIVATE)} ip daddr != {braces(PRIVATE)} {gone}",
        # a neighbor could send it to another private address, which a port forward would accept as well
        f"{base}ip saddr {braces(PRIVATE)} fib daddr . iif type != local {gone}",
        f"{base}ip6 saddr != {braces(POSSIBLE_IPV6)} {gone}",
        # What is sent to a link-local address or a group comes from this segment: neighbor discovery, which conntrack
        # does not follow, and DHCPv6.
        f"{base}ip6 saddr fc00::/7 ip6 daddr != {braces(('fc00::/7', 'fe80::/10', 'ff00::/8'))} {gone}",
    ]
    return _noted(settings, "wrong-source", rules)


def _intercepted(settings, n):
    """DNS and NTP questions from this network to any address outside, answered by the router. See "DNS interception"
    and "NTP interception" in docs/reference/dns.md. The rules above for the gateway's address then let them in.

    The routers' own questions are left out: the idle router's way to the internet leads through the active one, and its
    time server would only ask the active router then."""
    result = []
    for how, port, protocols in ((settings.intercept, 53, ("udp", "tcp")), (settings.intercept_time, 123, ("udp",))):
        if not how.enabled or n.name in how.networks_left_out:
            continue
        # in whatever network the device is now. In the VPN, there are no MAC addresses
        left_out = [d.mac for d in how.devices_left_out] if n.name != VPN else []
        base = f"iifname {quoted(n.interfaces)} " + (f"ether saddr != {braces(left_out)} " if left_out else "")
        own = braces(dict.fromkeys(n.router(r) for r in ROUTERS))
        ways = [(f"ip saddr != {own} ip daddr != {settings.inside}", f"dnat ip to {n.gateway}")]
        if n.ipv6_subnet is not None:
            inside = quoted([i for other in settings.places.values() for i in other.interfaces])
            # The router's own addresses lead to no card, so they are named. One from the provider's block may be sent
            # to the gateway: that is the same router.
            ours = braces(("fe80::/10", settings.local_ipv6))
            ways.append((f"ip6 daddr != {ours} {_TO} != {inside}", f"dnat ip6 to {n.gateway_ipv6}"))
        result += [f"{base}{outside} {protocol} dport {port} {to}" for outside, to in ways for protocol in protocols]
    return result


def _from_inside(settings):
    """Port forwards for the devices inside: (rules before routing, rules after it, what may pass). See the section
    "Port forwards from inside" in docs/reference/firewall.md.

    The public address is not known here, but it is this router's only address that is not an inside one. In the
    target's own network, a device gets another source address too. Otherwise the target would answer it directly, from
    an address that it never asked. The gateway's address moves at a failover, so such a connection survives one."""
    networks, before, after, passes = _hairpin(settings), [], [], []
    if not networks:
        return before, after, passes
    cards = quoted([i for n in networks for i in n.interfaces])
    base = f"iifname {cards} ip daddr != {braces((settings.inside, settings.sync))} fib daddr type local"
    for f in settings.port_forwards:
        if f.enabled:
            goes = f"dnat ip to {f.target.address}:{f.target_port}{_comment(f.name)}"
            before.append(f"{base} {f.protocol} dport {f.port} {goes}")
            to = f"ip daddr {f.target.address} {f.protocol} dport {f.target_port} ct status dnat"
            passes.append(f"iifname {cards} {to} accept{_comment(f.name)}")
            home = settings.networks[f.target.network]
            if home in networks:
                after.append(f"ip saddr {home.subnet} {to} snat ip to {home.gateway}")
    return before, list(dict.fromkeys(after)), passes


def _vpn(settings):
    """What WireGuard needs at the router itself, and what passes its card: (input, forward before anything is accepted,
    forward at the end)."""
    vpn = settings.vpn
    if not vpn:
        return [], [], []
    inside = quoted([i for n in settings.networks.values() for i in n.interfaces])
    port = f"udp dport {vpn.port} accept"
    # A phone at home uses the public address too: the name leads there. Whoever has no key gets no answer
    # (wireguard.com/protocol), so an open port cannot be told from a closed one.
    return (
        [f'iifname "{WAN}" {port}', f"iifname {inside} {port}"],
        # Less fits into the tunnel than into a network. Not every connection finds that out by itself (RFC 2923). Both
        # ways, because each side says how much it takes. nft only ever lowers the number (Linux, nft_exthdr.c)
        [
            f"{way} {quoted(vpn.interfaces)} tcp flags syn tcp option maxseg size set {wireguard.MSS}"
            for way in ("iifname", "oifname")
        ],
        # said at once, so that a device takes IPv4 and does not wait
        [f'iifname {quoted(vpn.interfaces)} oifname "{WAN}" meta nfproto ipv6 reject with icmpx admin-prohibited'],
    )


def _failover(settings, router):
    """VRRP has no password (RFC 9568, section 9). Only the other router's addresses are accepted, which stops mistakes
    and simple attempts, though a device in the same network can still pretend to have such an address."""
    peer, result = other(router), []
    for n in settings.networks.values():
        base = f"iifname {quoted(n.interfaces)}"
        result.append(f"{base} ip saddr {n.router(peer)} meta l4proto {VRRP} accept")
        if n.ipv6_subnet is not None:
            # without VLANs it comes in on the card itself, see failover.py
            cards = quoted((*n.interfaces, *([INSIDE] if n.vlan is None else [])))
            result.append(f"iifname {cards} ip6 saddr {link_local(peer)} meta l4proto {VRRP} accept")
    inside = [i for n in settings.networks.values() for i in n.interfaces]
    result.append(f"iifname {quoted(inside)} ip saddr @{MOVED} meta l4proto {VRRP} accept")
    return result


def moved(was, now, router):
    """The nft command after which this router accepts VRRP from the other one's old and new addresses for a while, or
    None if they stay the same.

    The routers change one after the other. In between, each has other settings than the other one, and a router that
    hears nothing becomes active too."""
    old, new = ({n.router(other(router)) for n in site.networks.values()} for site in (was, now))
    if old == new or not now.pair:
        return None
    found = ", ".join(f"{a} timeout {MOVED_SECONDS}s" for a in sorted(old | new))
    # emptied first: adding an element again does not start its time again (measured, nftables 1.1.3)
    return f"flush set inet routemox {MOVED}; add element inet routemox {MOVED} {{ {found} }}"


def gateway_cards(settings):
    return {i for n in settings.networks.values() for i in n.interfaces if i != n.interface}


def standby(settings, active):
    """The nft command after which a router of a pair takes what is sent to the gateways, or ignores it.

    The gateways' cards are up on the idle router too, with the same MAC addresses. A switch that does not know where
    such an address is sends the packet to both routers. The idle one would say that there is no way to the internet,
    which ends a connection that is just being opened (measured in January 2027). RFC 9568, section 6.4.2, tells it to
    discard them."""
    script = f"flush set inet routemox {STANDBY}"
    cards = ", ".join(f'"{card}"' for card in sorted(gateway_cards(settings)))
    return script if active else f"{script}; add element inet routemox {STANDBY} {{ {cards} }}"


def table(settings, router):
    inside = [i for n in settings.networks.values() for i in n.interfaces]
    everywhere, vpn = [i for n in settings.places.values() for i in n.interfaces], _vpn(settings)
    peer = settings.sync_address(other(router))
    from_home = [f'iifname "{WAN}" ip saddr {braces((settings.inside, settings.sync))} drop']  # and comes from outside
    from_home = _noted(settings, "wrong-source", from_home)
    chain_in = [
        "type filter hook input priority filter; policy drop;",
        'iif "lo" accept',
        *_too_long(settings),
        # IPv6 cannot work without these; they are only valid from the same network segment (RFC 4890, section 4.4.1)
        "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } "
        "ip6 hoplimit 255 accept",
        "ip6 saddr fe80::/10 icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, "
        "mld2-listener-report } accept",
        "ct state established,related accept",
        "ct state invalid drop",
        *from_home,
    ]
    if settings.wan.address is None:
        chain_in.append(f'iifname "{WAN}" udp sport 67 udp dport 68 accept')
    if settings.wan.ipv6:
        # some providers answer from a global address
        chain_in.append(f'iifname "{WAN}" ip6 daddr fe80::/10 udp dport 546 accept')
    if settings.wan.answer_ping:
        chain_in += [
            f'iifname "{WAN}" icmp type echo-request limit rate 10/second accept',
            f'iifname "{WAN}" icmpv6 type echo-request limit rate 10/second accept',
        ]
    chain_in += [
        *(_failover(settings, router) if settings.pair else ()),
        f"iifname {quoted(inside)} udp sport 68 udp dport 67 accept",
        f"iifname {quoted(everywhere)} icmp type echo-request accept",
        f"iifname {quoted(everywhere)} icmpv6 type echo-request accept",
        *vpn[0],
    ]
    for allow in to_router(settings):
        chain_in += _to_router(settings, allow, router)
    if settings.port_mapping.enabled:
        for d in settings.port_mapping.allowed(settings.networks):
            n = settings.networks[d.network]
            chain_in.append(
                f"iifname {quoted(n.interfaces)} ip saddr {d.address} ip daddr {n.gateway} "
                f"udp dport {PORT_MAPPING_PORT} accept"
            )
    if settings.mdns.enabled:
        for n in (settings.networks[name] for name in settings.mdns.networks):
            # another port asks for an answer to itself alone, or gives one that must be ignored (RFC 6762, section 6)
            tail = f"udp sport {mdns.PORT} udp dport {mdns.PORT} accept"
            card = f'iifname "{n.interface}"'
            chain_in.append(f"{card} ip saddr {n.subnet} ip daddr {mdns.GROUPS[AF_INET]} {tail}")
            if n.ipv6_subnet is not None:
                chain_in.append(f"{card} ip6 saddr fe80::/10 ip6 daddr {mdns.GROUPS[AF_INET6]} {tail}")
    if settings.pair:
        chain_in += [
            f'iifname "{SYNC}" ip saddr {peer} tcp dport {{ 22, {DHCP_COPY_PORT} }} accept',
            f'iifname "{SYNC}" ip saddr {peer} udp dport {{ {CONNECTION_COPY_PORT}, {HEARTBEAT_PORT} }} accept',
            f'iifname "{SYNC}" ip saddr {peer} icmp type echo-request accept',
        ]
        if settings.tailscale.enabled:
            # what arrived at the other router through Tailscale, see `way_in`. At this one, it comes in on "lo"
            n = settings.way_in
            chain_in.append(
                f"iifname {quoted(n.interfaces)} ip saddr {n.router(other(router))} ip daddr {n.gateway} "
                f"tcp dport {braces(p for p in tailscale.PORTS if p != tailscale.SSH_PORT or settings.ssh_keys)} accept"
            )
    chain_in += _noted(settings, "no-rule", ["counter name dropped_to_router drop"])
    forward = [
        "type filter hook forward priority filter; policy drop;",
        *_blocked(settings),
        *vpn[1],
        "ct state established,related accept",
        "ct state invalid drop",
        *from_home,
    ]
    wrong = []
    for n in settings.places.values():
        # a device cannot use an address from another network to get past the rules below
        cards = quoted(n.interfaces)
        wrong.append(f"iifname {cards} ip saddr != {n.subnet} counter name wrong_source drop")
        wrong.append(f"iifname {cards} meta nfproto ipv6 {_FROM} != {cards} counter name wrong_source drop")
    # and nobody on the internet can use an address from inside
    wrong.append(f'iifname "{WAN}" meta nfproto ipv6 {_FROM} {quoted(everywhere)} counter name wrong_source drop')
    forward += _noted(settings, "wrong-source", wrong)
    forward += _private_places(settings)
    forward += _forbidden(settings)
    # port forwards and automatic mappings
    forward.append(f'iifname "{WAN}" ct status dnat accept')
    reachable = [i for n in settings.ipv6_networks if n.internet for i in n.interfaces]
    if settings.wan.ipv6 and settings.wan.ping_devices and reachable:
        forward.append(
            f'iifname "{WAN}" oifname {quoted(reachable)} icmpv6 type echo-request limit rate 10/second accept'
        )
    hairpin = _from_inside(settings)
    forward += hairpin[2]
    for allow in between(settings):
        forward += _passed_on(settings, allow)
    forward += vpn[2]
    forward += _noted(settings, "no-rule", ["counter name dropped_passing drop"])
    prerouting = ["type nat hook prerouting priority dstnat; policy accept;"]
    for f in settings.port_forwards:
        if f.enabled:
            prerouting.append(
                f'iifname "{WAN}" meta nfproto ipv4 {f.protocol} dport {f.port} '
                f"dnat ip to {f.target.address}:{f.target_port}{_comment(f.name)}"
            )
    prerouting += hairpin[0]  # before the next ones: a forward of port 53 counts more than intercepting it
    for n in settings.places.values():
        prerouting += _intercepted(settings, n)
    postrouting = [
        "type nat hook postrouting priority srcnat; policy accept;",
        *hairpin[1],
        f'oifname "{WAN}" meta nfproto ipv4 masquerade',
    ]
    out = ["table inet routemox", "delete table inet routemox", "table inet routemox {"]
    out += [f"  counter {c} {{}}" for c in COUNTERS]
    # always there, so that filling them works whatever is turned on
    types = {4: "ipv4_addr", 6: "ipv6_addr"}
    out += [f"  set {name} {{ type {types[version]}; flags interval; }}" for name, version, _ in ATTACKERS]
    noted = {SUSPECTS: "ether_addr", **{name: f"ether_addr . {types[v]}" for v, name in REACHED.items()}}
    out += [
        f"  set {name} {{ type {kind}; size {MOST_REACHED}; flags dynamic,timeout; timeout {REMEMBER}s; }}"
        for name, kind in noted.items()
    ]
    out.append(f"  set {BLOCKED} {{ type ether_addr; flags timeout; }}")
    out += [
        f"  set {name} {{ type {types[v]}; size {MOST_LEARNED}; flags dynamic,timeout; timeout {LEARNED_SECONDS}s; }}"
        for v, name in BLOCKED_AT.items()
    ]
    out += [
        f"  set {name} {{ type ether_addr . {types[v]}; size {MOST_SEEN}; flags dynamic,timeout; "
        f"timeout {SEEN_SECONDS}s; }}"
        for n in settings.networks.values()
        for v, name in seen_sets(n).items()
    ]
    if settings.pair:
        out.append(f"  set {MOVED} {{ type ipv4_addr; flags timeout; }}")
        out.append(f"  set {STANDBY} {{ type ifname; }}")
    if settings.firewall_log:
        out += [f"  counter {name} {{}}" for name in LOG_COUNTERS.values()]
        out += [f"  limit {name} {{ rate over {LOG_ALL}; }}" for name in LOG_LIMITS.values()]
        out += [
            f"  set {name} {{ type {kind}; size {MOST_LOGGED}; flags dynamic,timeout; timeout {LOG_SECONDS}s; }}"
            for name, kind in LOG_SETS.items()
        ]
    strangers = ["type filter hook prerouting priority mangle; policy accept;", *_strangers(settings)]
    seen = ["type filter hook prerouting priority mangle - 1; policy accept;", *_seen(settings)]
    ignored = ["type filter hook prerouting priority raw; policy accept;", f"iifname @{STANDBY} drop"]
    for name, rules in (
        *_log(settings).items(),  # first: a rule can only jump to a chain that is known
        *([("standby", ignored)] if settings.pair else []),
        ("seen", seen),
        ("strangers", strangers),
        ("input", chain_in),
        ("forward", forward),
        ("prerouting", prerouting),
        ("postrouting", postrouting),
    ):
        out += ["", f"  chain {name} {{", *(f"    {r}" for r in rules), "  }"]
    # Only this table is replaced. keepalived and miniupnpd keep tables of their own, which must survive a change here.
    # Flow offloading is left out on purpose: offloaded connections cannot be copied to the other router.
    return "#!/usr/sbin/nft -f\n" + HEADER + lines(*out, "}")
