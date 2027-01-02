"""Read and check the settings file. Everything the routers run is generated from what this module returns.

Every problem is reported at once, each with the place in the file and a fixed code, so the web page can mark the
field. Values that end up in another program's configuration are matched against a strict pattern here, so nothing in
the settings can add lines of its own to a generated file.
"""

import ipaddress
import json
import re
from dataclasses import dataclass, field, replace
from functools import cache
from unicodedata import category

from routemox import certificate as certificates
from routemox import logs, providers, public_keys

ROUTERS = ("a", "b")
ROUTER_NAMES = ("routemox", *(f"routemox-{r}" for r in ROUTERS))
# Fixed places in every inside network: the shared gateway address, then the two routers.
GATEWAY_HOST = 1
ROUTER_HOSTS = {"a": 2, "b": 3}
# Addresses handed out automatically, as (first, last) places in a network. Below zero counts from the end.
POOLS = {
    "standard": (10, 99),
    "large": (10, 253),
    # for networks larger than /24: everything, or all but the first 256 addresses, which stay free for fixed ones
    "whole": (10, -3),
    "upper": (257, -3),
}
SMALLEST_NETWORK = 24  # a prefix length: /24 is the smallest network supported, /16 the largest
LARGEST_NETWORK = 16
UNTAGGED = "untagged"
IPV6_BLOCKS = (48, 64)  # prefix lengths to ask the provider for, from the largest block to a single network
MAPPED_PORTS = (1024, 65535)  # the ports that devices may ever open for themselves
LEASE_MINUTES = (5, 7 * 24 * 60)  # how short and how long a DHCP lease can be
LINE_TYPES = ("conservative", "docsis", "ethernet")  # tc-cake(8) overhead keywords

# What counts for a setting that is not in the file. The only place for it: the reader and `trim` use this table, and
# the router sends it to the web page. `*` stands for the name of a network or connection, `[]` for any item of a list.
DEFAULTS = {
    "routers": 2,  # alone or a pair. Router b's addresses stay reserved either way, so it can be added later
    "domain": "home.arpa",
    "inside_addresses": "10.10.0.0/16",
    "sync_addresses": "10.255.255.0/30",
    "reserved_vlans": [],
    "connections.*.answer_ping": False,
    "connections.*.drop_private_sources": True,
    "connections.*.hairpin_nat.enabled": True,
    "connections.*.hairpin_nat.networks_left_out": [],
    "connections.*.ipv6.enabled": True,
    "connections.*.ipv6.ask_for_prefix": 56,
    "connections.*.ipv6.ping_devices": False,
    "connections.*.shaping.enabled": False,
    "connections.*.shaping.line": "conservative",
    "networks.*.size": SMALLEST_NETWORK,
    "networks.*.dhcp_pool": "standard",
    "networks.*.lease_minutes": 240,
    "networks.*.internet": True,
    "networks.*.can_reach": [],
    "networks.*.web_page": False,
    "networks.*.email": False,
    "networks.*.ssh": False,
    "reservations": [],
    "exceptions": [],
    "port_forwards": [],
    "port_forwards[].protocol": "tcp",
    "port_forwards[].ipv6": False,
    "port_forwards[].enabled": True,
    "port_mapping.enabled": False,
    "port_mapping.devices": [],
    "port_mapping.ports": list(MAPPED_PORTS),
    "port_mapping.lifetime_seconds": [120, 7200],
    "attackers.spamhaus": True,
    "attackers.dshield": True,
    "attackers.allow": [],
    "dns.upstream": ["cloudflare"],
    "dns.names": [],
    "dns.private_domains": [],
    "dns.blocking.enabled": True,
    "dns.blocking.allow": [],
    "dns.blocking.block": [],
    "dns.dhcp_names.enabled": True,
    "dns.dhcp_names.networks_left_out": [],
    "dns.intercept.enabled": False,
    "dns.intercept.networks_left_out": [],
    "dns.intercept.devices_left_out": [],
    "time.intercept.enabled": False,
    "time.intercept.networks_left_out": [],
    "time.intercept.devices_left_out": [],
    "mdns.enabled": False,
    "mdns.networks": [],
    "web_page.https.enabled": True,
    "web_page.https.certificate": "built-in",
    "web_page.https.terms_accepted": False,
    "web_page.http.enabled": False,
    "ssh.enabled": False,
    "ssh.keys": [],
    "tailscale.enabled": False,
    "tailscale.name": "routemox",
    "wireguard.enabled": False,
    "wireguard.port": 51820,
    "wireguard.internet": True,
    "wireguard.can_reach": [],
    "wireguard.web_page": False,
    "wireguard.ssh": False,
    "wireguard.devices": [],
    "wireguard.devices[].everything": True,
    "public_name.update": False,
    "public_name.ipv6": False,
    "backup.enabled": False,
    "backup.port": 22,
    "backup.folder": "routemox",
    "firewall_log.enabled": False,
    "firewall_log.internet": False,
    "logs.enabled": False,
    "logs.port": 6514,  # syslog over TLS (RFC 5425, section 4.1)
    "logs.protocol": "tls",
    "logs.least": "info",
    "logs.leave_out": [],
    "logs.framing": "length",
    "email.enabled": False,
    "email.alerts.enabled": False,
    "email.alerts.to": [],
    "email.alerts.events": ["failover", "internet", "router", "fault", "attacker", "account"],
}
# These decide which addresses devices have. They stay in the file even when they are the default, and no later version
# may change their defaults: a file without them must keep its meaning.
ALWAYS_KEPT = {
    "routers",
    "domain",
    "inside_addresses",
    "sync_addresses",
    "networks.*.size",
    "networks.*.dhcp_pool",
}
NAMED = ("connections", "networks")  # sections whose entries have names of their own

LONGEST_NAME = 32
NAME = re.compile(rf"[a-z]([a-z0-9-]{{0,{LONGEST_NAME - 2}}}[a-z0-9])?")
NETWORK_NAME = re.compile(r"[a-z]([a-z0-9-]{0,13}[a-z0-9])?")
NOT_FOR_NETWORKS = ("internet", "router")  # the firewall uses these for places that are not a network
HOSTNAME = re.compile(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*", re.I)
MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
# as Kea shows it. The option has at least two bytes and at most 255 (RFC 2132, section 9.14)
CLIENT_ID = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){1,254}")
# Both get into a list of commands for sftp, so nothing else is allowed in them, see offsite.py
USER = re.compile(r"[a-z_][a-z0-9_.-]{0,31}", re.I | re.ASCII)
PROGRAM = re.compile(r"[!-~]{1,48}")  # as in a syslog message (RFC 5424, section 6)
MOST_LEFT_OUT = 50
FOLDER = re.compile(r"(?=.{1,200}$)/?[a-z0-9_][a-z0-9_.-]*(/[a-z0-9_][a-z0-9_.-]*)*", re.I | re.ASCII)
# UDP ports above 1023 that the routers use themselves: the two links between them, NAT-PMP and PCP, mDNS, Tailscale
USED_PORTS = (3780, 3781, 5351, 5353, 41641)
LETS_ENCRYPT = "lets-encrypt"
CERTIFICATES = ("built-in", "custom", LETS_ENCRYPT)
WIREGUARD_KEY = re.compile(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=")  # 32 bytes as base64 (wg(8))
DNS_USER = re.compile(r"[!-9;-~]{1,200}")  # printable, without a colon: it stands before one (RFC 7617, section 2)
LONGEST_NOTE = 200
NOT_IN_A_LINE = {"Cc", "Cs", "Zl", "Zp"}  # control characters, halves of a character, and line breaks
# the ASCII part of what browsers accept (HTML Standard, "valid email address")
_ATOM = r"[a-z0-9!#$%&'*+/=?^_`{|}~-]+"  # RFC 5322, section 3.2.3
ADDRESS = re.compile(rf"(?=.{{1,64}}@){_ATOM}(\.{_ATOM})*@{HOSTNAME.pattern}", re.I | re.ASCII)
MOST_ADDRESSES = 10
MOST_KEYS = 50
ALERT_EVENTS = (
    "failover",
    "internet",
    "router",
    "fault",
    "maintenance",
    "update",
    "device",
    "attacker",
    "account",
)  # groups of the timeline
LINK = re.compile(rf"(?=.{{1,500}}$)https://{HOSTNAME.pattern}(:\d{{1,5}})?/[!-~]*", re.I | re.ASCII)
# the widest network that a list of attackers may name, for each version of IP
WIDEST = {4: 10, 6: 19}
THIS_NETWORK = ipaddress.IPv4Network("0.0.0.0/8")  # no device can have one of these (RFC 1122, section 3.2.1.3)
PORTS = re.compile(r"(tcp|udp)/(\d{1,5})(?:-(\d{1,5}))?")


@dataclass(frozen=True)
class Problem:
    where: str
    code: str
    detail: str = ""


class SettingsError(Exception):
    def __init__(self, problems):
        self.problems = tuple(problems)
        super().__init__("; ".join(f"{p.where}: {p.code} {p.detail}".strip() for p in self.problems))


@dataclass(frozen=True)
class Network:
    name: str
    vlan: int | None  # None: untagged
    subnet: ipaddress.IPv4Network
    pool: tuple
    lease_minutes: int
    vrrp_id: int  # see `numbered`
    ipv6_subnet: int | None  # which /64 of the provider's block; None: no IPv6 here
    local_ipv6: ipaddress.IPv6Network | None
    internet: bool = True
    can_reach: tuple = ()
    web_page: bool = False
    email: bool = False
    ssh: bool = False
    router_addresses: tuple | None = None  # router a's and router b's; None: the usual ones

    @property
    def gateway(self):
        return self.subnet[GATEWAY_HOST]

    def router(self, router):
        return routers_in(self.subnet, self.router_addresses)[ROUTERS.index(router)]

    @property
    def gateway_ipv6(self):
        return self.local_ipv6[GATEWAY_HOST]

    def router_ipv6(self, router):
        return self.local_ipv6[ROUTER_HOSTS[router]]

    @property
    def interface(self):
        # Never the card that carries every VLAN itself: the DHCP server there would also see requests from the other
        # networks, and a guest could use up this one's addresses (measured).
        return "untagged" if self.vlan is None else f"vlan{self.vlan}"

    @property
    def gateway_interface(self):
        return f"gw{self.vlan or 0}"

    @property
    def gateway_interface_ipv6(self):
        return f"gw{self.vlan or 0}v6"

    @property
    def interfaces(self):
        """Every interface this network's traffic can arrive on. With virtual MACs, packets sent to the gateway arrive
        on the gateway's own interface, so firewall rules must name all of them."""
        names = (self.interface, self.gateway_interface)
        return names if self.ipv6_subnet is None else (*names, self.gateway_interface_ipv6)


@dataclass(frozen=True)
class Ports:
    protocol: str
    first: int
    last: int


@dataclass(frozen=True)
class Reservation:
    """A name for one device, and an address if it has one here. The device is known by its MAC address or by the DHCP
    client ID that it sends."""

    name: str
    mac: str | None
    address: ipaddress.IPv4Address | None  # None: an automatic one
    network: str
    ipv6_suffix: ipaddress.IPv6Address | None = None
    client_id: str | None = None
    note: str = ""


@dataclass(frozen=True)
class Target:
    """A device named in a rule: by reservation, or by a bare address."""

    address: ipaddress.IPv4Address
    network: str
    ipv6_suffix: ipaddress.IPv6Address | None = None


@dataclass(frozen=True)
class ReachException:
    name: str
    source: str
    target: Target
    ports: tuple  # empty: every port


@dataclass(frozen=True)
class PortForward:
    name: str
    protocol: str
    port: int
    target: Target
    target_port: int
    ipv6: bool
    enabled: bool


@dataclass(frozen=True)
class Shaping:
    enabled: bool
    upload_kbit: int
    download_kbit: int
    line: str


@dataclass(frozen=True)
class Connection:
    """A connection to the internet."""

    name: str
    mac: str
    address: ipaddress.IPv4Interface | None  # None: the provider gives one by DHCP
    gateway: ipaddress.IPv4Address | None
    ipv6: bool
    ask_for_prefix: int
    ping_devices: bool  # may the internet ping devices over IPv6?
    answer_ping: bool
    drop_private_sources: bool
    hairpin_nat: bool  # port forwards work from inside too, at the public address
    hairpin_left_out: tuple  # names of networks
    shaping: Shaping


@dataclass(frozen=True)
class PortMapping:
    enabled: bool
    devices: tuple
    ports: tuple
    lifetime_seconds: tuple

    @property
    def seconds(self):
        """(shortest, longest), as miniupnpd needs them: it does not start with less than 120, or with both the same
        (miniupnpd.c, 2.3.9)."""
        shortest = max(120, self.lifetime_seconds[0])
        return shortest, max(shortest + 1, self.lifetime_seconds[1])

    def allowed(self, networks):
        """The devices that may open a port now. One in a network without internet access may not: it would be reachable
        from the internet, but could not reach it."""
        return [d for d in self.devices if networks[d.network].internet]


@dataclass(frozen=True)
class Alerts:
    to: tuple
    sender: str | None  # None: found from the login
    events: tuple  # from ALERT_EVENTS


@dataclass(frozen=True)
class Mdns:
    """mDNS packets are passed on between these networks, as far as the firewall lets one reach the other."""

    enabled: bool
    networks: tuple  # names


@dataclass(frozen=True)
class DnsService:
    """A public DNS service, asked over TLS. The name is the one its certificate must have."""

    hostname: str
    addresses: tuple


DNS_SERVICES = {
    "cloudflare": DnsService("cloudflare-dns.com", ("1.1.1.1", "1.0.0.1")),
    "quad9": DnsService("dns.quad9.net", ("9.9.9.9", "149.112.112.112")),
    "google": DnsService("dns.google", ("8.8.8.8", "8.8.4.4")),
}


LIST_URL = "https://small.oisd.nl/rpz"  # OISD small: it would rather let an ad through than break a page (oisd.nl)
LONGEST_BLOCKED = 230  # characters: in Unbound, "*." comes before it and the name of a zone after it, and 253 fit
_PART = r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?"  # at most 63 characters (RFC 1035, section 2.3.4)
# A name that a policy zone can block. Not one that ends in a number, which is an address, nor in a word that begins
# with "rpz-": there, those are rules about who asks and where an answer leads (Unbound, Response Policy Zones).
BLOCKABLE = re.compile(rf"(?=.{{1,{LONGEST_BLOCKED}}}$)({_PART}\.)*(?!rpz-)[a-z]([a-z0-9-]{{0,61}}[a-z0-9])?")


def whole_domain(name):
    """Not a top-level domain, which would be half the internet, and not the zones for the way back from an address."""
    return BLOCKABLE.fullmatch(name) and "." in name and not f".{name}".endswith((".in-addr.arpa", ".ip6.arpa"))


@dataclass(frozen=True)
class Attackers:
    """Which lists of known attackers the firewall uses, see attackers.py"""

    spamhaus: bool
    dshield: bool
    link: str | None  # a list of one's own choice
    allow: tuple  # networks that are never blocked

    @property
    def on(self):
        return self.spamhaus or self.dshield or self.link is not None


@dataclass(frozen=True)
class Blocking:
    enabled: bool  # the list
    allow: tuple  # never blocked, with everything below it, whatever the list says
    block: tuple  # always blocked, with everything below it, also without the list

    @property
    def any(self):
        return self.enabled or bool(self.block)


@dataclass(frozen=True)
class DhcpNames:
    """DNS names for devices that get their address by DHCP."""

    enabled: bool
    networks_left_out: tuple  # names


@dataclass(frozen=True)
class Intercept:
    """Questions to other DNS or NTP servers are answered here."""

    enabled: bool
    networks_left_out: tuple  # names
    devices_left_out: tuple  # reservations


@dataclass(frozen=True)
class Tailscale:
    """One name for the active router, for devices that are somewhere else. See tailscale.py"""

    enabled: bool
    name: str  # of the Tailscale Service


VPN, VPN_CARD = "(vpn)", "vpn"  # in brackets, so no network can have such a name


@dataclass(frozen=True)
class VpnDevice:
    name: str
    public_key: str
    host: int  # the last number of its addresses
    everything: bool  # all its traffic goes through the tunnel, and not only what is for home


@dataclass(frozen=True)
class Vpn:
    """WireGuard, on the active router only. It is not a `Network`: it has no VLAN, no DHCP, no VRRP and no MAC
    addresses. What it has in common with one has the same names here, for the firewall and the DNS server."""

    port: int
    subnet: ipaddress.IPv4Network
    local_ipv6: ipaddress.IPv6Network | None
    internet: bool
    can_reach: tuple
    web_page: bool
    ssh: bool
    devices: tuple
    name: str = VPN
    email: bool = False
    interfaces: tuple = (VPN_CARD,)

    @property
    def gateway(self):
        return self.subnet[GATEWAY_HOST]

    @property
    def gateway_ipv6(self):
        return self.local_ipv6[GATEWAY_HOST]

    @property
    def ipv6_subnet(self):
        return None if self.local_ipv6 is None else 0

    def router(self, _):
        return self.gateway  # both routers have only this one, and only the active one has it

    def router_ipv6(self, _):
        return self.gateway_ipv6

    def addresses(self, device):
        """What this device has inside the tunnel"""
        return tuple(n[device.host] for n in (self.subnet, self.local_ipv6) if n is not None)


@dataclass(frozen=True)
class DnsProvider:
    """Who keeps the records of somebody's own names, see providers.py"""

    service: str
    server: str | None  # these two only for dyndns2
    user: str | None


@dataclass(frozen=True)
class PublicName:
    """The name that leads to this home from the internet. update: the router keeps its address right"""

    name: str | None
    update: bool
    ipv6: bool


@dataclass(frozen=True)
class Backup:
    """A copy of the settings on another machine, see offsite.py"""

    host: str
    port: int
    user: str
    folder: str
    host_key: str  # "type key", compared by somebody


@dataclass(frozen=True)
class Logs:
    """A syslog server that gets this router's journal, see logs.py"""

    server: str
    port: int
    protocol: str  # "tls" or "tcp"
    certificate: str | None  # PEM, compared by somebody. None: one that the system trusts
    least: str  # the lowest level that is sent
    leave_out: tuple  # names of programs
    framing: str  # "length" before each message, or a "line" feed after it


@dataclass(frozen=True)
class FirewallLog:
    """What the firewall blocked is written down, see firewall_log.py"""

    internet: bool  # also what came from there, and not only what devices at home tried


@dataclass(frozen=True)
class Settings:
    routers: tuple  # ("a",) alone, or ("a", "b")
    connections: tuple
    domain: str
    inside: ipaddress.IPv4Network
    sync: ipaddress.IPv4Network
    networks: dict
    reservations: tuple
    exceptions: tuple
    port_forwards: tuple
    port_mapping: PortMapping
    mdns: Mdns
    attackers: Attackers
    dns_upstream: tuple  # names from DNS_SERVICES; with several, Unbound uses them all
    dns_names: tuple  # (name, address); a name with a dot is complete, and "*.a.b" also means a.b itself
    private_domains: tuple  # the provider's or a public DNS server may answer these with inside addresses
    blocking: Blocking
    dhcp_names: DhcpNames
    intercept: Intercept
    time_servers: tuple  # empty: the usual ones
    intercept_time: Intercept
    https: bool
    http: bool
    certificate: str
    page_name: str | None  # with a certificate from Let's Encrypt: the name that it is for
    ssh_keys: tuple  # public keys of the people who may sign in to the routers over SSH; empty: nobody
    tailscale: Tailscale
    vpn: Vpn | None  # None: off
    dns_provider: DnsProvider | None
    public_name: PublicName
    backup: Backup | None  # None: off
    logs: Logs | None  # None: off
    firewall_log: FirewallLog | None  # None: off
    email: bool  # devices may send through the routers
    alerts: Alerts | None  # None: off
    email_provider: tuple | None  # (host, port)
    local_ipv6: ipaddress.IPv6Network | None = field(default=None)

    def sync_address(self, router):
        return self.sync[1 + ROUTERS.index(router)]

    @property
    def wan(self):
        """The internet connection. The file has room for several, but only one is supported now."""
        return self.connections[0]

    @property
    def pair(self):
        return len(self.routers) == 2

    @property
    def needs_dns_provider(self):
        return self.public_name.update or self.page_name is not None

    @property
    def places(self):
        """Every network, and the VPN if it is on: where devices are that the firewall and the DNS server know."""
        return {**self.networks, **({VPN: self.vpn} if self.vpn else {})}

    @property
    def way_in(self):
        """Tailscale runs on both routers and hands connections to the active one, at its gateway address in this
        network. One that may open the web page anyway, so that nothing is opened to a network such as the guests'."""
        return next(n for n in self.networks.values() if n.web_page)

    @property
    def ipv6_networks(self):
        return tuple(n for n in self.networks.values() if n.ipv6_subnet is not None)


def other(router):
    return ROUTERS[1 - ROUTERS.index(router)]


def routers_in(subnet, chosen=None):
    """The addresses of router a and router b in a network."""
    return tuple(chosen or (subnet[ROUTER_HOSTS[r]] for r in ROUTERS))


def numbered(networks):
    """Every network with a VRRP number. They must differ (keepalived.conf(5): the same one on several interfaces "has
    been known to cause problems with some network switches"). Without a chosen number it is the third octet, which
    differs already, and 255 instead of 0. If that is taken, it is the first one that no other network would use."""
    number = {name: n.vrrp_id for name, n in networks.items() if n.vrrp_id is not None}
    usual = {name: usual_number(n.subnet) for name, n in networks.items() if name not in number}
    for name in sorted(usual, key=lambda name: networks[name].subnet):
        free = (i for i in range(1, 256) if i not in number.values() and i not in usual.values())
        number[name] = next(free, usual[name]) if usual[name] in number.values() else usual[name]
    return {name: replace(n, vrrp_id=number[name]) for name, n in networks.items()}


def usual_number(subnet):
    return subnet.network_address.packed[2] or 255


def octet_step(size):
    """How far apart the third octets of networks of this size must be: 1 for /24, 2 for /23, 4 for /22."""
    return 2 ** (SMALLEST_NETWORK - size)


def octet_fits(third_octet, size):
    return 0 <= third_octet <= 255 and third_octet % octet_step(size) == 0


def load(text):
    return check(read(text))


def read(text):
    """The settings file as plain dictionaries and lists, not checked yet."""
    import yaml  # only here: the install script checks settings on a Proxmox host, which may not have PyYAML

    try:
        return yaml.load(text, _loader())  # noqa: S506 - it is a SafeLoader
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        raise SettingsError([Problem(f"line {mark.line + 1}" if mark else "file", "not-yaml")]) from error
    except (ValueError, RecursionError) as error:  # such as a date that does not exist
        raise SettingsError([Problem("file", "not-yaml")]) from error


def check(raw):
    return _Reader().settings(raw)


@cache
def _loader():
    import yaml

    class Loader(yaml.SafeLoader):
        def compose_node(self, parent, index):
            # A few lines of references to references grow to gigabytes. Routemox never writes one.
            if self.check_event(yaml.AliasEvent):
                raise SettingsError([Problem(f"line {self.peek_event().start_mark.line + 1}", "not-yaml")])
            return super().compose_node(parent, index)

    Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping_without_repeats)
    return Loader


def _mapping_without_repeats(loader, node):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=True)
        if not isinstance(key, str):
            raise SettingsError([Problem(f"line {key_node.start_mark.line + 1}", "key-not-text", str(key))])
        if key in seen:
            # PyYAML keeps the last one without a word, which would silently drop a network or a rule
            raise SettingsError([Problem(f"line {key_node.start_mark.line + 1}", "repeated-key", key)])
        seen.add(key)
    return loader.construct_mapping(node, deep=True)


def place(where):
    """The place of a setting as DEFAULTS names it: networks.home.size is networks.*.size."""
    first, *rest = re.sub(r"\[\d+\]", "[]", where).split(".")
    if first in NAMED and rest:
        rest[0] = "*"
    return ".".join((first, *rest))


def pool_places(name, addresses):
    """The first and last place of a range in a network with this many addresses."""
    first, last = POOLS[name]
    return first, last if last > 0 else addresses + last


def trim(raw, defaults=DEFAULTS):
    """The same settings without those that say what counts anyway. So the file holds only what someone changed, and a
    later version can have better defaults. defaults: another version's, to know what that one leaves out."""
    return _trim(raw, "", defaults)


def _trim(value, where, defaults):
    if isinstance(value, list):
        return [_trim(v, f"{where}[]", defaults) if isinstance(v, dict) else v for v in value]
    if not isinstance(value, dict):
        return value
    out = {}
    for key, inner in value.items():
        path = f"{where}.{key}".lstrip(".")
        at = place(path)
        if inner is None or (at not in ALWAYS_KEPT and at in defaults and _same(inner, defaults[at])):
            continue
        inner = _trim(inner, path, defaults)
        if inner == {} and where not in NAMED:  # a network without any setting is still a network
            continue
        out[key] = inner
    return out


def complete(raw):
    """Trimmed settings with everything that is always kept. The install script and a file written by hand may leave
    some of it out."""
    always = {at: value for at, value in DEFAULTS.items() if at in ALWAYS_KEPT}
    kept = {at.removeprefix("networks.*."): value for at, value in always.items() if at.startswith("networks.*.")}
    networks = {name: {**kept, **n} for name, n in raw["networks"].items()}
    return {**{at: value for at, value in always.items() if "." not in at}, **raw, "networks": networks}


def same(one, two):
    """Do these trimmed settings mean the same? Order counts only for networks and connections: the first is special."""
    return one == two and all(list(one.get(name) or ()) == list(two.get(name) or ()) for name in NAMED)


def _same(one, two):
    return type(one) is type(two) and one == two  # in Python, 1 equals True


PLAIN = re.compile(r"[a-z][a-z0-9-]*")
NOT_PLAIN = {"y", "n", "yes", "no", "on", "off", "true", "false", "null"}  # YAML 1.1 reads these as something else


def write(raw):
    """The settings file's text: one line per setting, network or rule."""
    out = ["# Routemox settings. The web page changes this file too, and drops any comments you add."]
    for key, value in raw.items():
        if isinstance(value, dict) and value:
            out += [f"{key}:", *(f"  {_flow(k)}: {_flow(v)}" for k, v in value.items())]
        elif isinstance(value, list) and any(isinstance(v, dict) for v in value):
            out += [f"{key}:", *(f"  - {_flow(v)}" for v in value)]
        else:
            out.append(f"{key}: {_flow(value)}")
    return "\n".join(out) + "\n"


def _flow(value):
    if isinstance(value, dict):
        return "{" + ", ".join(f"{_flow(k)}: {_flow(v)}" for k, v in value.items()) + "}"
    if isinstance(value, list | tuple):
        return "[" + ", ".join(_flow(v) for v in value) + "]"
    if isinstance(value, str) and PLAIN.fullmatch(value) and value not in NOT_PLAIN:
        return value
    return json.dumps(value)  # JSON's text, numbers, true, false and null mean the same in YAML


REQUIRED, USUAL = object(), object()  # USUAL: what DEFAULTS says; without an entry there, the setting is required


class _Reader:
    def __init__(self):
        self.problems = []

    def bad(self, where, code, detail=""):
        self.problems.append(Problem(where, code, str(detail)))

    def causes(self):
        """Without the problems that only follow from another one: a network with a mistake in it does not count as
        there, so everything that refers to it would be reported too."""
        broken = [p.where.split("[")[0].split(".")[0] for p in self.problems]
        follows = {
            *(
                (
                    "unknown-network",
                    "outside-network",
                    "none-has-email",
                    "none-has-ssh",
                    "none-has-web-page",
                    "two-networks",
                )
                * ("networks" in broken)
            ),
            *(("unknown-device",) * (not {"networks", "reservations"}.isdisjoint(broken))),
        }
        first = [
            p for p in self.problems if p.code not in follows or (p.where.startswith("networks.") and "." in p.where)
        ]
        return first or self.problems

    # ---- fields

    def section(self, raw, where, known):
        if raw is None:
            raw = {}
        if not isinstance(raw, dict):
            self.bad(where, "not-a-section")
            return {}
        for key in raw:
            if key not in known:
                self.bad(f"{where}.{key}".lstrip("."), "unknown-setting")
        return raw

    def usual(self, where, key, default):
        return DEFAULTS.get(place(f"{where}.{key}".lstrip(".")), REQUIRED) if default is USUAL else default

    def get(self, raw, where, key, kind, default=USUAL):
        path = f"{where}.{key}".lstrip(".")
        default = self.usual(where, key, default)
        value = raw.get(key)
        if value is None:
            if default is REQUIRED:
                self.bad(path, "missing")
                return None
            return default
        # bool is an int in Python; `port: yes` must not pass as 1
        if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
            self.bad(path, "wrong-type", "put quotes around it" if kind is str else "")
            return None if default is REQUIRED else default
        return value

    def text(self, raw, where, key, pattern, default=USUAL):
        default = self.usual(where, key, default)
        value = self.get(raw, where, key, str, default)
        if value is None or value is default:
            return value
        if not pattern.fullmatch(value):
            self.bad(f"{where}.{key}".lstrip("."), "bad-format")
            return None
        return value

    def mac(self, raw, where):
        value = raw.get("mac")
        return self.text({"mac": value.lower()} if isinstance(value, str) else raw, where, "mac", MAC)

    def number(self, raw, where, key, low, high, default=USUAL):
        default = self.usual(where, key, default)
        value = self.get(raw, where, key, int, default)
        if value is None or value is default:
            return value
        if not low <= value <= high:
            self.bad(f"{where}.{key}".lstrip("."), "out-of-range", f"{low}-{high}")
            return None
        return value

    def items(self, raw, key):
        """The sections of a list, with their places; anything that is not a section is reported and skipped."""
        for i, item in enumerate(self.get(raw, "", key, list)):
            if isinstance(item, dict):
                yield f"{key}[{i}]", item
            else:
                self.bad(f"{key}[{i}]", "not-a-section")

    def ip(self, value, where, *versions):
        try:
            address = ipaddress.ip_address(value) if isinstance(value, str) else None
        except ValueError:
            address = None
        # Python takes any text at all after the % of an IPv6 address
        if address is None or address.version not in versions or getattr(address, "scope_id", None):
            self.bad(where, "bad-address")
            return None
        return address

    def net(self, value, where, kind):
        try:
            net = kind(value)
        except ValueError:
            net = None
        if net is None or getattr(net.network_address, "scope_id", None):
            self.bad(where, "bad-network")
            return None
        return net

    # ---- the file

    def settings(self, raw):
        if not isinstance(raw, dict):
            raise SettingsError([Problem("file", "not-a-section")])
        raw = self.section(
            raw,
            "",
            {
                "routers",
                "connections",
                "domain",
                "inside_addresses",
                "ipv6_local_prefix",
                "sync_addresses",
                "reserved_vlans",
                "networks",
                "exceptions",
                "reservations",
                "port_forwards",
                "port_mapping",
                "mdns",
                "firewall_log",
                "attackers",
                "dns",
                "web_page",
                "ssh",
                "tailscale",
                "time",
                "wireguard",
                "dns_provider",
                "public_name",
                "backup",
                "logs",
                "email",
            },
        )
        routers = self.number(raw, "", "routers", 1, 2)
        domain = self.text(raw, "", "domain", HOSTNAME)
        inside = self.inside(raw)
        sync = self.net(self.get(raw, "", "sync_addresses", str), "sync_addresses", _ipv4)
        if sync and sync.prefixlen > 30:
            self.bad("sync_addresses", "too-small")
        if sync and inside and sync.overlaps(inside):
            self.bad("sync_addresses", "overlap", "inside_addresses")
        local = self.local_prefix(raw)
        connections = self.connections(raw, inside, sync)
        networks = self.networks(raw, inside, local, connections)
        # the modem and the link between the routers may use VLANs on the same cable
        reserved = self.get(raw, "", "reserved_vlans", list)
        if not all(type(v) is int and 1 <= v <= 4094 for v in reserved):
            self.bad("reserved_vlans", "out-of-range", "1-4094")
        for name, n in networks.items():
            if n.vlan is not None and n.vlan in reserved:
                self.bad(f"networks.{name}.vlan", "reserved")
        reservations = self.reservations(raw, networks)
        exceptions = self.exceptions(raw, networks, reservations)
        forwards = self.forwards(raw, networks, reservations)
        mapping = self.mapping(raw, reservations)
        passed_on = self.mdns(raw.get("mdns"), networks)
        attackers = self.attackers(raw.get("attackers"))
        upstream, names, private, blocking, dhcp_names, intercept = self.dns(raw, networks, reservations, domain)
        https, http, certificate, page_name = self.web_page(raw, networks)
        tailscale = self.tailscale(raw.get("tailscale"), https)
        keys = self.ssh(raw, networks, tailscale)
        time = self.section(raw.get("time"), "time", {"servers", "intercept"})
        intercept_time = self.intercept(time.get("intercept"), "time.intercept", networks, reservations)
        servers = self.hostnames(time, "time", "servers", None) if time.get("servers") is not None else ()
        email, alerts, provider = self.email(raw, networks)
        backup = self.backup(raw.get("backup"))
        vpn = self.wireguard(raw, inside, local, networks, {*reservations, *(name for name, _ in names)}, forwards)
        sent_logs = self.logs(raw.get("logs"), [*networks.values(), *([vpn] if vpn else [])])
        dns_provider = self.dns_provider(raw.get("dns_provider"))
        public_name = self.public_name(raw.get("public_name"), dns_provider, connections)
        if page_name:
            if not dns_provider or not providers.PROVIDERS[dns_provider.service].texts:
                self.bad("dns_provider.service", "no-texts")
            home = domain.lower() if domain else ""
            taken = {name.lower() if "." in name else f"{name}.{home}" for name, _ in names if name}
            taken |= {f"{name}.{home}" for name in (*reservations, *ROUTER_NAMES)}
            taken |= {f"{d.name}.{home}" for d in (vpn.devices if vpn else ())}
            if page_name in {name.removeprefix("*.") for name in taken}:
                self.bad("web_page.https.name", "repeated")
            if page_name == public_name.name:  # inside, it leads to the router, and port forwards would not be found
                self.bad("web_page.https.name", "same-as-public")
        if self.problems:
            raise SettingsError(self.causes())
        return Settings(
            routers=ROUTERS[:routers],
            connections=connections,
            domain=domain.lower(),
            inside=inside,
            sync=sync,
            networks=networks,
            reservations=tuple(reservations.values()),
            exceptions=exceptions,
            port_forwards=forwards,
            port_mapping=mapping,
            mdns=passed_on,
            attackers=attackers,
            dns_upstream=upstream,
            dns_names=names,
            private_domains=private,
            blocking=blocking,
            dhcp_names=dhcp_names,
            intercept=intercept,
            time_servers=servers,
            intercept_time=intercept_time,
            https=https,
            http=http,
            certificate=certificate,
            page_name=page_name,
            ssh_keys=keys,
            tailscale=tailscale,
            vpn=vpn,
            dns_provider=dns_provider,
            public_name=public_name,
            backup=backup,
            logs=sent_logs,
            firewall_log=self.firewall_log(raw.get("firewall_log")),
            email=email,
            alerts=alerts,
            email_provider=provider,
            local_ipv6=local,
        )

    def connections(self, raw, inside, sync):
        entries = self.get(raw, "", "connections", dict) or {}
        networks = raw.get("networks") if isinstance(raw.get("networks"), dict) else {}
        if raw.get("connections") is not None and not entries:
            self.bad("connections", "missing")
        if len(entries) > 1:
            self.bad("connections", "only-one")
        found = []
        for name, item in entries.items():
            if NETWORK_NAME.fullmatch(name):
                found.append(self.connection(name, f"connections.{name}", item, inside, sync, networks))
            else:
                self.bad(f"connections.{name}", "bad-name")
        return tuple(found)

    def connection(self, name, where, item, inside, sync, networks):
        c = self.section(
            item,
            where,
            {"mac", "address", "gateway", "ipv6", "answer_ping", "drop_private_sources", "hairpin_nat", "shaping"},
        )
        mac = self.mac(c, where)
        if mac and int(mac[:2], 16) & 1:
            self.bad(f"{where}.mac", "multicast-mac")
        address, gateway = self.fixed(c, where, inside, sync)
        v6 = self.section(c.get("ipv6"), f"{where}.ipv6", {"enabled", "ask_for_prefix", "ping_devices"})
        inward = f"{where}.hairpin_nat"
        h = self.section(c.get("hairpin_nat"), inward, {"enabled", "networks_left_out"})
        at = f"{where}.shaping"
        s = self.section(c.get("shaping"), at, {"enabled", "upload_kbit", "download_kbit", "line"})
        shaped = self.get(s, at, "enabled", bool)
        rate = REQUIRED if shaped else 0
        line = self.get(s, at, "line", str)
        if line not in LINE_TYPES:
            self.bad(f"{at}.line", "unknown-choice", ", ".join(LINE_TYPES))
        return Connection(
            name=name,
            mac=mac,
            address=address,
            gateway=gateway,
            ipv6=self.get(v6, f"{where}.ipv6", "enabled", bool),
            ask_for_prefix=self.number(v6, f"{where}.ipv6", "ask_for_prefix", *IPV6_BLOCKS),
            ping_devices=self.get(v6, f"{where}.ipv6", "ping_devices", bool),
            answer_ping=self.get(c, where, "answer_ping", bool),
            hairpin_nat=self.get(h, inward, "enabled", bool),
            hairpin_left_out=self.chosen(h, inward, "networks_left_out", {n: n for n in networks}, "unknown-network"),
            drop_private_sources=self.get(c, where, "drop_private_sources", bool),
            shaping=Shaping(
                shaped,
                self.number(s, at, "upload_kbit", 100, 100_000_000, rate),
                self.number(s, at, "download_kbit", 100, 100_000_000, rate),
                line,
            ),
        )

    def fixed(self, c, where, inside, sync):
        """A fixed internet address and its gateway, or (None, None): then the provider gives one by DHCP."""
        value = self.get(c, where, "address", str, None)
        if value is None:
            if c.get("gateway") is not None and c.get("address") is None:
                self.bad(f"{where}.address", "missing")
            return None, None
        try:
            address = ipaddress.IPv4Interface(value)
        except ValueError:
            address = None
        # without a size, Python takes it for a network of its own; a mask instead of a size is written another way
        if address is None or not re.fullmatch(r"[0-9.]+/[0-9]{1,2}", value) or address.network.prefixlen < 8:
            self.bad(f"{where}.address", "address-and-size")
            return None, None
        if not self.usable(address.ip, address.network):
            self.bad(f"{where}.address", "bad-address")
            return None, None
        for other_net, name in ((inside, "inside_addresses"), (sync, "sync_addresses")):
            if other_net and address.network.overlaps(other_net):
                self.bad(f"{where}.address", "overlap", name)
        value = self.get(c, where, "gateway", str)
        gateway = self.ip(value, f"{where}.gateway", 4) if value is not None else None
        if gateway and (gateway == address.ip or not self.usable(gateway, address.network)):
            self.bad(f"{where}.gateway", "outside-connection", str(address.network))
        return address, gateway

    @staticmethod
    def usable(address, net):
        """Can a device have this address in this network? In a /31, both can (RFC 3021)."""
        if address not in net or net.prefixlen == 32:
            return False
        if address.is_multicast or address.is_loopback or address.is_link_local or address.is_reserved:
            return False
        if address in THIS_NETWORK:
            return False
        return net.prefixlen == 31 or address not in (net.network_address, net.broadcast_address)

    def inside(self, raw):
        net = self.net(self.get(raw, "", "inside_addresses", str), "inside_addresses", _ipv4)
        if net is None:
            return None
        if net.prefixlen != 16:
            self.bad("inside_addresses", "must-be-16")
            return None
        if not any(net.subnet_of(p) for p in PRIVATE):
            self.bad("inside_addresses", "not-private")
        return net

    def local_prefix(self, raw):
        value = self.get(raw, "", "ipv6_local_prefix", str, None)
        if value is None:
            return None
        net = self.net(value, "ipv6_local_prefix", ipaddress.IPv6Network)
        # fd00::/8 is the half of fc00::/7 meant for prefixes made up locally (RFC 4193, section 3.1)
        if net and (net.prefixlen != 48 or not net.subnet_of(ipaddress.IPv6Network("fd00::/8"))):
            self.bad("ipv6_local_prefix", "must-be-fd-48")
            return None
        return net

    def networks(self, raw, inside, local, connections):
        found = {}
        entries = self.get(raw, "", "networks", dict) or {}
        for name, item in entries.items():
            where = f"networks.{name}"
            if name in NOT_FOR_NETWORKS:
                self.bad(where, "reserved-name")
                continue
            if not NETWORK_NAME.fullmatch(name):
                self.bad(where, "bad-name")
                continue
            network = self.network(name, where, item, inside, local, connections)
            if network:
                found[name] = network
        if raw.get("networks") is not None and not entries:
            self.bad("networks", "missing")
        found = numbered(found)
        listed = list(found.values())
        for i, one in enumerate(listed):
            for two in listed[:i]:
                if one.subnet.overlaps(two.subnet):
                    self.bad(f"networks.{one.name}.third_octet", "overlap", two.name)
                if one.vlan == two.vlan:
                    self.bad(f"networks.{one.name}.vlan", "repeated", two.name)
                if one.vrrp_id == two.vrrp_id:
                    self.bad(f"networks.{one.name}.vrrp_id", "repeated", two.name)
                if one.ipv6_subnet is not None and one.ipv6_subnet == two.ipv6_subnet:
                    self.bad(f"networks.{one.name}.ipv6_subnet", "repeated", two.name)
            for target in one.can_reach:
                if target not in entries or target == one.name:
                    self.bad(f"networks.{one.name}.can_reach", "unknown-network", target)
        if listed and not any(n.internet for n in listed):
            # the idle router gets its updates through one of these networks
            self.bad("networks", "none-has-internet")
        return found

    def network(self, name, where, item, inside, local, connections):
        before = len(self.problems)
        n = self.section(
            item,
            where,
            {
                "vlan",
                "third_octet",
                "size",
                "dhcp_pool",
                "router_addresses",
                "lease_minutes",
                "vrrp_id",
                "ipv6_subnet",
                "internet",
                "can_reach",
                "web_page",
                "email",
                "ssh",
            },
        )
        vlan = None if n.get("vlan") == UNTAGGED else self.number(n, where, "vlan", 1, 4094)
        size = self.number(n, where, "size", LARGEST_NETWORK, SMALLEST_NETWORK)
        octet = self.number(n, where, "third_octet", 0, 255)
        if size is not None and octet is not None and not octet_fits(octet, size):
            self.bad(f"{where}.third_octet", "not-aligned", f"multiples of {octet_step(size)}")
        vrrp_id = self.number(n, where, "vrrp_id", 1, 255, None)  # `numbered` fills it in
        lease_minutes = self.number(n, where, "lease_minutes", *LEASE_MINUTES)
        ipv6_subnet = self.number(n, where, "ipv6_subnet", 0, 0xFFFF, None)
        if ipv6_subnet is not None:
            if local is None:
                self.bad("ipv6_local_prefix", "missing")
            for size_asked in (c.ask_for_prefix for c in connections if c.ask_for_prefix):
                if ipv6_subnet >= 2 ** (64 - size_asked):
                    self.bad(f"{where}.ipv6_subnet", "outside-prefix", f"/{size_asked}")
        reach = self.get(n, where, "can_reach", list)
        if not all(isinstance(r, str) for r in reach):
            self.bad(f"{where}.can_reach", "wrong-type")
        flags = {key: self.get(n, where, key, bool) for key in ("internet", "web_page", "email", "ssh")}
        if len(self.problems) > before or inside is None:
            return None
        subnet = ipaddress.IPv4Network((inside.network_address + octet * 256, size))
        routers = self.router_addresses(n, where, subnet)
        if len(self.problems) > before:
            return None  # what is wrong with the DHCP range depends on them
        pool = self.pool(n, where, subnet, routers)
        if pool is None or len(self.problems) > before:
            return None
        return Network(
            name=name,
            vlan=vlan,
            subnet=subnet,
            pool=pool,
            lease_minutes=lease_minutes,
            vrrp_id=vrrp_id,
            ipv6_subnet=ipv6_subnet,
            local_ipv6=ipaddress.IPv6Network((int(local.network_address) + (octet << 64), 64))
            if ipv6_subnet is not None
            else None,
            can_reach=tuple(reach),
            router_addresses=routers,
            **flags,
        )

    def router_addresses(self, n, where, subnet):
        given = self.get(n, where, "router_addresses", list, None)
        if given is None:
            return None
        where += ".router_addresses"
        if len(given) != 2:
            self.bad(where, "wrong-type")
            return None
        found = tuple(self.ip(v, where, 4) for v in given)
        if None in found:
            return None
        if any(a not in subnet or a in (subnet.network_address, subnet.broadcast_address) for a in found):
            self.bad(where, "outside-this-network", f"{subnet[1]}-{subnet[-2]}")
        elif subnet[GATEWAY_HOST] in found:
            self.bad(where, "gateway-address")
        elif found[0] == found[1]:
            self.bad(where, "two-addresses")
        else:
            return found
        return None

    def pool(self, n, where, subnet, routers):
        """routers: their addresses, or None for the usual ones"""
        taken = subnet[GATEWAY_HOST], *routers_in(subnet, routers)
        given = self.get(n, where, "dhcp_pool", (str, list))
        where += ".dhcp_pool"
        if isinstance(given, str):
            if given not in POOLS:
                self.bad(where, "unknown-choice", ", ".join(POOLS))
                return None
            first, last = pool_places(given, subnet.num_addresses)
            if first > last:
                self.bad(where, "needs-larger-network", "/23 or larger")
                return None
            if any(subnet[first] <= a <= subnet[last] for a in taken):
                self.bad(
                    where.replace("dhcp_pool", "router_addresses"), "in-dhcp-range", f"{subnet[first]}-{subnet[last]}"
                )
                return None
            return subnet[first], subnet[last]
        if len(given) != 2:
            self.bad(where, "wrong-type")
            return None
        first, last = (self.ip(v, where, 4) for v in given)
        if first is None or last is None:
            return None
        if first > last:
            self.bad(where, "reversed")
        elif first not in subnet or last not in subnet or last == subnet.broadcast_address:
            usable = next(a for a in subnet.hosts() if a not in taken), subnet[-2]
            self.bad(where, "outside-this-network", "-".join(map(str, usable)))
        elif first == subnet.network_address:
            self.bad(where, "bad-address")
        elif inside := [a for a in taken if first <= a <= last]:
            self.bad(where, "has-router-address", str(inside[0]))
        else:
            return first, last
        return None

    def home_of(self, address, networks, where):
        """The network an address belongs to, if a device can have it."""
        for n in networks.values():
            if address in n.subnet:
                if address in (n.gateway, *map(n.router, ROUTERS)):
                    self.bad(where, "router-address")
                    return None
                if address in (n.subnet.network_address, n.subnet.broadcast_address):
                    self.bad(where, "bad-address")
                    return None
                return n.name
        self.bad(where, "outside-network")
        return None

    def reservations(self, raw, networks):
        found, seen = {}, set()
        for where, item in self.items(raw, "reservations"):
            known = {"name", "mac", "client_id", "address", "network", "ipv6_suffix", "note"}
            r = self.section(item, where, known)
            name = self.text(r, where, "name", NAME)
            mac, client_id = self.identity(r, where)
            address, home = self.place_of(r, where, networks)
            suffix = self.suffix(r, where)
            if suffix and r.get("address") is None:
                self.bad(f"{where}.ipv6_suffix", "no-address", name or "")
            once = {"name": name, "mac": mac, "client_id": client_id, "address": address, "ipv6_suffix": suffix}
            for key, unique in once.items():
                mark = (key, home if key == "ipv6_suffix" else None, unique)
                if unique is not None and mark in seen:
                    self.bad(f"{where}.{key}", "repeated")
                seen.add(mark)
            if name in ROUTER_NAMES:
                self.bad(f"{where}.name", "router-name")
            note = self.note(r, where)
            if name and (mac or client_id) and home:
                found[name] = Reservation(name, mac, address, home, suffix, client_id, note)
        return found

    def identity(self, r, where):
        """(MAC address, client ID), one of them None."""
        if r.get("client_id") is None:
            return self.mac(r, where), None
        if r.get("mac") is not None:
            self.bad(f"{where}.client_id", "one-of-two")
        value = r["client_id"]
        given = {"client_id": value.lower() if isinstance(value, str) else value}
        return None, self.text(given, where, "client_id", CLIENT_ID)

    def place_of(self, r, where, networks):
        """(address, name of the network). Without an address, the network has to be named: the name counts only there,
        so a guest cannot get it with a copied MAC address."""
        network = self.get(r, where, "network", str, None)
        if network is not None and network not in networks:
            self.bad(f"{where}.network", "unknown-network", network)
            return None, None
        if r.get("address") is None:
            if network is None:
                self.bad(f"{where}.network", "address-or-network")
            return None, network
        value = self.get(r, where, "address", str)
        address = self.ip(value, f"{where}.address", 4) if value is not None else None
        home = self.home_of(address, networks, f"{where}.address") if address else None
        if network and home and network != home:
            self.bad(f"{where}.network", "other-network", home)
        return address, home

    def note(self, r, where):
        note = self.get(r, where, "note", str, "")
        if note is not None and (len(note) > LONGEST_NOTE or any(category(c) in NOT_IN_A_LINE for c in note)):
            self.bad(f"{where}.note", "bad-note", str(LONGEST_NOTE))
        return note

    def suffix(self, r, where):
        value = self.get(r, where, "ipv6_suffix", str, None)
        if value is None:
            return None
        address = self.ip(value, f"{where}.ipv6_suffix", 6)
        if address is None:
            return None
        if not max(ROUTER_HOSTS.values()) < int(address) < 2**64:
            self.bad(f"{where}.ipv6_suffix", "out-of-range")
            return None
        return address

    def target(self, item, where, networks, reservations):
        value = self.get(item, where, "to", str)
        if value is None:
            return None
        if value in reservations:
            r = reservations[value]
            if r.address is None:
                self.bad(f"{where}.to", "no-address", value)
                return None
            return Target(r.address, r.network, r.ipv6_suffix)
        if NAME.fullmatch(value):
            self.bad(f"{where}.to", "unknown-device", value)
            return None
        address = self.ip(value, f"{where}.to", 4)
        home = self.home_of(address, networks, f"{where}.to") if address else None
        return Target(address, home) if home else None

    def ports(self, value, where):
        match = PORTS.fullmatch(value) if isinstance(value, str) else None
        if not match:
            self.bad(where, "bad-format")
            return None
        first = int(match[2])
        last = int(match[3] or first)
        if not 1 <= first <= last <= 65535:
            self.bad(where, "out-of-range")
            return None
        return Ports(match[1], first, last)

    def exceptions(self, raw, networks, reservations):
        found = []
        for where, item in self.items(raw, "exceptions"):
            e = self.section(item, where, {"name", "from", "to", "ports"})
            name = self.label(e, where)
            source = self.get(e, where, "from", str)
            if source is not None and source not in networks:
                self.bad(f"{where}.from", "unknown-network", source)
            target = self.target(e, where, networks, reservations)
            if target and target.network == source:
                self.bad(f"{where}.to", "same-network")
            listed = self.get(e, where, "ports", list, None)
            if listed == []:
                # an empty list reads as "no ports" but would mean "every port"
                self.bad(f"{where}.ports", "empty")
            ports = tuple(self.ports(p, f"{where}.ports") for p in listed or ())
            found.append(ReachException(name, source, target, ports))
        return tuple(found)

    def label(self, item, where):
        """A name for people. It is written into generated files as a comment, so it stays on one plain line."""
        return self.text(item, where, "name", re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._()-]{0,59}"))

    def forwards(self, raw, networks, reservations):
        found, seen = [], set()
        for where, item in self.items(raw, "port_forwards"):
            f = self.section(item, where, {"name", "protocol", "port", "to", "to_port", "ipv6", "enabled"})
            name = self.label(f, where)
            protocol = self.get(f, where, "protocol", str)
            if protocol not in ("tcp", "udp"):
                self.bad(f"{where}.protocol", "unknown-choice", "tcp, udp")
            port = self.number(f, where, "port", 1, 65535)
            to_port = self.number(f, where, "to_port", 1, 65535, port)
            target = self.target(f, where, networks, reservations)
            ipv6 = self.get(f, where, "ipv6", bool)
            if ipv6 and target and target.ipv6_suffix is None:
                self.bad(f"{where}.ipv6", "no-ipv6-suffix")
            elif ipv6 and target and networks[target.network].ipv6_subnet is None:
                self.bad(f"{where}.ipv6", "network-without-ipv6")
            if (protocol, port) in seen:
                self.bad(f"{where}.port", "repeated")
            seen.add((protocol, port))
            enabled = self.get(f, where, "enabled", bool)
            found.append(PortForward(name, protocol, port, target, to_port, ipv6, enabled))
        return tuple(found)

    def mapping(self, raw, reservations):
        where = "port_mapping"
        m = self.section(raw.get(where), where, {"enabled", "devices", "ports", "lifetime_seconds"})
        enabled = self.get(m, where, "enabled", bool)
        devices = self.chosen(m, where, "devices", reservations, "unknown-device")
        for d in devices:
            if d.address is None:
                self.bad(f"{where}.devices", "no-address", d.name)
        if enabled and not devices:
            self.bad(f"{where}.devices", "missing")
        return PortMapping(
            enabled,
            devices,
            self.span(m, where, "ports", *MAPPED_PORTS),
            self.span(m, where, "lifetime_seconds", 60, 86400),
        )

    def chosen(self, raw, where, key, known, code):
        """A list of names, each of something that is defined elsewhere."""
        found = []
        for name in self.get(raw, where, key, list):
            if isinstance(name, str) and name in known:
                found.append(known[name])
            else:
                self.bad(f"{where}.{key}", code, name)
        return tuple(found)

    def span(self, raw, where, key, low, high):
        value = self.get(raw, where, key, list)
        if len(value) != 2 or not all(type(v) is int for v in value):
            self.bad(f"{where}.{key}", "wrong-type")
        elif not low <= value[0] <= value[1] <= high:
            self.bad(f"{where}.{key}", "out-of-range", f"{low}-{high}")
        return tuple(value)

    def mdns(self, raw, networks):
        m = self.section(raw, "mdns", {"enabled", "networks"})
        enabled = self.get(m, "mdns", "enabled", bool)
        chosen = self.chosen(m, "mdns", "networks", {n: n for n in networks}, "unknown-network")
        if enabled and len(set(chosen)) < 2:
            self.bad("mdns.networks", "two-networks")
        return Mdns(enabled, tuple(dict.fromkeys(chosen)))

    def dns(self, raw, networks, reservations, domain):
        d = self.section(
            raw.get("dns"), "dns", {"upstream", "names", "private_domains", "blocking", "dhcp_names", "intercept"}
        )
        upstream = self.get(d, "dns", "upstream", list)
        if not upstream:
            self.bad("dns.upstream", "missing")
        for i, name in enumerate(upstream):
            if not isinstance(name, str) or name not in DNS_SERVICES:
                self.bad("dns.upstream", "unknown-choice", ", ".join(DNS_SERVICES))
            elif name in upstream[:i]:
                self.bad("dns.upstream", "repeated", name)
        names, private = [], []
        kinds = {
            f"{r}.{domain}".lower(): (False, {4, 6}) for r in reservations
        }  # full name: (all below it?, addresses)
        for i, item in enumerate(self.get(d, "dns", "names", list)):
            where = f"dns.names[{i}]"
            entry = self.section(item, where, {"name", "address"})
            name, full = self.local_name(entry, where, (domain or "").lower())
            value = self.get(entry, where, "address", str)
            address = self.ip(value, f"{where}.address", 4, 6) if value is not None else None
            if name and address:
                # one IPv4 and one IPv6 address for each. Unbound has one rule for a name and all names below it
                everything = name.startswith("*.")
                known = kinds.setdefault(full, (everything, set()))
                if known[0] != everything or address.version in known[1]:
                    self.bad(f"{where}.name", "repeated")
                known[1].add(address.version)
            names.append((name, address))
        for name in self.get(d, "dns", "private_domains", list):
            if not isinstance(name, str) or not whole_domain(name.lower()):
                self.bad("dns.private_domains", "bad-hostname", name)
            elif name.lower() in private:
                self.bad("dns.private_domains", "named-twice", name)
            else:
                private.append(name.lower())
        where, every = "dns.dhcp_names", {n: n for n in networks}
        n = self.section(d.get("dhcp_names"), where, {"enabled", "networks_left_out"})
        dhcp_names = DhcpNames(
            self.get(n, where, "enabled", bool),
            self.chosen(n, where, "networks_left_out", every, "unknown-network"),
        )
        intercept = self.intercept(d.get("intercept"), "dns.intercept", networks, reservations)
        return tuple(upstream), tuple(names), tuple(private), self.blocking(d.get("blocking")), dhcp_names, intercept

    def intercept(self, raw, where, networks, reservations):
        i = self.section(raw, where, {"enabled", "networks_left_out", "devices_left_out"})
        found = Intercept(
            self.get(i, where, "enabled", bool),
            self.chosen(i, where, "networks_left_out", {n: n for n in networks}, "unknown-network"),
            self.chosen(i, where, "devices_left_out", reservations, "unknown-device"),
        )
        for device in found.devices_left_out:
            if device.mac is None:  # the firewall sees no client IDs
                self.bad(f"{where}.devices_left_out", "no-mac", device.name)
        return found

    def local_name(self, entry, where, domain):
        """(name, full name without "*."). Without a dot, it is in the site's own domain. Otherwise it is complete, or
        "*." and a complete one."""
        value = entry.get("name")
        if not isinstance(value, str) or "." not in value:
            name = self.text(entry, where, "name", NAME)
            full = f"{name}.{domain}"
        else:
            name = value.lower()
            full = name.removeprefix("*.")
            if not whole_domain(full):
                self.bad(f"{where}.name", "bad-hostname", value)
                return None, None
            if full == domain:
                self.bad(f"{where}.name", "local-domain", value)
                return None, None
            short = name.removesuffix(f".{domain}")
            name = short if NAME.fullmatch(short) else name
        if full in (f"{r}.{domain}" for r in ROUTER_NAMES):
            self.bad(f"{where}.name", "router-name")
        return name, full

    def attackers(self, raw):
        where = "attackers"
        a = self.section(raw, where, {"spamhaus", "dshield", "link", "allow"})
        allow = []
        for text in self.get(a, where, "allow", list):
            net = self.net(text, f"{where}.allow", ipaddress.ip_network) if isinstance(text, str) else None
            if not isinstance(text, str):
                self.bad(f"{where}.allow", "wrong-type")
            elif net in allow:
                self.bad(f"{where}.allow", "named-twice", text)
            elif net:
                allow.append(net)
        flags = (self.get(a, where, key, bool) for key in ("spamhaus", "dshield"))
        return Attackers(*flags, self.text(a, where, "link", LINK, None), tuple(allow))

    def blocking(self, raw):
        where = "dns.blocking"
        b = self.section(raw, where, {"enabled", "allow", "block"})
        enabled, seen, lists = self.get(b, where, "enabled", bool), {}, []
        for key in ("allow", "block"):
            given = self.get(b, where, key, list)
            for name in given:
                if not isinstance(name, str) or not BLOCKABLE.fullmatch(name.lower()):
                    self.bad(f"{where}.{key}", "bad-hostname", name)
                elif name.lower() in seen:
                    self.bad(f"{where}.{key}", "named-twice" if seen[name.lower()] == key else "in-both-lists", name)
                else:
                    seen[name.lower()] = key
            lists.append(tuple(str(n).lower() for n in given))
        return Blocking(enabled, *lists)

    def hostnames(self, raw, where, key, default):
        values = self.get(raw, where, key, list, default) or ()
        good = tuple(v for v in values if isinstance(v, str) and HOSTNAME.fullmatch(v))
        if len(good) != len(values) or not good:
            self.bad(f"{where}.{key}", "bad-format" if values else "missing")
        return good

    def web_page(self, raw, networks):
        w = self.section(raw.get("web_page"), "web_page", {"https", "http"})
        s = self.section(w.get("https"), "web_page.https", {"enabled", "certificate", "name", "terms_accepted"})
        h = self.section(w.get("http"), "web_page.http", {"enabled"})
        https = self.get(s, "web_page.https", "enabled", bool)
        http = self.get(h, "web_page.http", "enabled", bool)
        certificate = self.get(s, "web_page.https", "certificate", str)
        if certificate not in CERTIFICATES:
            self.bad("web_page.https.certificate", "unknown-choice", ", ".join(CERTIFICATES))
        wanted = https and certificate == LETS_ENCRYPT
        name = self.get(s, "web_page.https", "name", str, REQUIRED if wanted else None)
        if name is not None and not whole_domain(name.lower()):
            self.bad("web_page.https.name", "bad-hostname", name)
        if not self.get(s, "web_page.https", "terms_accepted", bool) and wanted:
            self.bad("web_page.https.terms_accepted", "accept-first")
        # either of these would lock everyone out of the page
        if not https and not http:
            self.bad("web_page", "all-off")
        if networks and not any(n.web_page for n in networks.values()):
            self.bad("networks", "none-has-web-page")
        return https, http, certificate, name.lower() if wanted and name else None

    def tailscale(self, raw, https):
        t = self.section(raw, "tailscale", {"enabled", "name"})
        enabled = self.get(t, "tailscale", "enabled", bool)
        if enabled and https is False:  # it leads to the page over HTTPS only
            self.bad("tailscale.enabled", "needs-https")
        name = self.get(t, "tailscale", "name", str)
        if name is not None and not NAME.fullmatch(name):
            self.bad("tailscale.name", "bad-name", str(LONGEST_NAME))
        return Tailscale(enabled, name)

    def ssh(self, raw, networks, tailscale):
        s = self.section(raw.get("ssh"), "ssh", {"enabled", "keys"})
        enabled = self.get(s, "ssh", "enabled", bool)
        given, found = self.get(s, "ssh", "keys", list), {}
        if len(given) > MOST_KEYS:
            self.bad("ssh.keys", "too-many", str(MOST_KEYS))
        for i, line in enumerate(given[:MOST_KEYS], 1):
            try:
                kind, data, comment = public_keys.read(line if isinstance(line, str) else "")
            except public_keys.NotAKey as error:
                self.bad("ssh.keys", error.code, str(i))
                if error.code == "private-key":
                    break  # it has many lines, and none of them is a key
                continue
            if data in found:
                self.bad("ssh.keys", "same-key", str(i))
            found[data] = f"{kind} {data} {comment}".strip()
        if enabled and not given:
            self.bad("ssh.keys", "missing")
        w = raw.get("wireguard") if isinstance(raw.get("wireguard"), dict) else {}
        tunnel = w.get("enabled") is True and w.get("ssh") is True
        if enabled and not (tailscale.enabled or tunnel or any(n.ssh for n in networks.values())):
            self.bad("networks", "none-has-ssh")
        return tuple(found.values()) if enabled else ()

    def wireguard(self, raw, inside, local, networks, names, forwards):
        at = "wireguard"
        flags = ("internet", "web_page", "ssh")
        w = self.section(raw.get(at), at, {"enabled", "port", "third_octet", "can_reach", "devices", *flags})
        enabled = self.get(w, at, "enabled", bool)
        port = self.number(w, at, "port", 1024, 65535)
        if port in USED_PORTS:
            self.bad(f"{at}.port", "used-by-router")
        octet = self.number(w, at, "third_octet", 0, 255, REQUIRED if enabled else None)
        reach = self.get(w, at, "can_reach", list)
        for name in reach:
            if not isinstance(name, str) or name not in networks:
                self.bad(f"{at}.can_reach", "unknown-network", str(name)[:100])
        given = {key: self.get(w, at, key, bool) for key in flags}
        devices = self.vpn_devices(w, names)
        subnet = None
        if octet is not None and inside is not None:
            subnet = ipaddress.IPv4Network((inside.network_address + octet * 256, 24))
            for n in networks.values():
                if n.subnet.overlaps(subnet):
                    self.bad(f"{at}.third_octet", "overlap", n.name)
        if not enabled or not subnet:
            return None
        for i, f in enumerate(forwards):
            if f.enabled and (f.protocol, f.port) == ("udp", port):  # it would take WireGuard's packets first
                self.bad(f"port_forwards[{i}].port", "used-by-wireguard")
        six = local is not None and any(n.ipv6_subnet is not None for n in networks.values())
        prefix = ipaddress.IPv6Network((int(local.network_address) + (octet << 64), 64)) if six else None
        return Vpn(port, subnet, prefix, can_reach=tuple(dict.fromkeys(map(str, reach))), devices=devices, **given)

    def vpn_devices(self, w, names):
        found, seen = [], set(names)  # a name leads to one device
        for i, item in enumerate(self.get(w, "wireguard", "devices", list)):
            where = f"wireguard.devices[{i}]"
            d = self.section(item, where, {"name", "public_key", "host", "everything"})
            name = self.text(d, where, "name", NAME)
            key = self.text(d, where, "public_key", WIREGUARD_KEY)
            host = self.number(d, where, "host", GATEWAY_HOST + 1, 254)
            everything = self.get(d, where, "everything", bool)
            if name in ROUTER_NAMES:
                self.bad(f"{where}.name", "router-name")
            for part, value in (("name", name), ("public_key", key), ("host", host)):
                if value is not None and value in seen:
                    self.bad(f"{where}.{part}", "repeated")
                seen.add(value)
            found.append(VpnDevice(name, key, host, everything))
        return tuple(found)

    def dns_provider(self, raw):
        p = self.section(raw, "dns_provider", {"service", "server", "user"})
        service = self.get(p, "dns_provider", "service", str, None)
        if service is not None and service not in providers.PROVIDERS:
            self.bad("dns_provider.service", "unknown-choice", ", ".join(providers.PROVIDERS))
            return None
        own = REQUIRED if service == "dyndns2" else None
        server, user = (self.get(p, "dns_provider", key, str, own) for key in ("server", "user"))
        if server is not None and not whole_domain(server.lower()):  # no address and no name from inside
            self.bad("dns_provider.server", "bad-hostname", server)
        if user is not None and not DNS_USER.fullmatch(user):
            self.bad("dns_provider.user", "bad-format", user[:100])
        if service != "dyndns2":
            for key in {"server", "user"} & set(p):
                self.bad(f"dns_provider.{key}", "only-for-dyndns2")
        return DnsProvider(service, server and server.lower(), user) if service else None

    def public_name(self, raw, provider, connections):
        p = self.section(raw, "public_name", {"name", "update", "ipv6"})
        update, ipv6 = (self.get(p, "public_name", key, bool) for key in ("update", "ipv6"))
        name = self.get(p, "public_name", "name", str, REQUIRED if update else None)
        if name is not None and not whole_domain(name.lower()):
            self.bad("public_name.name", "bad-hostname", name)
        if update and not provider:
            self.bad("dns_provider.service", "missing")
        elif update and name:
            if provider.service == "duckdns" and not name.lower().endswith(providers.DuckDns.END):
                self.bad("public_name.name", "not-duckdns")
            if ipv6 and not providers.PROVIDERS[provider.service].ipv6:
                self.bad("public_name.ipv6", "not-with-dyndns2")
            if ipv6 and connections and not connections[0].ipv6:
                self.bad("public_name.ipv6", "ipv6-is-off")
        return PublicName(name and name.lower(), update, ipv6)

    def backup(self, raw):
        b = self.section(raw, "backup", {"enabled", "host", "port", "user", "folder", "host_key"})
        enabled = self.get(b, "backup", "enabled", bool)
        needed = REQUIRED if enabled else None
        host = self.get(b, "backup", "host", str, needed)
        if host is not None and not HOSTNAME.fullmatch(host) and not self.is_address(host):
            self.bad("backup.host", "bad-hostname", host)
        user, folder = self.text(b, "backup", "user", USER, needed), self.text(b, "backup", "folder", FOLDER)
        port, key = self.number(b, "backup", "port", 1, 65535), self.get(b, "backup", "host_key", str, needed)
        if key is not None:
            try:
                key = " ".join(public_keys.read(key)[:2])
            except public_keys.NotAKey as error:
                self.bad("backup.host_key", error.code)
        return Backup(host, port, user, folder, key) if enabled else None

    def firewall_log(self, raw):
        x = self.section(raw, "firewall_log", {"enabled", "internet"})
        found = FirewallLog(self.get(x, "firewall_log", "internet", bool))
        return found if self.get(x, "firewall_log", "enabled", bool) else None

    def logs(self, raw, places):
        known = {"enabled", "server", "port", "protocol", "certificate", "least", "leave_out", "framing"}
        x = self.section(raw, "logs", known)
        enabled = self.get(x, "logs", "enabled", bool)
        server = self.get(x, "logs", "server", str, REQUIRED if enabled else None)
        if server is not None and not HOSTNAME.fullmatch(server) and not self.is_address(server):
            self.bad("logs.server", "bad-hostname", server)
            server = None
        protocol = self.choice(x, "logs", "protocol", ("tls", "tcp"))
        if enabled and protocol == "tcp" and server and not self.at_home(server, places):
            self.bad("logs.server", "plain-needs-address")
        certificate = self.get(x, "logs", "certificate", str, None)
        if certificate is not None:
            # only the certificate itself: openssl puts lines of text before it
            parts = certificates.PEM.findall(certificate) if len(certificate) <= certificates.LARGEST else []
            certificate = f"{parts[0]}\n" if len(parts) == 1 else None
            try:
                logs.context(certificate or "")
                if not certificate:
                    raise ValueError
            except (ValueError, TypeError, OSError):  # an ssl.SSLError is the last one
                self.bad("logs.certificate", "not-a-certificate")
        leave_out = self.get(x, "logs", "leave_out", list)
        if len(leave_out) > MOST_LEFT_OUT:
            self.bad("logs.leave_out", "too-many", str(MOST_LEFT_OUT))
        for name in leave_out[:MOST_LEFT_OUT]:
            if not isinstance(name, str) or not PROGRAM.fullmatch(name):
                self.bad("logs.leave_out", "bad-program", name)
        found = Logs(
            server,
            self.number(x, "logs", "port", 1, 65535),
            protocol,
            certificate,
            self.choice(x, "logs", "least", logs.LEVELS),
            tuple(leave_out),
            self.choice(x, "logs", "framing", ("length", "line")),
        )
        return found if enabled else None

    def choice(self, raw, where, key, known):
        value = self.get(raw, where, key, str)
        if value not in known:
            self.bad(f"{where}.{key}", "unknown-choice", ", ".join(known))
            return None
        return value

    def at_home(self, text, places):
        """An address in one of the networks here. What goes to any other one leaves through the WAN, also to a private
        address."""
        if not self.is_address(text):
            return False
        here = [net for place in places for net in (place.subnet, place.local_ipv6) if net]
        return any(ipaddress.ip_address(text) in net for net in here)

    @staticmethod
    def is_address(text):
        try:
            return "%" not in text and bool(ipaddress.ip_address(text))
        except ValueError:
            return False

    def email(self, raw, networks):
        e = self.section(raw.get("email"), "email", {"enabled", "provider", "alerts"})
        enabled = self.get(e, "email", "enabled", bool)
        alerts = self.alerts(e.get("alerts"))
        value = self.get(e, "email", "provider", str, REQUIRED if enabled or alerts else None)
        if enabled and not any(n.email for n in networks.values()):
            self.bad("networks", "none-has-email")
        if value is None:
            return enabled, alerts, None
        host, _, port = value.partition(":")
        if not HOSTNAME.fullmatch(host) or not re.fullmatch(r"\d{1,5}", port) or not 1 <= int(port) <= 65535:
            self.bad("email.provider", "bad-format")
            return enabled, alerts, None
        return enabled, alerts, (host, int(port))

    def alerts(self, raw):
        where = "email.alerts"
        a = self.section(raw, where, {"enabled", "to", "sender", "events"})
        enabled = self.get(a, where, "enabled", bool)
        to = self.get(a, where, "to", list)
        if len(to) > MOST_ADDRESSES:
            self.bad(f"{where}.to", "too-many", str(MOST_ADDRESSES))
        for i, one in enumerate(to[:MOST_ADDRESSES]):
            if not isinstance(one, str) or not ADDRESS.fullmatch(one):
                self.bad(f"{where}.to", "bad-email", str(one)[:100])
            elif one.lower() in [t.lower() for t in to[:i] if isinstance(t, str)]:
                self.bad(f"{where}.to", "named-twice", one)
        sender = self.get(a, where, "sender", str, None)
        if sender is not None and not ADDRESS.fullmatch(sender):
            self.bad(f"{where}.sender", "bad-email", sender[:100])
        events = self.chosen(a, where, "events", {e: e for e in ALERT_EVENTS}, "unknown-choice")
        if enabled and not to:
            self.bad(f"{where}.to", "missing")
        if enabled and a.get("events") == []:
            self.bad(f"{where}.events", "choose-one")
        return Alerts(tuple(to), sender, tuple(dict.fromkeys(events))) if enabled else None


def _ipv4(value):
    return ipaddress.IPv4Network(value)


PRIVATE = tuple(ipaddress.IPv4Network(p) for p in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
