"""The questions. Each has a suggested answer, taken from what was found on the host; Enter accepts it."""

import ipaddress
import re
import secrets

from routemox import settings
from routemox.installer import around
from routemox.installer.plan import CARDS, SETUPS, Answers, Place, Plug, addresses_of_guests, ours, plug

LINK_VLAN = 3999
LINK = ipaddress.IPv4Network(settings.DEFAULTS["sync_addresses"])
USUAL_NETWORK = "192.168.1.0/24"

INTRODUCTION = """
How should the routers be set up?
  1  One router. No failover. You can add a second later.
  2  Two routers on this host, no switch needed. Covers updates and a crashed router, not this host failing.
  3  Two hosts, with a small switch between them and the modem. Also covers a host failing.
  4  Two hosts, with the modem on its own VLAN of a managed switch. The same cover, with one network port per host.
"""

ASKED = {  # the network cards of a router, as the questions call them
    "wan": "WAN (modem)",
    "lan": "Internal networks (LAN)",
    "downloads": "Temporary connection for downloads, with DHCP",
    "sync": "Sync link between the routers",
}


class Questions:
    def __init__(self, hosts, read=input, say=print, who_has=None):
        self.hosts, self.read, self.say = hosts, read, say
        self.who_has = who_has or around.who_has

    def ask(self, question, default=None, convert=str):
        """Ask until the answer can be used. `convert` raises ValueError for one that cannot."""
        while True:
            shown = f" [{default}]" if default is not None else ""
            answer = self.read(f"{question}{shown}: ").strip() or ("" if default is None else str(default))
            try:
                return convert(answer)
            except ValueError as error:
                self.say(f"  Please try again. {error}")

    def one_of(self, question, choices, default=None):
        def convert(answer):
            if answer not in choices:
                raise ValueError(f"One of: {', '.join(choices)}")
            return answer

        return self.ask(question, default if default in choices else next(iter(choices), None), convert)

    def yes(self, question):
        return self.read(f"{question} [y/N]: ").strip().lower() in ("y", "yes")

    def plug(self, card, host, default, vlan=None, ask_vlan=True):
        question = ASKED[card]
        bridges = self.hosts.facts[host]["bridges"]
        bridge = self.one_of(f"{question}: bridge on {host}", list(bridges), default)
        if not ask_vlan or not bridges[bridge]["vlan_aware"]:
            return Plug(bridge)
        if card == "wan" and bridges[bridge]["addresses"]:
            self.say("  Your network uses this bridge too, so the modem needs a VLAN of its own, on a managed switch.")
        return Plug(bridge, self.ask(f"{question}: VLAN ID, or - for none", vlan or "-", vlan_number))

    # ---- a new installation

    def new(self):
        self.say(INTRODUCTION)
        setup = int(self.one_of("Setup", [str(s) for s in SETUPS], "1"))
        routers, count, modem_vlan = SETUPS[setup]
        hosts = [self.hosts.here]
        if routers == 2:
            hosts.append(self.second_host(self.hosts.here) if count == 2 else self.hosts.here)
        network, vlan, pool, addresses = self.first_network(settings.ROUTERS[:routers])
        places = []
        for router, host in zip(settings.ROUTERS, hosts, strict=False):
            places.append(self.place(router, host, modem_vlan, routers == 2, places, count == 1))
        mac = self.ask("\nWAN MAC address (your existing router's, or this new one)", new_mac(), mac_address)
        address = self.fixed_address(network)
        site = first_settings(routers, {"mac": mac, **address}, network, vlan, pool, reserved(places), addresses)
        return Answers(setup, tuple(places), site)

    def fixed_address(self, network):
        """What to put into the connection, or nothing when the provider gives the address by itself."""
        self.say("\nMost providers assign the public IP by DHCP. Some assign you a static one.")
        address = self.ask(
            "Static public IP with prefix length, like 203.0.113.5/29, or - for DHCP", "-", lambda t: fixed(t, network)
        )
        if address is None:
            return {}
        return {
            "address": address,
            "gateway": self.ask("Its gateway", None, lambda text: gateway_for(address, text, network)),
        }

    def second_host(self, first):
        others = [n for n in self.hosts.facts[self.hosts.here]["cluster"] if n != first]
        shown = f" ({', '.join(others)}, or an address)" if others else " (its address)"

        def another(answer):
            name = self.hosts.add(answer)
            if name == first:
                raise ValueError("That is the first host.")
            return name

        return self.ask(f"Second host{shown}", None, another)

    def free(self, text, network, pool, letters):
        """`routers_for`, and no device may have one of them now: a phone, for example, that got it from the existing
        router. A Proxmox host that has one is told about later."""
        chosen = routers_for(text, network, pool)
        needed = dict(zip(settings.ROUTERS, chosen or map(str, settings.routers_in(network)), strict=True))
        there = self.who_has(self.hosts.facts[self.hosts.here]["way_out"], list(needed.values()))
        guests = addresses_of_guests(self.hosts.facts)  # one of them may be the existing router, which will be off
        there = {a: mac for a, mac in there.items() if a not in guests}
        for address in (needed[x] for x in settings.ROUTERS if x not in letters and needed[x] in there):
            self.say(
                f"  A device has {address} now (MAC address {there.pop(address)}). That does no harm with one router. "
                "A second one that you add later needs this address or another free one."
            )
        if taken := there:
            listed = ", ".join(f"{a} (MAC address {mac})" for a, mac in taken.items())
            raise ValueError(
                f"A device has this address now: {listed}. Choose another one, or turn that device off for now: it "
                "can get another address later."
            )
        return chosen

    def first_network(self, letters):
        self.say("\nYour first internal network. The gateway is .1.")
        now = self.hosts.facts[self.hosts.here]["way_out"] or {}
        try:
            suggested = str(inside_network(now["network"]))
            self.say("Best is the network your Proxmox hosts are in now, so that nothing has to get a new address.")
        except ValueError:  # too large or too small, or not a private one
            suggested = USUAL_NETWORK
            self.say(f"Routemox cannot use this host's network, {now['network']}. Choose another one.")
            self.say("The host then needs a new address in it.")
        except (KeyError, TypeError):
            suggested = USUAL_NETWORK
            self.say("The network this host is in was not found. Enter it if you know it.")
        network = self.ask("Addresses, /24 to /16", suggested, inside_network)
        here = now.get("vlan") if str(network) == now.get("network") else None
        vlan = self.ask("Its VLAN ID, or - for untagged", here or "-", vlan_number)
        choices = {}
        for name in settings.POOLS:
            first, last = settings.pool_places(name, network.num_addresses)
            if first <= last and (first, last) not in choices.values():
                choices[name] = first, last
        self.say("The DHCP range. The rest stays free for static addresses.")
        for name, (first, last) in choices.items():
            self.say(f"  {name:<9} {network[first]} to {network[last]}")
        pool = self.one_of("Range", list(choices), "standard")
        usual = " and ".join(map(str, settings.routers_in(network)))
        self.say("Each router also has an address of its own, which no device may have. With a single router, the")
        self.say("second address stays free for a router that you may add later.")
        question = "Addresses of router a and router b"
        return network, vlan, pool, self.ask(question, usual, lambda text: self.free(text, network, pool, letters))

    def place(self, router, host, modem_vlan, pair, earlier, one_host=False):
        f = self.hosts.facts[host]
        self.say(f"\nRouter {router}, on {host}")
        used = {g["id"] for x in self.hosts.facts.values() for g in x["guests"]} | {p.container for p in earlier}
        free = max((p.container + 1 for p in earlier), default=100)
        while free in used:
            free += 1
        container = self.ask("Container number", free, int)
        roomiest = max(f["storages"], key=lambda s: f["storages"][s]["free_gb"], default=None)
        storage = self.one_of("Storage", list(f["storages"]), roomiest)
        # the bridge with the host's own address is normally the inside one; one without any, the internet's
        likely_inside = next((b for b, x in f["bridges"].items() if x["addresses"] and x["ports"]), None)
        likely_internet = next((b for b, x in f["bridges"].items() if not x["addresses"] and x["ports"]), None)
        same = next((p for p in earlier if p.host == host), None)
        if same:  # on the same host, the second router connects where the first one does
            likely_inside, likely_internet = same.inside.bridge, same.wan.bridge
        elif modem_vlan:
            likely_internet = likely_inside
        modem = next((p.wan.vlan for p in earlier if p.wan.vlan), None)  # both routers use the same modem
        wan = self.plug("wan", host, likely_internet, modem)
        inside = self.plug("lan", host, likely_inside, ask_vlan=False)
        downloads = self.plug("downloads", host, inside.bridge, (f["way_out"] or {}).get("vlan"))
        usual = next((p.sync for p in earlier if p.sync), None)  # both ends of the link should be alike
        if not usual or usual.bridge not in f["bridges"]:
            spare = self.spare(host, wan.bridge, inside.bridge) if one_host else None
            usual = Plug(spare) if spare else Plug(inside.bridge, usual.vlan if usual and usual.vlan else LINK_VLAN)
        sync = self.sync(host, usual, wan, inside) if pair else None
        return Place(router, host, container, storage, wan, inside, downloads, sync)

    def spare(self, host, *taken):
        """A bridge that leads nowhere: the best sync link between two routers on one host. taken: bridges"""
        f = self.hosts.facts[host]
        used = {plug(card).bridge for g in f["guests"] if g["node"] == f["node"] for card in g["cards"].values()}
        nowhere = (b for b, x in f["bridges"].items() if not x["ports"] and not x["addresses"])
        return next((b for b in nowhere if b not in used and b not in taken), None)

    def sync(self, host, usual, wan, inside):
        """Asked again at once if it is not apart from the other two, and not only after all the other questions.
        Who gives the same answer again may have no other one yet; the last check then says what to do."""
        before = None
        while True:
            link = self.plug("sync", host, usual.bridge, usual.vlan)
            apart = (
                link != wan and (link.bridge != inside.bridge or link.vlan) and (link.bridge != wan.bridge or wan.vlan)
            )
            if apart or link == before:
                return link
            before = link
            self.say(
                "  The sync link must be apart from the WAN and the LAN: on another bridge, or with a VLAN ID of its"
            )
            self.say(
                "  own on a VLAN-aware one. For two routers on one host, best is a bridge without a port: make it in"
            )
            self.say("  Proxmox under Network, and start ./install again.")

    # ---- adding the second router, or making one of the two again

    def second(self, host, guest, site, there="a"):
        """One router is there. Everything the two share comes from it. there: which one it is"""
        new = settings.other(there)
        self.say(f"\nRouter {there} is container {guest['id']} on {host}. This adds router {new}.")
        setup = int(self.one_of("Setup: 2 (the same host), 3 or 4 (a second host, as above)", ["2", "3", "4"], "2"))
        _, count, modem_vlan = SETUPS[setup]
        wan, inside = (plug(guest["cards"][CARDS[name]]) for name in ("wan", "inside"))
        before = guest["cards"].get(CARDS["sync"])  # it was one of a pair already
        spare = self.spare(host, wan.bridge, inside.bridge) if count == 1 else None
        usual = plug(before) if before else Plug(spare) if spare else Plug(inside.bridge, LINK_VLAN)
        link = self.sync(host, usual, wan, inside)
        first = Place(there, host, guest["id"], "", wan, inside, downloads=inside, sync=link)
        second = self.place(new, self.second_host(host) if count == 2 else host, modem_vlan, True, [first], count == 1)
        places = tuple(sorted((first, second), key=lambda p: p.router))
        kept = sorted({*site.get("reserved_vlans", []), *reserved(places)})
        return Answers(setup, places, {**site, "routers": 2, "reserved_vlans": kept}, (there,))


def reserved(places):
    """VLANs that inside networks may not use later: the modem's, and the link between the routers."""
    return sorted({p.vlan for place in places for p in (place.wan, place.sync) if p and p.vlan})


def vlan_number(text):
    if text == "-":
        return None
    if not text.isdigit() or not 1 <= int(text) <= 4094:
        raise ValueError("1 to 4094, or -")
    return int(text)


def inside_network(text):
    if text is None:
        raise TypeError
    network = ipaddress.IPv4Network(text)  # refuses a third number that does not fit the size
    if not settings.LARGEST_NETWORK <= network.prefixlen <= settings.SMALLEST_NETWORK:
        raise ValueError("The size must be /16 to /24.")
    if not any(network.subnet_of(p) for p in settings.PRIVATE):
        raise ValueError("Only private addresses can be used: 10.x.x.x, 172.16.x.x to 172.31.x.x, or 192.168.x.x.")
    if network.supernet(new_prefix=16).overlaps(LINK):
        raise ValueError(f"Not in {LINK.supernet(new_prefix=16)}: the sync link is there.")
    return network


def routers_for(text, network, pool):
    """The addresses of the two routers in the first network, or None for the usual ones."""
    given = [word for word in re.split(r"[\s,]+", text) if word and word != "and"]
    if given == [str(a) for a in settings.routers_in(network)]:
        return None
    try:
        settings.check(first_settings(1, {"mac": new_mac()}, network, None, pool, [], given))
    except settings.SettingsError:
        first, last = settings.pool_places(pool, network.num_addresses)
        raise ValueError(
            f"Two different addresses in {network}, like {settings.routers_in(network)[0]} and "
            f"{settings.routers_in(network)[1]}. Not the gateway, and not in the DHCP range, which is {network[first]} "
            f"to {network[last]}."
        ) from None
    return given


def mac_address(text):
    if not settings.MAC.fullmatch(text.lower()) or int(text[:2], 16) & 1:
        raise ValueError("Like 02:12:34:56:78:9a")
    return text.lower()


def fixed(text, network):
    """The checks are those of the settings file, so the installer refuses the same. network: the first inside one"""
    if text == "-":
        return None
    problems = [p for p in connection_problems({"address": text}, network) if p.where.endswith(".address")]
    clash = {p.detail for p in problems if p.code == "overlap"}
    if "sync_addresses" in clash:
        raise ValueError(f"The network of that address includes {LINK}, which is the sync link.")
    if clash:
        inside = network.supernet(new_prefix=16)
        raise ValueError(
            f"Routemox keeps {inside} for your internal networks, and this address is in there. If it is right, press "
            "Ctrl+C, start again, and choose a first network elsewhere, like 10.10.10.0/24."
        )
    if problems:
        raise ValueError("An address you can use and the size of its network, like 203.0.113.5/29.")
    return text


def gateway_for(address, text, network):
    found = connection_problems({"address": address, "gateway": text}, network)
    if any(p.where.endswith(".gateway") for p in found):
        raise ValueError(f"Another address in the network of {address}.")
    return text


def connection_problems(connection, network):
    site = first_settings(1, {"mac": new_mac(), **connection}, network, None, "standard", [])
    try:
        settings.check(site)
    except settings.SettingsError as error:
        return error.problems
    return ()


def new_mac():
    # 02: made up locally, for one device
    return ":".join(["02", *(f"{b:02x}" for b in secrets.token_bytes(5))])


def first_settings(routers, connection, network, vlan, pool, reserved_vlans, addresses=None):
    octets = network.network_address.packed
    # 40 random bits, so no two sites are the same (RFC 4193, section 3.2)
    local = ipaddress.IPv6Network(((0xFD << 120) | (secrets.randbits(40) << 80), 48))
    home = {"vlan": vlan or settings.UNTAGGED, "third_octet": octets[2], "size": network.prefixlen, "dhcp_pool": pool}
    if addresses:
        home["router_addresses"] = addresses
    return {
        "routers": routers,
        "connections": {"main": connection},
        "inside_addresses": f"{octets[0]}.{octets[1]}.0.0/16",
        "ipv6_local_prefix": str(local),
        **({"reserved_vlans": reserved_vlans} if reserved_vlans else {}),
        "networks": {"home": {**home, "ipv6_subnet": 0, "web_page": True}},
    }


def existing(facts):
    """Routemox containers anywhere in the cluster this host belongs to."""
    return [g for g in facts["guests"] if ours(g)]
