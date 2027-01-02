"""Which addresses each device uses, also those that it chose by itself.

The DHCP server knows one IPv4 address of a device. It does not know a static address, and for IPv6, devices choose
their addresses themselves and change them every day (RFC 8981). The firewall notices both: with each new connection to
the router or through it, and when a device asks whether a new IPv6 address is free (RFC 4862, section 5.4.2). It
remembers them for a short time (see `_seen` in generate/firewall.py). Here they stay for two days, as long as an
address is valid by default (RFC 8981, section 3.8), because whoever asks who had an address often asks later.

This is for finding out, not for permission: a device can claim any address of its network, and any MAC address. So
what is noted in one network takes no room from another one, and changes no address that is known there. Only where a
device without a lease is now follows the newest claim in any network.

The file in memory counts, and the disk gets a copy now and then:
{MAC address: {network: {address: when it was last seen, in seconds}}}
"""

import contextlib
import fcntl
import ipaddress
import json

from routemox import settings
from routemox.generate.firewall import SEEN_SECONDS, seen_sets
from routemox.health import NFT_SECONDS
from routemox.machine import read_json, write
from routemox.settings import GATEWAY_HOST, ROUTER_HOSTS

NAME = "seen.json"
KEEP_SECONDS = 2 * 86400
SAVE_SECONDS = 600
MOST = 500  # devices in one network
# of one device in one network. RFC 8981 has up to 8 in two prefixes, and a new one a day in each
MOST_ADDRESSES = 20
_OWN = {GATEWAY_HOST, *ROUTER_HOSTS.values()}  # the last part of the routers' own addresses, in whatever block


def remembered(site, prefixes, run, now):
    """What the firewall has noticed: [(MAC address, network, address, when)]. prefixes: {network: the blocks that the
    provider gave it}"""
    found = []
    for n in site.networks.values():
        blocks = [ipaddress.ip_network(p) for p in prefixes.get(n.name, ())]
        for name in seen_sets(n).values():
            done = run("nft", "--json", "list", "set", "inet", "routemox", name, seconds=NFT_SECONDS)
            with contextlib.suppress(ValueError, KeyError, TypeError):  # not loaded yet
                parts = json.loads(done.stdout)["nftables"] if done.returncode == 0 else []
                for e in (e["elem"] for part in parts for e in part.get("set", {}).get("elem", ())):
                    mac, address = e["val"]["concat"]
                    if belongs(n, blocks, ipaddress.ip_address(address)):
                        found.append((mac, n.name, address, now - (SEEN_SECONDS - e["expires"])))
    return found


def belongs(n, blocks, address):
    """Is this an address of a device in this network, and not one of the routers'?"""
    if address.version == 4:  # noqa: PLR2004
        return address in n.subnet and address not in (n.gateway, *map(n.router, ROUTER_HOSTS))
    return any(address in block for block in (n.local_ipv6, *blocks) if block) and int(address) % 2**64 not in _OWN


def merge(*lists):
    """The latest time for each address. What is not in its right form does not count."""
    found = {}
    for one in lists:
        for mac, networks in one.items() if isinstance(one, dict) else ():
            if not isinstance(mac, str) or not settings.MAC.fullmatch(mac) or not isinstance(networks, dict):
                continue
            for name, addresses in networks.items():
                for address, at in addresses.items() if isinstance(addresses, dict) else ():
                    if is_address(address) and type(at) in (int, float) and abs(at) < 1e11:  # noqa: PLR2004
                        known = found.setdefault(mac, {}).setdefault(name, {})
                        known[address] = max(at, known.get(address, at))
    return found


def is_address(text):
    try:
        return str(ipaddress.ip_address(text)) == text
    except ValueError:
        return False


def current(devices, now):
    """Without what is too old, and without more than there is room for in each network. Nothing was seen later than
    now, should the clock have been ahead."""
    rows = {}
    for mac, networks in devices.items():
        for name, addresses in networks.items():
            fresh = {a: min(at, now) for a, at in addresses.items() if now - at < KEEP_SECONDS}
            newest = sorted(fresh, key=fresh.get, reverse=True)[:MOST_ADDRESSES]
            if newest:
                rows.setdefault(name, []).append((fresh[newest[0]], mac, {a: fresh[a] for a in newest}))
    found = {}
    for name, there in rows.items():
        for _, mac, addresses in sorted(there, key=lambda one: one[0], reverse=True)[:MOST]:
            found.setdefault(mac, {})[name] = addresses
    return found


def shift(devices, by):
    """The routers' clocks may differ. So they tell each other how long ago something was, not when."""
    return {
        mac: {name: {a: round(by - at) for a, at in addresses.items()} for name, addresses in networks.items()}
        for mac, networks in merge(devices).items()
    }


# ---- about one device. networks: its part of the list, or None


def latest(networks, version=None):
    """(when, network, address) of what it used last, or None"""
    every = ((at, name, a) for name, found in (networks or {}).items() for a, at in found.items())
    return max((one for one in every if version is None or (":" in one[2]) == (version == 6)), default=None)  # noqa: PLR2004


def ipv6(networks):
    """[{"address", "network", "last_seen"}], the newest first"""
    every = [(at, a, name) for name, found in (networks or {}).items() for a, at in found.items() if ":" in a]
    return [{"address": a, "network": name, "last_seen": int(at)} for at, a, name in sorted(every, reverse=True)]


def here(site, networks, now, renewed=None):
    """Where a device without a valid lease is now: {"network", "address", "seen"}, or None. It counts as here for as
    long after its last connection as a lease in that network lasts.

    renewed: when it last asked for an address. What it used until that lease ended says nothing: a phone that left
    would otherwise stay here for twice as long."""
    last = latest(networks)
    n = last and site.networks.get(last[1])
    if not n or now - last[0] >= n.lease_minutes * 60 or last[0] <= (renewed or 0) + n.lease_minutes * 60:
        return None
    four = latest({n.name: networks[n.name]}, 4)
    return {"network": n.name, "address": four and four[2], "seen": int(last[0])}


class Seen:
    """The list of one router"""

    def __init__(self, kept, running):
        self.kept, self.running = kept, running

    def read(self):
        """In memory after the first look, and until then what the disk has from before the start"""
        file = self.running / NAME
        return merge(read_json(file if file.exists() else self.kept / NAME, {}))

    def add(self, found, now):
        """Returns the whole list."""
        self.running.mkdir(parents=True, exist_ok=True)
        with (self.running / "seen.lock").open("w") as lock:  # the other router's list comes in through another program
            fcntl.flock(lock, fcntl.LOCK_EX)
            devices = current(merge(self.read(), found), now)
            data = json.dumps(devices).encode()
            write(self.running / NAME, data)
            file = self.kept / NAME
            if not file.exists() or not 0 <= now - file.stat().st_mtime < SAVE_SECONDS:
                with contextlib.suppress(OSError):  # a full disk: the list in memory goes on
                    write(file, data)
        return devices

    def look(self, site, prefixes, run, now):
        found = {}
        for mac, network, address, at in remembered(site, prefixes, run, now):
            found.setdefault(mac, {}).setdefault(network, {})[address] = at
        return self.add(found, now)

    def hear(self, theirs, now):
        """The other router's list. Returns this one's, with what is new in it."""
        return shift(self.add(shift(theirs, now), now), now)

    def tell(self, partner, now):
        """Give the other router this list and take over its own. Returns whether it answered."""
        try:
            self.hear(partner("seen", {"devices": shift(self.read(), now)})["devices"], now)
        except (OSError, KeyError, TypeError):
            return False
        return True
