"""The devices in the network of this Proxmox host, while the existing router still works: which of them has an
address that the new routers need, and which should keep theirs.

It only asks who has an address (ARP), without an address of its own, so no device learns anything wrong from it.
"""

import ipaddress
import os
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace

from routemox import apart, settings
from routemox.installer.plan import Problem

AT_ONCE = 64  # questions, so that they and the answers fit into the kernel's buffers
SECONDS = 0.6  # for the answers to these
LARGEST = 22  # the size of the largest network that is searched: 1022 addresses

ANY_MAC = re.compile(
    r"(?<![\w:.-])(?:(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4})(?![\w:-])", re.I
)
ANY_IPV4 = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])")


@dataclass(frozen=True)
class Device:
    name: str
    mac: str
    address: str | None  # None: only its name stays
    line: int = 0


def who_has(way_out, addresses, ask=apart.ask):
    """{address: MAC address} of the devices that answer. way_out: see facts.py. Nobody can be asked outside the network
    of this host."""
    if not way_out or not way_out.get("network") or not way_out.get("card"):
        return {}
    here = ipaddress.ip_network(way_out["network"])
    wanted, found = [str(a) for a in addresses if ipaddress.ip_address(str(a)) in here], {}
    for i in range(0, len(wanted), AT_ONCE):
        found |= ask({way_out["card"]: wanted[i : i + AT_ONCE]}, SECONDS)
    return found


def can_search(way_out):
    """Is this host in a network that is small enough?"""
    return bool(way_out and way_out.get("network")) and ipaddress.ip_network(way_out["network"]).prefixlen >= LARGEST


def in_use(way_out, ask=apart.ask):
    """{address: MAC address} of every device in the network of this host, and of the host itself. Nothing for a network
    that is too large to search."""
    if not can_search(way_out):
        return {}
    found = who_has(way_out, ipaddress.ip_network(way_out["network"]).hosts(), ask)
    if way_out.get("mac"):  # nobody answers his own question
        found |= dict.fromkeys(way_out["own"], way_out["mac"])
    return found


# ---- the list of devices


def name_of(address):
    """What the existing router's DNS server calls this address, or nothing."""
    try:
        return socket.gethostbyaddr(address)[0].split(".")[0]
    except OSError:
        return ""


def changes_its_mac(mac):
    """Phones and laptops make up a MAC address for each Wi-Fi network. Those have this bit (IEEE 802, "locally
    administered")."""
    return bool(int(mac[:2], 16) & 2)


def listing(way_out, guests=(), ask=apart.ask, name_of=name_of):
    """The devices that answer now, and this host itself, as lines that `read` understands. guests: MAC addresses of
    containers and virtual machines. Older Proxmox versions made them up in the same way as phones do, but they stay."""
    network = ipaddress.ip_network(way_out["network"])
    found = in_use(way_out, ask)
    found.pop(way_out["gateway"], None)  # the existing router
    os.environ["RES_OPTIONS"] = "timeout:1 attempts:1"  # many routers do not know any names (resolv.conf(5))
    order = sorted(found, key=ipaddress.ip_address)
    with ThreadPoolExecutor(AT_ONCE) as pool:
        names = list(pool.map(name_of, order))
    # A device can have several addresses: its own, and one that is set on it, such as the shared one of access points.
    # That is often near the gateway, where the routers will be. So another one is suggested if there is one
    several, needed = {}, {str(a) for a in list(network.hosts())[:3]}
    for a in sorted(order, key=lambda a: a in needed):
        several.setdefault(found[a], []).append(a)
    first = {mac: all[0] for mac, all in several.items()}

    def counts(a):
        return first[found[a]] == a and (found[a] in guests or not changes_its_mac(found[a]))

    lines = []
    for a, name in zip(order, names, strict=True):
        if first[found[a]] == a and len(several[found[a]]) > 1:
            them = ", ".join(several[found[a]])
            lines.append(f"# The next device has several addresses: {them}. Keep the one that it got by DHCP.")
        lines.append(f"{'' if counts(a) else '# '}{clean(name) or '-':<{settings.LONGEST_NAME}} {found[a]}  {a}")
    return [
        "# Devices that should keep their address: servers, printers, cameras, and what a port forward leads to.",
        "# Remove the lines of all others: they get an address by themselves.",
        "# A line is a name, a MAC address and an IPv4 address. A line that starts with # does not count. That is so",
        "# below where a device seems to make up its MAC address, as phones do, and for a second address of a device.",
        *lines,
    ]


def clean(name):
    """The same as a name that Routemox accepts, or nothing."""
    name = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    if name and not name[0].isalpha():
        name = f"device-{name}"
    return name[: settings.LONGEST_NAME].rstrip("-")


def mac_in(text):
    digits = re.sub(r"[^0-9a-f]", "", text.lower())
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def text_of(data):
    """The text of a file, however an export or an editor saved it. Raises ValueError for anything else."""
    return data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")


def words(line):
    """What else a line says, a name perhaps. Only a line that separates its parts by something other than single spaces
    can have a name with a space in it."""
    rest = ANY_IPV4.sub(",", ANY_MAC.sub(",", line))
    parts = re.split(r'[,;\t"]+|\s{2,}' if re.search(r'[,;\t"]|\s{2,}', line) else r"[,\s]+", rest)
    return [w for w in parts if re.search("[a-z]", w, re.I) and not re.fullmatch(r"[0-9a-f]*:[0-9a-f:]+", w, re.I)]


def read(text):
    """(devices, [Problem]). Also understands what many routers export or show: the MAC address and the IPv4 address in
    any place, and the first other word that has a letter as the name."""
    devices, found, used, seen = [], [], set(settings.ROUTER_NAMES), set()
    for number, line in enumerate(text.splitlines(), 1):
        line, where = line.strip(), f"line {number}"
        if not line or line.startswith("#"):
            continue
        mac, address = ANY_MAC.search(line), ANY_IPV4.search(line)
        if not mac:
            found.append(Problem(where, "no-mac", stops=False))
            continue
        mac, address = mac_in(mac[0]), address and address[0]
        if int(mac[:2], 16) & 1 or not int(mac.replace(":", ""), 16):
            found.append(Problem(where, "bad-mac", mac))
        for one in filter(None, (mac, address)):
            if one in seen:
                found.append(Problem(where, "twice", one))
            seen.add(one)
        name = plain = clean(next(iter(words(line)), "")) or f"device-{mac.replace(':', '')[6:]}"
        more = 2
        while name in used:
            name = f"{plain[: settings.LONGEST_NAME - 4].rstrip('-')}-{more}"
            more += 1
        used.add(name)
        devices.append(Device(name, mac, address, number))
    return devices, found


def reserve(site, devices):
    """(the settings with a reservation for each device, [Problem]). A device whose address cannot be used here keeps
    only its name. site: those of a new installation, with one network"""
    (home,) = site["networks"]

    def to(device):
        way = {"address": device.address} if device.address else {"network": home}
        return {"name": device.name, "mac": device.mac, **way}

    found, new = [], []
    for d in devices:
        try:
            settings.check({**site, "reservations": [to(d)]})
        except settings.SettingsError as error:
            mine = [p for p in error.problems if p.where.startswith("reservations[")]
            found += [Problem(f"line {d.line}", p.code, p.detail or d.address, stops=False) for p in mine[:1]]
            d = replace(d, address=None) if mine else d
        new.append(to(d))
    return {**site, "reservations": new}, found


# ---- addresses that the routers need


def in_the_way(way_out, addresses, ask=apart.ask):
    """Devices with an address that a router needs: [Problem]. addresses: {address: whose it will be}"""
    found = who_has(way_out, addresses, ask)
    return [
        Problem(whose, "device-has-address", f"{a}, MAC address {found[a]}")
        for a, whose in addresses.items()
        if a in found
    ]
