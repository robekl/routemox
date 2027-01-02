"""Look at a Proxmox host and print what the install script needs to know, as JSON. It changes nothing.

This file is also sent to the second host over SSH and run there, so it uses only Python's standard library and
imports nothing from Routemox.
"""

import ipaddress
import json
import os
import platform
import re
import subprocess
from pathlib import Path
from urllib.parse import unquote

MODULES = ("macvlan", "sch_cake", "ifb", "act_mirred")
# A router works without them, but not that function: WireGuard, the firewall log
OPTIONAL_MODULES = ("wireguard", "nfnetlink_log")
NET = Path("/sys/class/net")
PVE = Path("/etc/pve")
GUEST_CARD = re.compile(
    r"(veth|tap|fwln)\d+[io]\d+|fwpr\d+p\d+"
)  # Proxmox's names for the host's end of a guest's card
GUEST_BRIDGE = re.compile(r"fwbr\d+i\d+")  # one for each card of a guest that the Proxmox firewall filters
TEMPLATE = re.compile(r"\bdebian-13-standard_\S+_amd64\.tar\.\w+")


def output(*command):
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    return done.stdout if done.returncode == 0 else ""


def as_json(*command):
    try:
        return json.loads(output(*command, "--output-format", "json"))
    except ValueError:
        return []


# What stands between a host and Debian's servers, in one word. Proxmox gives its own DNS server to a new container.
ONLINE = """
import socket
try: found = socket.getaddrinfo("deb.debian.org", 80, type=socket.SOCK_STREAM)
except OSError: raise SystemExit(print("no-dns"))
print("named", flush=True)
for kind, _, _, _, where in {one[0]: one for one in reversed(found)}.values():
    try: socket.create_connection(where[:2], 4).close()
    except OSError: continue
    raise SystemExit(print("yes"))
print("no-debian")
"""
ONLINE_SECONDS = 20


def first_line(path, default=""):
    try:
        return path.read_text().strip()
    except OSError:  # reading the carrier of a card that is off is an error
        return default


def by_itself(address):
    """The kernel made this IPv6 address from a router's announcement; nobody set it."""
    return address.get("family") == "inet6" and (address.get("dynamic") or address.get("protocol") == "kernel_ra")


def addresses(cards):
    """{card: its addresses}, without those that make themselves. cards: `ip -j address show`"""
    return {
        card["ifname"]: [a["local"] for a in card.get("addr_info", []) if a.get("scope") != "link" and not by_itself(a)]
        for card in cards
    }


def way_out(routes, cards, vlans):
    """How this host reaches the internet: {"gateway", "network" it is in, "vlan" or None, its "card" with the "mac"
    address and the "own" addresses there}. None without a gateway.
    routes: `ip -j -4 route show default`; vlans: see vlan_cards"""
    hops = [hop for r in routes for hop in r.get("nexthops", [r]) if "gateway" in hop]
    if not hops:
        return None
    gateway, dev = hops[0]["gateway"], hops[0].get("dev")
    own = [a for card in cards if card["ifname"] == dev for a in card.get("addr_info", []) if a.get("family") == "inet"]
    networks = [ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}", strict=False) for a in own]
    network = next((str(n) for n in networks if ipaddress.ip_address(gateway) in n), None)
    vlan = next((int(at.rsplit(".", 1)[1]) for at, name in vlans.items() if name == dev), None)
    mac = next((card.get("address") for card in cards if card["ifname"] == dev), None)
    mine = [a["local"] for a in own if network and ipaddress.ip_address(a["local"]) in ipaddress.ip_network(network)]
    return {"gateway": gateway, "network": network, "vlan": vlan, "card": dev, "mac": mac, "own": mine}


def vlan_cards(text):
    """{"vmbr0.900": the host's own card for that VLAN}, whatever its name is. text: /proc/net/vlan/config"""
    rows = [[part.strip() for part in line.split("|")] for line in text.splitlines()]
    return {f"{row[2]}.{row[1]}": row[0] for row in rows if len(row) == 3 and row[1].isdigit()}


def bridges(own):
    result = {}
    for folder in sorted(NET.iterdir()):
        if (folder / "bridge").is_dir() and not GUEST_BRIDGE.fullmatch(folder.name):
            ports = [p.name for p in (folder / "brif").iterdir() if not GUEST_CARD.fullmatch(p.name)]
            result[folder.name] = {
                "vlan_aware": first_line(folder / "bridge" / "vlan_filtering") == "1",
                "ports": {p: first_line(NET / p / "carrier") == "1" for p in sorted(ports)},
                "addresses": own.get(folder.name, []),
            }
    return result


def free_cards(own, folder=NET):
    """Network ports that nothing uses yet: in no bridge, without an address, and no Wi-Fi."""
    return [
        card.name
        for card in sorted(folder.iterdir())
        if (card / "device").exists()
        and not any((card / part).exists() for part in ("master", "wireless", "phy80211"))
        and not any(card.glob("upper_*"))  # a VLAN card on top of it, for example
        and not own.get(card.name)
    ]


def guest(text):
    """The live part of a container's or VM's configuration; snapshots follow it in sections of their own."""
    values, notes = {}, []
    for line in text.splitlines():
        if line.startswith("["):
            break
        if line.startswith("#"):  # Proxmox keeps the notes here, percent-encoded
            notes.append(unquote(line[1:]))
        key, found, value = line.partition(":")
        if found and not line.startswith("#"):
            values[key.strip()] = value.strip()
    return {
        "name": values.get("hostname") or values.get("name", ""),
        "tags": [t for t in re.split(r"[;, ]", values.get("tags", "")) if t],
        "cards": {k: v for k, v in values.items() if re.fullmatch(r"net\d+", k)},
        "startup": values.get("startup", ""),
        "notes": "\n".join(notes).strip(),
    }


def guests():
    result = []
    for path in sorted(PVE.glob("nodes/*/lxc/*.conf")) + sorted(PVE.glob("nodes/*/qemu-server/*.conf")):
        try:
            text = path.read_text()
        except OSError:
            continue
        kind = "container" if path.parent.name == "lxc" else "vm"
        result.append({"id": int(path.stem), "kind": kind, "node": path.parts[4], **guest(text)})
    return result


def templates():
    """Debian 13 templates already here, and the ones Proxmox can download."""
    here, places = [], []
    for s in as_json("pvesh", "get", f"/nodes/{platform.node()}/storage", "--content", "vztmpl"):
        if s.get("active"):
            places.append(s["storage"])
            here += [f"{s['storage']}:vztmpl/{t}" for t in TEMPLATE.findall(output("pveam", "list", s["storage"]))]
    offered = TEMPLATE.findall(output("pveam", "available", "--section", "system"))
    return {"here": here, "offered": offered, "places": places}


def cluster():
    try:
        return {name: n["ip"] for name, n in json.loads((PVE / ".members").read_text())["nodelist"].items()}
    except (OSError, ValueError, KeyError):
        return {}


def quorum():
    """Does the cluster of this host have a majority of its votes? Without one, Proxmox starts no container and changes
    none (PVE::Cluster::check_cfs_quorum). A host without a cluster always may."""
    try:
        about = json.loads((PVE / ".members").read_text())
        return bool(about.get("cluster", {}).get("quorate", True))
    except (OSError, ValueError, AttributeError):
        return True


def facts():
    memory = re.search(r"MemAvailable:\s+(\d+)", Path("/proc/meminfo").read_text())
    version = output("pveversion")
    try:
        cards = json.loads(output("ip", "-j", "address", "show"))
        routes = json.loads(output("ip", "-j", "-4", "route", "show", "default") or "[]")
    except ValueError:
        cards, routes = [], []
    own = addresses(cards)
    vlans = vlan_cards(first_line(Path("/proc/net/vlan/config")))
    return {
        "machine": first_line(Path("/etc/machine-id")),
        "node": platform.node().split(".")[0],
        "root": os.geteuid() == 0,
        "proxmox": int(m[1]) if (m := re.match(r"pve-manager/(\d+)\.", version)) else 0,
        "memory_mb": int(memory[1]) // 1024,
        "quorum": quorum(),
        "bridges": bridges(own),
        "free_cards": free_cards(own),
        "addresses": own,
        "way_out": way_out(routes, cards, vlans),
        "vlan_cards": vlans,
        "storages": {
            s["storage"]: {"active": bool(s.get("active")), "free_gb": s.get("avail", 0) // 10**9}
            for s in as_json("pvesh", "get", f"/nodes/{platform.node()}/storage", "--content", "rootdir")
        },
        "templates": templates(),
        "missing_modules": [m for m in MODULES if not has_module(m)],
        "missing_optional_modules": [m for m in OPTIONAL_MODULES if not has_module(m)],
        "guests": guests(),
        "cluster": cluster(),
    }


def has_module(name):
    return subprocess.run(("modprobe", "-n", name), capture_output=True, check=False).returncode == 0


if __name__ == "__main__":
    print(json.dumps(facts()))
