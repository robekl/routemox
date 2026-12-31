"""Try packets from the pretend internet with forged source addresses, to a port that is forwarded. About 1 minute.

  python3 -B lab/sources.py                 OTHER=HOST before it if router b is on another host

Run on the Proxmox host. A device counts which ones arrive. Each line starts with OK or FAILED. At the end, the settings
are as before.
"""

import copy
import subprocess
import sys
import time

import changes
from changes import inside, keep, say, settings, state, until
from drill import pct
from names import ACTIVE, HOME, PROVIDER, ROUTERS

PORT = 4040
SUFFIX = "::4040"
NEAR_IPV6, NEIGHBOR_IPV6 = "fd99::/64", "fd99::1/64"
REAL = ("198.51.100.1", "2001:db8:ffff::1")
FORGED = ("10.1.2.3", "192.168.7.7", "100.64.1.1", "0.1.2.3", "240.0.0.1", "fd00::7", "100::7")
# A UDP datagram with any source address, from the provider's side of the modem.
SEND = """
import ipaddress, socket, struct, sys
port = int(sys.argv[1])
def total(data):
    data += b"\\0" * (len(data) % 2)
    n = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while n >> 16: n = (n & 65535) + (n >> 16)
    return ~n & 65535 or 65535
for pair in sys.argv[2:]:
    src, dst = map(ipaddress.ip_address, pair.split(","))
    body = str(src).encode(); size = 8 + len(body)
    head = struct.pack("!HHHH", 40000, port, size, 0)
    rest = struct.pack("!BBH", 0, 17, size) if src.version == 4 else struct.pack("!II", size, 17)
    about = src.packed + dst.packed + rest
    head = struct.pack("!HHHH", 40000, port, size, total(about + head + body))
    if src.version == 4:
        packet = struct.pack("!BBHHHBBH4s4s", 69, 0, 20 + size, 1, 0, 64, 17, 0, src.packed, dst.packed) + head + body
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    else:
        packet = struct.pack("!IHBB16s16s", 6 << 28, size, 17, 64, src.packed, dst.packed) + head + body
        s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
    for _ in range(3): s.sendto(packet, (str(dst), 0))
"""
HEAR = """
import socket, sys, time
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind(("::", int(sys.argv[1])))
end, found = time.time() + float(sys.argv[2]), set()
while (left := end - time.time()) > 0:
    s.settimeout(left)
    try: found.add(s.recvfrom(2048)[0].decode())
    except TimeoutError: pass
print(*sorted(found))
"""


def arrived(targets, sources=(*REAL, *FORGED)):
    """Which of the source addresses reach the device."""
    ear = subprocess.Popen(pct("exec", HOME, "python3", "-c", HEAR, str(PORT), "4"), stdout=subprocess.PIPE, text=True)
    time.sleep(1.5)
    pairs = [f"{src},{targets[6 if ':' in src else 4]}" for src in sources]
    said = inside(PROVIDER, "python3", "-c", SEND, str(PORT), *pairs)
    if said.strip():
        print(said)
    return set(ear.communicate()[0].split())


def main():
    here = next((r for r in ROUTERS if state(r).get("role") == ACTIVE), None)
    if not say(here is not None, f"router {here} is active"):
        return 1
    before = settings(here)
    mac = inside(HOME, "cat", "/sys/class/net/eth0/address").strip()
    lease = inside(HOME, "sh", "-c", "ip -4 -o a show eth0").split()[3].split("/")[0]

    def use(drop):
        new = copy.deepcopy(before)
        new["connections"]["main"]["drop_private_sources"] = drop
        new["reservations"] = [{"name": "box", "mac": mac, "address": lease, "ipv6_suffix": SUFFIX}]
        new["port_forwards"] = [{"name": "forged", "protocol": "udp", "port": PORT, "to": "box", "ipv6": True}]
        said = keep(here, new, "Source addresses")
        say("KEPT" in said, f"settings: {said.split()[:3]}")

    targets, behind = {}, []
    try:
        use(True)
        wan = inside(ROUTERS[here], "sh", "-c", "ip -4 -o a show wan").split()[3].split("/")[0]
        lan = inside(ROUTERS[here], "sh", "-c", "ip -6 -o a show dev untagged scope global").split()
        prefix = next(w for w in lan if w.startswith("2001:db8:")).split("::")[0]
        targets |= {4: wan, 6: prefix + SUFFIX}
        inside(HOME, "ip", "-6", "address", "replace", f"{targets[6]}/64", "dev", "eth0", "nodad")
        found = arrived(targets)
        say(found == set(REAL), f"on: only real addresses arrive: {sorted(found)}")
        say(until(10, lambda: state(here).get("internet")), "internet access works")
        # As if the router were behind another one, with private addresses on its WAN
        router = ROUTERS[here]
        private = (
            (router, "address", "192.168.200.2/24", "dev", "wan"),
            (router, "route", NEAR_IPV6, "dev", "wan"),
            (PROVIDER, "address", "192.168.200.1/24", "dev", "customers"),
            (PROVIDER, "address", NEIGHBOR_IPV6, "dev", "customers", "nodad"),
            (PROVIDER, "route", "192.168.55.0/24", "via", "192.168.200.2"),  # so that it does not leave the lab
        )
        for at, *what in private:
            inside(at, "ip", what[0], "replace", *what[1:])
            behind.append((at, what[0], "delete", *(w for w in what[1:] if w != "nodad")))
        neighbors = ("192.168.200.1", "10.1.2.3")
        found = arrived({**targets, 4: "192.168.200.2"}, neighbors)
        say(found == set(neighbors), f"behind another router, private neighbors arrive: {sorted(found)}")
        found = arrived({**targets, 4: "192.168.55.5"}, neighbors)
        say(found == set(), f"but not with a destination that is not the router's: {sorted(found)}")
        inside(router, "ip", "-6", "neigh", "flush", "dev", "wan")  # so that it has to ask
        said = inside(HOME, "ping", "-6", "-I", targets[6], "-c", "2", "-W", "2", NEIGHBOR_IPV6.split("/")[0])
        say(" 0% packet loss" in said, "a device reaches a neighbor that answers from a ULA")
        use(False)
        found = arrived(targets)
        say(
            found == {*REAL, *FORGED},
            f"off: every forged one arrives, so the check above means something: {sorted(found)}",
        )
        for at, *what in private:  # new settings may have removed some
            inside(at, "ip", what[0], "replace", *what[1:])
        found = arrived({**targets, 4: "192.168.55.5"}, neighbors)
        say(found == set(neighbors), f"and so do those with a destination that is not the router's: {sorted(found)}")
    finally:
        for at, *command in reversed(behind):
            inside(at, "ip", *command)
        said = keep(here, before, "As before")
        if targets:
            inside(HOME, "ip", "-6", "address", "delete", f"{targets[6]}/64", "dev", "eth0")
    say("KEPT" in said and settings(here) == before, "the settings are as before")
    say(state(here).get("role") == ACTIVE, "the role stayed")
    return 1 if changes.failed else 0


if __name__ == "__main__":
    sys.exit(main())
