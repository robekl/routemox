"""Can a guest get an address of the home network by DHCP? Run on the Proxmox host. About 20 s.

  python3 -B lab/leak.py                 OTHER=HOST before it if router b is on another host

The guest device asks four times, each time with a new MAC address: as any device does; with the home network in option
118 (RFC 3011); straight to the router with an address of the home network that it says it has; and as if a relay in the
home network had passed it on. Nothing is leased. The routers' DHCP logs tell what was offered to this MAC address.
Each line starts with OK or FAILED.
"""

import subprocess
import sys
import time

from drill import pct
from names import GUEST, GUEST_NET, HOME_NET, ROUTERS

SEND = """
import os, socket, sys
way, home = sys.argv[1], socket.inet_aton(sys.argv[2])
has, relay = (home if way == w else bytes(4) for w in ("has", "relay"))
asks = b"\\x76\\4" + home if way == "option" else b""
to = socket.inet_aton(sys.argv[3]) if way == "has" else b"\\xff" * 4  # Kea looks at such an address only then
mac = bytes([2, 0x77]) + os.urandom(4)
card = open("/sys/class/net/eth0/ifindex") and "eth0"
words = b"\\x63\\x82\\x53\\x63" + b"\\x35\\1\\1" + asks + b"\\xff"
dhcp = b"\\1\\1\\6\\0" + os.urandom(4) + bytes(4) + has + bytes(8) + relay + mac + bytes(202) + words
udp = (68).to_bytes(2, "big") + (67).to_bytes(2, "big") + (8 + len(dhcp)).to_bytes(2, "big") + bytes(2) + dhcp
ip = b"\\x45\\0" + (20 + len(udp)).to_bytes(2, "big") + bytes(4) + b"\\x40\\x11\\0\\0" + has + to
total = sum(int.from_bytes(ip[i:i + 2], "big") for i in range(0, 20, 2))
while total >> 16:
    total = (total & 0xffff) + (total >> 16)
ip = ip[:10] + (~total & 0xffff).to_bytes(2, "big") + ip[12:]
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as s:
    s.bind((card, 0))
    s.send(b"\\xff" * 6 + mac + b"\\x08\\0" + ip + udp)
print(mac.hex(":"))
"""


WAYS = {
    "plain": "asks",
    "option": "names the home network",
    "has": "says it has a home address",
    "relay": "says a relay in the home network sent it",
}


def inside(container, *command):
    return subprocess.run(pct("exec", container, *command), capture_output=True, text=True, check=False).stdout


def offered(way):
    mac = inside(GUEST, "python3", "-c", SEND, way, f"{HOME_NET}.50", f"{GUEST_NET}.2").strip()
    time.sleep(2)
    # router a answers, whichever is active, as long as its Kea runs
    command = ("journalctl", "-u", "kea-dhcp4-server", "--since", "-10s", "-o", "cat", "--no-pager")
    log = "".join(inside(r, *command) for r in ROUTERS.values())
    return {line.split("lease ")[1].split()[0] for line in log.splitlines() if mac in line and "LEASE_OFFER" in line}


def main():
    bad = 0
    for way, words in WAYS.items():
        found = offered(way)
        ok = all(o.startswith(f"{GUEST_NET}.") for o in found) and (found or way != "plain")
        bad += not ok
        print(f"{'OK' if ok else 'FAILED'} the guest device {words}: {', '.join(sorted(found)) or 'no offer'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
