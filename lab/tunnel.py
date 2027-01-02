"""WireGuard with a real tunnel: from the internet, from the home network, through a handover and through a restart.

  python3 -B lab/tunnel.py                 OTHER=HOST before it if router b is on another host

Run on the Proxmox host. The provider's container is a device that is away: it gets Debian's wireguard-tools and an
interface for this. The settings are what they were at the end. Each line starts with OK or FAILED.
"""

import itertools
import json
import re
import subprocess
import sys
import threading
import time

import changes
from changes import address, inside, keep, say, settings, state, until
from drill import pct
from names import ACTIVE, COMMAND, HOME, HOME_GATEWAY, PROVIDER, ROUTERS, SITE

OCTET, PORT, CARD = 77, 51820, "away"
GATEWAY = f"{SITE}.{OCTET}.1"
COUNT = "cat /var/lib/routemox/events/* | grep -c '\"wireguard\"'"  # faults of it in the timeline
NEW = """
import json, sys
sys.path.insert(0, "/opt/routemox")
from routemox import change, wireguard
from routemox.settings import VpnDevice
changes = change.Changes(sys.argv[1])
site = changes.site()
ours = (changes.folder / wireguard.KEY).read_text().strip()
public, host, text = wireguard.new_device(site, ours, True, sys.argv[2], changes.run)
print(json.dumps({"public_key": public, "host": host, "text": text}))
"""


def well():
    def one(router):
        now = state(router)
        return now.get("failed") == [] and now.get("leases") == "hot-standby"

    return until(60, lambda: all(map(one, ROUTERS)))


def has(router):
    """Does it have the interface?"""
    return "vpn" in inside(ROUTERS[router], "ip", "-br", "link")


def connect(container, text, home):
    """The configuration of a device, for wg and ip. Without wg-quick, only the router and the device `home` are
    reached through the tunnel."""
    parts = dict(line.split(" = ", 1) for line in text.splitlines() if " = " in line)
    conf = "\n".join(line for line in text.splitlines() if not line.startswith(("Address", "DNS")))
    address = parts["Address"].split(",")[0]
    script = f"""
ip link delete {CARD} 2>/dev/null
ip link add {CARD} type wireguard && cat >/tmp/away.conf && wg setconf {CARD} /tmp/away.conf && rm /tmp/away.conf &&
ip address add {address} dev {CARD} && ip link set {CARD} mtu 1420 up &&
ip route replace {SITE}.{OCTET}.0/24 dev {CARD} &&
ip route replace {home}/32 dev {CARD}"""
    return inside(container, "sh", "-c", script, stdin=conf + "\n")


class Ping:
    """Through the tunnel, ten times a second"""

    def __init__(self, container, to):
        command = ("ping", "-D", "-n", "-i", "0.1", to)
        self.process = subprocess.Popen(pct("exec", container, *command), stdout=subprocess.PIPE, text=True)
        self.times = []
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        for line in self.process.stdout:
            if m := re.match(r"\[([\d.]+)\].*time=", line):
                self.times.append(float(m[1]))

    def gap(self, since):
        times = [*(t for t in self.times if t >= since), time.time()]
        return round(max((b - a for a, b in itertools.pairwise(times)), default=99), 1)


def main():
    active = next(r for r in ROUTERS if state(r).get("role") == ACTIVE)
    idle = next(r for r in ROUTERS if r != active)
    start, home = settings(active), address(HOME)
    say(well(), f"both routers are well, and {active} is active")
    inside(PROVIDER, "sh", "-c", "command -v wg >/dev/null || apt-get -qq install -y wireguard-tools")
    public = inside(ROUTERS[active], "ip", "-4", "-br", "address", "show", "wan").split()[2].split("/")[0]
    vpn, ping = {"enabled": True, "third_octet": OCTET, "can_reach": ["home"]}, None
    try:
        say("KEPT" in keep(active, start | {"wireguard": vpn}, "WireGuard on"), "WireGuard is on")
        said = inside(ROUTERS[active], "python3", "-B", "-c", NEW, active, public)
        try:
            made = json.loads(said)
        except ValueError:
            sys.exit(said)
        device = {"name": "away", "public_key": made["public_key"], "host": made["host"]}
        say("KEPT" in keep(active, start | {"wireguard": {**vpn, "devices": [device]}}, "A device"), "and has a device")
        say(until(15, lambda: has(active)), "the active router has the interface")
        say(not has(idle), "the idle one does not")

        print(connect(PROVIDER, made["text"], home), end="")
        ping = Ping(PROVIDER, GATEWAY)
        say(until(10, lambda: ping.times), "the device is connected")
        said = inside(PROVIDER, "ping", "-c", "3", "-W", "2", home)
        say(" 0% packet loss" in said, "and reaches the home network")
        found = inside(PROVIDER, "python3", "-c", ASK_DNS, GATEWAY, "routemox.home.arpa")
        say(HOME_GATEWAY in found, "the router's DNS server answers it")
        size = inside(PROVIDER, "ping", "-M", "do", "-s", "1392", "-c", "2", "-W", "2", GATEWAY)
        say(" 0% packet loss" in size, "packets of 1420 bytes fit")

        time.sleep(2)
        before = [inside(c, "sh", "-c", COUNT) for c in ROUTERS.values()]
        began = time.time()
        inside(ROUTERS[active], COMMAND, "handover", "--anyway")
        say(until(20, lambda: state(idle).get("role") == ACTIVE), "a handover")
        time.sleep(25)
        gap = ping.gap(began)
        say(gap < 25 and time.time() - ping.times[-1] < 1, f"the tunnel works again: longest silence {gap} s")
        say(not has(active), "the router that is idle now has no interface")
        well()
        began = time.time()
        inside(ROUTERS[idle], COMMAND, "handover", "--anyway")
        until(20, lambda: state(active).get("role") == ACTIVE)
        time.sleep(25)
        gap = ping.gap(began)
        say(gap < 25 and time.time() - ping.times[-1] < 1, f"and back: longest silence {gap} s")
        well()

        faults = [inside(c, "sh", "-c", COUNT) for c in ROUTERS.values()]
        say(faults == before, "no handover was a fault of WireGuard in the timeline")

        began = time.time()
        other = {"name": "other", "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "host": 9}
        keep(active, start | {"wireguard": {**vpn, "devices": [device, other]}}, "Another device")
        time.sleep(2)
        say(ping.gap(began) < 1, f"another device disturbs nobody: longest silence {ping.gap(began)} s")
        keep(active, start | {"wireguard": {**vpn, "devices": [other]}}, "The first one is gone")
        time.sleep(1)
        began = time.time()
        time.sleep(4)
        say(not [t for t in ping.times if t > began + 1], "a device that was removed is out at once")
    finally:
        if ping:
            ping.process.kill()
            inside(PROVIDER, "sh", "-c", "kill $(pidof ping)")
        inside(PROVIDER, "ip", "link", "delete", CARD)
        well()
        now = next((r for r in ROUTERS if state(r).get("role") == ACTIVE), active)
        keep(now, start, "Lab: back to the start")
        say(settings("a") == settings("b") == start, "the settings are what they were")
        say(until(15, lambda: not has(now)), "and the interface is gone")
    return 1 if changes.failed else 0


# a DNS question for an A record, over UDP
ASK_DNS = """
import socket, sys
name = b"".join(bytes([len(p)]) + p.encode() for p in sys.argv[2].split(".")) + b"\\0"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(b"\\x12\\x34\\1\\0\\0\\1\\0\\0\\0\\0\\0\\0" + name + b"\\0\\1\\0\\1", (sys.argv[1], 53))
print(socket.inet_ntoa(s.recv(512)[-4:]))
"""

if __name__ == "__main__":
    sys.exit(main())
