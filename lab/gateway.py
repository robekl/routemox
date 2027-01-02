"""The gateway's virtual MAC address, as devices and switches see it. About 3 minutes.

  python3 -B lab/gateway.py                 OTHER=HOST before it if router b is on another host

Run on the Proxmox host. Only the virtual address may answer for the gateway, the active router must announce it before
a switch forgets it, and the idle router must ignore what a switch sends to every port. Each line starts with OK or
FAILED.
"""

import json
import os
import subprocess
import sys
import time

import changes
from changes import inside, say, state, until
from drill import TARGETS, pct
from names import ACTIVE, COMMAND, GUEST, GUEST_GATEWAY, GUEST_VLAN, HOME, HOME_GATEWAY, INSIDE, ROUTERS

DEVICES = {"home": (HOME, HOME_GATEWAY, 10), "guest": (GUEST, GUEST_GATEWAY, GUEST_VLAN)}  # the last: the VRRP number
REFRESH_SECONDS = 130  # a little more than in routemox/generate/failover.py
# Who answers for this address? Prints the MAC addresses, from 5 questions.
ASK = """
import json, socket, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
s.bind(("eth0", 0x0806)); s.settimeout(0.2)
mine, wanted, found = s.getsockname()[4], socket.inet_aton(sys.argv[1]), set()
head = b"\\xff" * 6 + mine + bytes.fromhex("08060001080006040001")
for _ in range(5):
    s.send(head + mine + bytes(4) + bytes(6) + wanted + bytes(18))
    end = time.monotonic() + 0.5
    while time.monotonic() < end:
        try: d = s.recv(128)
        except TimeoutError: continue
        if d[20:22] == b"\\0\\2" and d[28:32] == wanted: found.add(d[22:28].hex(":"))
print(json.dumps(sorted(found)))
"""
# For which addresses does somebody announce a MAC address to all, without being asked? Gratuitous ARP (RFC 5227) and
# unsolicited neighbor advertisements (RFC 4861, section 7.2.6)
HEAR = """
import json, socket, sys, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind(("eth0", 3)); s.settimeout(1)
found, end = set(), time.monotonic() + float(sys.argv[1])
while time.monotonic() < end:
    try: d = s.recv(200)
    except TimeoutError: continue
    arp = d[:6] == b"\\xff" * 6 and d[12:14] == b"\\x08\\x06" and d[28:32] == d[38:42]
    six = d[12:14] == b"\\x86\\xdd" and d[38:54] == socket.inet_pton(socket.AF_INET6, "ff02::1") and d[54] == 136
    if arp or six: found.add(d[6:12].hex(":"))
print(json.dumps(sorted(found)))
"""
# Opens connections through this MAC address, by hand. Prints how many errors came back for them.
SEND = """
import socket, struct, sys, time
mac, a, b = bytes.fromhex(sys.argv[1].replace(":", "")), *map(socket.inet_aton, sys.argv[2:4])
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
s.bind(("eth0", 0x0800)); s.settimeout(0.05)
mine = s.getsockname()[4]
def total(data):
    n = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while n >> 16: n = (n & 0xffff) + (n >> 16)
    return struct.pack("!H", ~n & 0xffff)
errors = 0
for n in range(20):
    tcp = struct.pack("!HHIIBBHHH", 45000 + n, 7007, 1, 0, 0x50, 2, 64000, 0, 0)
    tcp = tcp[:16] + total(a + b + struct.pack("!HH", 6, 20) + tcp) + tcp[18:]
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 40, n, 0, 64, 6, 0) + a + b
    s.send(mac + mine + b"\\x08\\0" + ip[:10] + total(ip) + ip[12:] + tcp)
    end = time.monotonic() + 0.1
    while time.monotonic() < end:
        try: d = s.recv(200)
        except TimeoutError: continue
        errors += d[:6] == mine and d[23] == 1 and d[34] == 3
print(errors)
"""
# How many frames for this MAC address get here? Without what this router sends itself
COUNT = """
import socket, sys, time
mac = bytes.fromhex(sys.argv[1].replace(":", ""))
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind(("inside", 3)); s.settimeout(0.5)
print("ready", flush=True)
n, end = 0, time.monotonic() + float(sys.argv[2])
while time.monotonic() < end:
    try: d, where = s.recvfrom(64)
    except TimeoutError: continue
    n += d[:6] == mac and where[2] != socket.PACKET_OUTGOING
print(n)
"""


def virtual(number, version=4):
    """RFC 9568, section 7.3"""
    return f"00:00:5e:00:0{1 if version == 4 else 2}:{number:02x}"  # noqa: PLR2004


def active():
    return next((r for r in ROUTERS if state(r).get("role") == ACTIVE), None)


def python(container, script, *words):
    command = pct("exec", container, "python3", "-c", script, *map(str, words))
    return subprocess.Popen(command, stdout=subprocess.PIPE, text=True)


def answers(router):
    """With the router's own address, a device would go on sending to it when it is idle."""
    for name, (container, gateway, number) in DEVICES.items():
        found = json.loads(inside(container, "python3", "-c", ASK, gateway) or "[]")
        say(found == [virtual(number)], f"router {router} is active: for the gateway of {name}, this answers: {found}")


def heard():
    time.sleep(10)  # keepalived also announces them right after a takeover, and 5 seconds later
    running = {name: python(container, HEAR, REFRESH_SECONDS) for name, (container, *_) in DEVICES.items()}
    for name, process in running.items():
        wanted = {virtual(DEVICES[name][2], version) for version in (4, 6)}
        found = set(json.loads(process.communicate()[0] or "[]"))
        say(wanted <= found, f"{name}: both virtual addresses are announced within {REFRESH_SECONDS} s {sorted(found)}")


def forget(mac):
    """The lab's switches, on both hosts. They have no network port, and belong to the lab alone."""
    script = (
        f"bridge fdb show br {INSIDE} | grep -i '^{mac} .* master ' | while read -r _ _ card rest; do "
        'vlan=$(echo "$rest" | sed -n "s/.*vlan \\([0-9]*\\).*/\\1/p"); '
        f'bridge fdb del {mac} dev "$card" master ${{vlan:+vlan $vlan}}; done'
    )
    subprocess.run(("sh", "-c", script), check=True)
    if other := os.environ.get("OTHER"):
        subprocess.run(("ssh", "-o", "BatchMode=yes", f"root@{other}", script), check=True)


def flooded(router):
    """What a switch does not know goes to every port, and so to the idle router too. It must neither answer nor pass
    it on (RFC 9568, section 6.4.2)."""
    idle = "b" if router == "a" else "a"
    container, _, number = DEVICES["home"]
    [card] = json.loads(inside(container, "ip", "-4", "-json", "address", "show", "dev", "eth0"))
    mine, mac = next(a["local"] for a in card["addr_info"] if a), virtual(number)
    counting = python(ROUTERS[idle], COUNT, mac, 8)
    counting.stdout.readline()
    forget(mac)
    errors = inside(container, "python3", "-c", SEND, mac, mine, TARGETS[4]).strip()
    got = counting.communicate()[0].strip()
    say(got.isdigit() and int(got) > 0, f"the idle router {idle} gets what is for the gateway: {got} of 20")
    say(errors == "0", f"and a device gets no error for it: {errors}")


def main():
    for _ in ROUTERS:
        router = active()
        if not say(router is not None, f"router {router} is active"):
            return 1
        answers(router)
        flooded(router)
        inside(ROUTERS[router], COMMAND, "handover")
        say(until(30, lambda r=router: active() not in (None, r)), "the other router takes over")
        until(30, lambda: state(active() or "a").get("internet"))
    heard()
    return 1 if changes.failed else 0


if __name__ == "__main__":
    sys.exit(main())
