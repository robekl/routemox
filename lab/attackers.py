"""Try the lists of known attackers: getting them, copying them, and what they block in each direction.

  python3 -B lab/attackers.py                 OTHER=HOST before it if router b is on another host

Run on the Proxmox host. Each line starts with OK or FAILED. It downloads the real lists if the routers do not have them
yet. Nothing is sent to a network on them: packets from there are forged by the pretend provider, and for connections to
there, an address of the provider is put on the list. At the end, the settings are as before.
"""

import copy
import ipaddress
import json
import secrets
import subprocess
import sys
import time

from changes import inside, keep, say, settings, state, until
from drill import pct
from names import ACTIVE, COMMAND, HOME, ROUTERS
from outdated import started
from sources import PORT, REAL, arrived

STATE, ELEMENTS = "/var/lib/routemox/attackers.json", "/var/lib/routemox/attackers.nft"
FOE = "198.51.100.1"  # an address of the provider that answers
CLOSED = 9  # nobody listens there, and the provider says so
CONNECT = """
import errno, socket, sys, time
began = time.time()
try: socket.create_connection((sys.argv[1], int(sys.argv[2])), 4).close(); said = "connected"
except TimeoutError: said = "nothing"
except OSError as error: said = errno.errorcode.get(error.errno, "?")
print(said, round(time.time() - began, 2))
"""

# One TCP packet that opens a connection, from a device with a made-up MAC address and the IP address of this one.
KNOCK = """
import socket, struct, sys
mac, gateway, src, dst = sys.argv[1:]
def total(data):
    n = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while n >> 16: n = (n & 65535) + (n >> 16)
    return ~n & 65535
def ip(check):
    ends = socket.inet_aton(src) + socket.inet_aton(dst)
    return struct.pack("!BBHHHBBH", 69, 0, 40, 1, 0, 64, 6, check) + ends
tcp = lambda check: struct.pack("!HHIIBBHHH", 40001, 9, 1, 0, 80, 2, 1024, check, 0)
about = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!HH", 6, 20)
frame = bytes.fromhex((gateway + mac).replace(":", "")) + b"\\x08\\0" + ip(total(ip(0))) + tcp(total(about + tcp(0)))
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind(("eth0", 0)); s.send(frame)
"""


def noted(name, mac):
    """Does the firewall remember that this device tried to reach the address?"""
    said = inside(ROUTERS[name], "nft", "list", "set", "inet", "routemox", "reached4")
    return any(mac in line and FOE in line for line in said.split("\n"))


def known(name):
    return json.loads(inside(ROUTERS[name], "sh", "-c", f"cat {STATE} 2>/dev/null || echo {{}}"))


def ids(name):
    return {source: about["id"] for source, about in known(name).get("lists", {}).items()}


def elements(name, which):
    """How many addresses or networks this set of the firewall has"""
    said = inside(ROUTERS[name], "nft", "--json", "list", "set", "inet", "routemox", which)
    return sum(len(part.get("set", {}).get("elem", ())) for part in json.loads(said)["nftables"])


def reported(name):
    """When this router last said how it is. 0 while it restarts"""
    try:
        return state(name).get("at", 0)
    except ValueError:
        return 0


def filled(name):
    return elements(name, "forbidden4") > 1000 and elements(name, "attackers4") > 1000 and elements(name, "forbidden6")


def connect():
    said, seconds = inside(HOME, "python3", "-c", CONNECT, FOE, str(CLOSED)).split()
    return said, float(seconds)


def main():
    here = next((r for r in ROUTERS if state(r).get("role") == ACTIVE), None)
    if not say(here is not None, f"router {here} is active"):
        return 1
    there, before = next(r for r in ROUTERS if r != here), settings(here)
    say(until(90, lambda: set(ids(here)) == {"spamhaus", "dshield"}), f"the active router has both lists: {ids(here)}")
    counts = {name: (about["count"], about["notice"]) for name, about in known(here).get("lists", {}).items()}
    print(f"   {counts}")
    say(until(90, lambda: ids(there) == ids(here)), "the other router has the same ones")
    say(filled(here) and filled(there), "both firewalls have them")

    # new connections from inside
    say(connect()[0] == "ECONNREFUSED", "a device reaches the provider")
    inside(ROUTERS[here], "nft", "add", "element", "inet", "routemox", "forbidden4", f"{{ {FOE} }}")
    said, seconds = connect()
    say(said == "EHOSTUNREACH" and seconds < 1, f"on the list, it is refused at once: {said} after {seconds} s")
    mac = inside(HOME, "cat", "/sys/class/net/eth0/address").strip()
    say(noted(here, mac), "the firewall remembers which device it was")
    lease = inside(HOME, "sh", "-c", "ip -4 -o a show eth0").split()[3].split("/")[0]
    # a new device each time, because the timeline tells of each one only once a day
    stranger = f"02:00:00:{':'.join(f'{b:02x}' for b in secrets.token_bytes(3))}"
    gateway = inside(HOME, "sh", "-c", "ip neigh show dev eth0 $(ip -4 route show default | cut -d' ' -f3)").split()[2]
    inside(HOME, "python3", "-c", KNOCK, stranger, gateway, lease, FOE)
    say(noted(here, stranger), "another device too")
    events = f"/var/lib/routemox/events/{here}.jsonl"
    say(until(45, lambda: stranger in inside(ROUTERS[here], "cat", events)), "the timeline tells it")

    # new connections from outside, to a forwarded port
    new = copy.deepcopy(before)
    new["reservations"] = [{"name": "box", "mac": mac, "address": lease}]
    new["port_forwards"] = [{"name": "forged", "protocol": "udp", "port": PORT, "to": "box"}]
    networks = json.loads(inside(ROUTERS[here], "cat", "/var/lib/routemox/attackers-networks.json"))
    four = {name: [ipaddress.ip_network(n) for n in nets if ":" not in n] for name, nets in networks.items()}
    # one that is only on this list: some are on both
    alone = next(n for n in four["dshield"] if not any(n.overlaps(other) for other in four["spamhaus"]))
    bad = {"spamhaus": str(four["spamhaus"][0][5]), "dshield": str(alone[5])}
    try:
        say("KEPT" in keep(here, new, "Known attackers"), "a port is forwarded")
        say(filled(here) and filled(there), "the lists survive a change of the firewall")
        say(noted(here, mac) and noted(here, stranger), "and so does what it remembers")
        say(connect()[0] == "ECONNREFUSED", "what somebody added by hand does not")
        wan = inside(ROUTERS[here], "sh", "-c", "ip -4 -o a show wan").split()[3].split("/")[0]
        got = arrived({4: wan}, (REAL[0], *bad.values()))
        say(got == {REAL[0]}, f"nobody on a list gets in, others do: {sorted(got)}")
        off = {**new, "attackers": {"spamhaus": False, "dshield": False}}
        say("KEPT" in keep(here, off, "Known attackers off"), "both lists are off")
        got = arrived({4: wan}, (REAL[0], *bad.values()))
        say(got == {REAL[0], *bad.values()}, f"then they get in, so the check above means something: {sorted(got)}")
        say(elements(here, "attackers4") == 0, "nothing is left in the firewall")
        one = {**new, "attackers": {"spamhaus": True, "dshield": False}}
        say("KEPT" in keep(here, one, "Known attackers: one"), "one list is on")
        got = arrived({4: wan}, (REAL[0], *bad.values()))
        say(got == {REAL[0], bad["dshield"]}, f"only from the other one they get in: {sorted(got)}")
        say("KEPT" in keep(here, new, "Known attackers on"), "on again")
        say(filled(here) and filled(there), "they are back at once, without a download")
    finally:
        said = keep(here, before, "As before")
    say("KEPT" in said and settings(here) == before, "the settings are as before")

    # the start, with a good file and a damaged one
    for what, damage in (("a damaged file", True), ("a good file", False)):
        if damage:
            inside(ROUTERS[there], "sh", "-c", f"echo nonsense >{ELEMENTS}")
        else:
            inside(ROUTERS[there], COMMAND, "new-attackers")
        done = inside(ROUTERS[there], "sh", "-c", "systemctl restart nftables && nft list chain inet routemox input")
        say("policy drop" in done, f"{what}: the firewall loads")
        say(bool(filled(there)) != damage, f"{what}: {'the sets stay empty' if damage else 'the sets are full'}")
    began, last_start = time.time(), started(there)
    subprocess.run(pct("reboot", ROUTERS[there]), check=False)
    restarted = until(40, lambda: started(there) > last_start + 5 and reported(there) > began + 3)
    say(restarted, "the other router has restarted")
    say(filled(there), "after a restart, its sets are full")
    say(state(here).get("role") == ACTIVE, "the role stayed")


if __name__ == "__main__":
    import changes

    main()
    sys.exit(changes.failed)
