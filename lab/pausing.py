"""Take the internet from two devices for a minute, hand over meanwhile, and see that it comes back.

  python3 -B lab/pausing.py                 OTHER=HOST before it if router b is on another host

Run on the Proxmox host. A device keeps one TCP connection and one UDP port in use, over IPv4 and IPv6, and gets packets
through a port forward. Another one only gets packets and never sends any, as a server might. It also tries Wake-on-LAN.
Each line starts with OK or FAILED. At the end, the settings are as before, and the other router is active. It took 3
minutes.
"""

import json
import subprocess
import sys
import threading
import time

import changes
from changes import inside, keep, say, settings, state, until
from drill import pct
from names import ACTIVE, COMMAND, GUEST, GUEST_NET, HOME, HOME_NET, PROVIDER, ROUTERS
from outdated import started

SECONDS, PORT, FORWARD, SILENT = 95, 7010, 7011, 7012
INTERNET = "198.51.100.1", "2001:db8:77::1"
SERVERS = """
import socket, sys, threading, time
port, addresses = int(sys.argv[1]), sys.argv[2:]
def udp(family):
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.bind((addresses[family == socket.AF_INET6], port))  # or it could answer from another one of its addresses
    while True:
        data, who = s.recvfrom(100)
        s.sendto(data, who)
def tcp(family):
    s = socket.create_server(("", port), family=family)
    def one(c):
        try:
            while data := c.recv(100):
                c.sendall(data)
        except OSError:
            pass
    while True:
        threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
for kind in (udp, tcp):
    for family in (socket.AF_INET, socket.AF_INET6):
        threading.Thread(target=kind, args=(family,), daemon=True).start()
time.sleep(400)
"""
# prints for each way when something came, and when the TCP connections ended
DEVICE = """
import json, select, socket, sys, time
seconds, port, forward, *to = sys.argv[1:]
end, ways = time.time() + float(seconds), {}
for v, family, address in (("4", socket.AF_INET, to[0]), ("6", socket.AF_INET6, to[1])):
    s = ways["udp" + v] = socket.socket(family, socket.SOCK_DGRAM)
    if v == "6":
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind(("", 7100))
    s.connect((address, int(port)))
    ways["tcp" + v] = socket.create_connection((address, int(port)), 5)
s = ways["forward"] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("", int(forward)))
found, ended = {name: [] for name in ways}, {}
print("ready", flush=True)
def over(name):
    ended[name] = time.time()
    del ways[name]
while time.time() < end:
    for name, s in list(ways.items()):
        if name != "forward":
            try:
                s.send(b"x")
            except OSError:
                if name.startswith("tcp"):
                    over(name)
    until = time.time() + 0.2
    while (left := until - time.time()) > 0:
        for s in select.select(list(ways.values()), [], [], left)[0]:
            name = next(n for n, w in ways.items() if w is s)
            try:
                data = s.recv(100)
            except OSError:
                data = b""
            if data:
                found[name].append(time.time())
            elif name.startswith("tcp"):
                over(name)
print(json.dumps([found, ended]))
"""
# as somebody on the internet would: packets to the router's public address, without waiting for an answer
SENDER = """
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
address, seconds, *ports = sys.argv[1:]
for _ in range(int(seconds) * 5):
    for port in ports:
        s.sendto(b"x", (address, int(port)))
    time.sleep(0.2)
"""
# a device that never sends anything itself
RECEIVER = """
import json, socket, sys, time
end, found = time.time() + float(sys.argv[1]), []
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("", int(sys.argv[2])))
s.settimeout(0.5)
while time.time() < end:
    try:
        s.recv(100)
        found.append(time.time())
    except OSError:
        pass
print(json.dumps(found))
"""
# says whether a Wake-on-LAN packet for this card arrives
SLEEPER = """
import socket, sys
mac = bytes.fromhex(sys.argv[1].replace(":", ""))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("", 9))
s.settimeout(8)
print("ready", flush=True)
try:
    print("woken" if s.recv(200) == b"\\xff" * 6 + mac * 16 else "something else")
except OSError:
    print("nothing")
"""
BLOCKED = ("nft", "list", "set", "inet", "routemox", "blocked")


def python(container, script, *words, **more):
    return subprocess.Popen(("pct", "exec", str(container), "--", "python3", "-c", script, *map(str, words)), **more)


def online(container):
    command = pct("exec", container, "ping", "-c3", "-i0.3", "-W2", INTERNET[0])
    return subprocess.run(command, capture_output=True, check=False).returncode == 0


def main():
    active = next(r for r in ROUTERS if state(r).get("role") == ACTIVE)
    idle = next(r for r in ROUTERS if r != active)
    before = inside(ROUTERS[active], COMMAND, "history").splitlines()[-1].split()[0]
    mac, other = (inside(c, "cat", "/sys/class/net/eth0/address").strip() for c in (HOME, GUEST))

    def forward(container, network, port):
        shown = inside(container, "ip", "-4", "-br", "address").split()
        address = next(w for w in shown if w.startswith(f"{network}.")).split("/")[0]
        return {"name": f"test {port}", "protocol": "udp", "port": port, "to": address}

    forwards = [forward(HOME, HOME_NET, FORWARD), forward(GUEST, GUEST_NET, SILENT)]
    said = keep(active, {**settings(active), "port_forwards": forwards}, "Pausing")
    say("KEPT" in said, "a port forward to each device")
    until(30, lambda: all(state(r).get("failed") == [] for r in ROUTERS))
    public = inside(ROUTERS[active], "ip", "-4", "-br", "address", "show", "wan").split()[2].split("/")[0]
    helpers = [
        python(PROVIDER, SERVERS, PORT, *INTERNET),
        python(PROVIDER, SENDER, public, SECONDS + 10, FORWARD, SILENT),
    ]

    def both(wanted):
        return all((mac in inside(ROUTERS[r], *BLOCKED)) == wanted for r in ROUTERS)

    try:
        time.sleep(1)
        device = python(HOME, DEVICE, SECONDS, PORT, FORWARD, *INTERNET, stdout=subprocess.PIPE, text=True)
        device.stdout.readline()
        receiver = python(GUEST, RECEIVER, SECONDS, SILENT, stdout=subprocess.PIPE, text=True)
        result = []
        reader = threading.Thread(target=lambda: result.extend(json.loads(device.stdout.read())))
        reader.start()
        time.sleep(5)
        began = time.time()
        said = inside(ROUTERS[active], COMMAND, "block", mac, "--minutes", "1")
        took = time.time() - began
        say(said.startswith("SET") and both(True), f"blocked on both routers after {took:.1f} s")
        name = f"routemox-{active}.home.arpa"
        say(HOME_NET in inside(HOME, "getent", "ahostsv4", name), "the router still answers its DNS queries")
        say(online(GUEST), "another device still has internet access")
        inside(ROUTERS[active], COMMAND, "block", other, "--minutes", "1")
        second = time.time()
        time.sleep(10)
        moved = time.time() - began
        say("MOVED" in inside(ROUTERS[active], COMMAND, "handover"), "handed over meanwhile")
        reader.join()
        found, ended = result
        over = began + took + 60
        early = {n: len([t for t in times if t < began]) for n, times in found.items()}
        say(all(n > 15 for n in early.values()), f"everything had worked before, answers: {early}")
        quiet = {n: [round(t - began, 1) for t in ts if began + took + 0.5 < t < over - 1.5] for n, ts in found.items()}
        say(not any(quiet.values()), f"nothing came, also not after the handover at {moved:.0f} s: {quiet}")
        ended = {n: round(t - began, 1) for n, t in ended.items()}
        say(len(ended) == 2 and max(ended.values()) < took + 2, f"its TCP connections ended, after seconds: {ended}")
        back = {
            n: round(min((t for t in ts if t > over - 1.5), default=9e9) - over, 1)
            for n, ts in found.items()
            if n[:3] != "tcp"
        }
        say(max(back.values()) < 3, f"the same UDP ports work again, seconds after the end: {back}")
        got = json.loads(receiver.stdout.read())
        quiet = [round(t - second, 1) for t in got if second + 0.5 < t < second + 58]
        later = round(min((t for t in got if t > second + 58), default=9e9) - second - 60, 1)
        say(bool([t for t in got if t < second]) and not quiet, f"nothing came for the one that never sends: {quiet}")
        say(later < 20, f"it gets packets again, seconds after the end: {later}")

        inside(ROUTERS[idle], COMMAND, "block", mac)  # this one is active now
        last_start = started(active)
        subprocess.run(pct("reboot", ROUTERS[active]), check=False)
        say(
            until(40, lambda: started(active) > last_start + 5 and both(True)),
            "blocked for good, it survives a restart",
        )
        say(not online(HOME), "the device has no internet access")
        inside(ROUTERS[idle], COMMAND, "allow", mac)
        say(until(20, lambda: both(False)), "allowed again on both")
        say(online(HOME), "the device has internet access again")

        for container in (HOME, GUEST):
            card = inside(container, "cat", "/sys/class/net/eth0/address").strip()
            sleeper = python(container, SLEEPER, card, stdout=subprocess.PIPE, text=True)
            sleeper.stdout.readline()
            inside(ROUTERS[idle], COMMAND, "wake", card)
            say(
                sleeper.stdout.read().strip() == "woken",
                f"a Wake-on-LAN packet reaches the device in container {container}",
            )
    finally:
        for h in helpers:
            h.kill()
        inside(PROVIDER, "pkill", "-f", str(PORT))
        inside(PROVIDER, "pkill", "-f", str(FORWARD))
        until(60, lambda: all(state(r).get("failed") == [] for r in ROUTERS))
        now = next((r for r in ROUTERS if state(r).get("role") == ACTIVE), idle)
        for one in (mac, other):
            inside(ROUTERS[now], COMMAND, "allow", one)
        inside(ROUTERS[now], COMMAND, "back", before)
        inside(ROUTERS[now], COMMAND, "confirm")
        say("port_forwards" not in settings(now), "the settings are as before")
    return 1 if changes.failed else 0


if __name__ == "__main__":
    sys.exit(main())
