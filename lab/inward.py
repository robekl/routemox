"""Port forwards from inside, at the public address (hairpin NAT), also through a handover.

  python3 -B lab/inward.py                 OTHER=HOST before it if router b is on another host

Run on the Proxmox host. The home device is the server, and it is also a client. Each line starts with OK or FAILED. At
the end, the settings are as before, and the other router is active.
"""

import copy
import json
import subprocess
import sys
import threading
import time

import changes
from changes import inside, keep, say, settings, state, until
from names import ACTIVE, COMMAND, GUEST, HOME, HOME_NET, PROVIDER, ROUTERS

PORT, TO = 7020, 7021
# says who it sees, and then sends back whatever comes
SERVER = """
import socket, sys, threading
s = socket.create_server(("", int(sys.argv[1])))
def one(c, who):
    c.sendall(who[0].encode() + b"\\n")
    try:
        while data := c.recv(100):
            c.sendall(data)
    except OSError:
        pass
print("ready", flush=True)
while True:
    threading.Thread(target=one, args=s.accept(), daemon=True).start()
"""
ONCE = """
import socket, sys
try:
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), 3) as c:
        print(c.recv(100).decode().strip())
except OSError as e:
    print(type(e).__name__)
"""
# the same connection for a while: how long was the longest silence?
LONG = """
import socket, sys, time
c = socket.create_connection((sys.argv[1], int(sys.argv[2])), 3)
c.recv(100)
c.settimeout(0.2)
print("ready", flush=True)
end, last, longest = time.time() + float(sys.argv[3]), time.time(), 0
try:
    while time.time() < end:
        c.sendall(b"x")
        try:
            assert c.recv(100)
            longest, last = max(longest, time.time() - last), time.time()
        except TimeoutError:
            pass
        time.sleep(0.05)
    print(round(max(longest, time.time() - last), 2))
except (OSError, AssertionError) as e:
    print(type(e).__name__)
"""


def python(container, script, *words):
    command = ("pct", "exec", str(container), "--", "python3", "-c", script, *map(str, words))
    return subprocess.Popen(command, stdout=subprocess.PIPE, text=True)


def main():
    active = next(r for r in ROUTERS if state(r).get("role") == ACTIVE)
    idle = next(r for r in ROUTERS if r != active)
    was = settings(active)
    before = inside(ROUTERS[active], COMMAND, "history").splitlines()[-1].split()[0]
    own, public = {}, inside(ROUTERS[active], "ip", "-4", "-br", "address", "show", "wan").split()[2].split("/")[0]
    for c in (HOME, GUEST):
        own[c] = inside(c, "ip", "-4", "-br", "address", "show", "eth0").split()[2].split("/")[0]

    def use(hairpin, **more):
        new = copy.deepcopy(was)
        new["port_forwards"] = [{"name": "test", "port": PORT, "to": own[HOME], "to_port": TO}]
        next(iter(new["connections"].values()))["hairpin_nat"] = {"enabled": hairpin}
        for name, value in more.items():
            new["networks"]["guest"][name] = value
        said = keep(active, new, "Port forwards from inside")
        until(30, lambda: all(state(r).get("failed") == [] for r in ROUTERS))
        return "KEPT" in said

    def seen(container, address=public, port=PORT):
        return python(container, ONCE, address, port).stdout.read().strip()

    server = python(HOME, SERVER, TO)
    try:
        server.stdout.readline()
        say(use(True), "a port forward to the home device")
        found = {c: seen(c) for c in (PROVIDER, GUEST, HOME)}
        say(found[PROVIDER].startswith(("198.51.100.", "203.0.113.")), f"from the internet: seen as {found[PROVIDER]}")
        say(found[GUEST] == own[GUEST], f"from the guest network, the server sees the device: {found[GUEST]}")
        say(found[HOME] == f"{HOME_NET}.1", f"from its own network, it sees the gateway: {found[HOME]}")
        say("." not in seen(GUEST, own[HOME], TO), "the guest network still does not reach the server directly")
        say("." not in seen(GUEST, public, PORT + 5), "another port of the public address is closed")
        say("." not in seen(GUEST, public, 443), "the page of the router is not there either")

        lasting = {c: python(c, LONG, public, PORT, 14) for c in (HOME, GUEST)}
        for one in lasting.values():
            one.stdout.readline()
        time.sleep(3)
        moved = []
        asking = threading.Thread(target=lambda: moved.append(inside(ROUTERS[active], COMMAND, "handover")))
        asking.start()
        silence = {c: one.stdout.read().strip() for c, one in lasting.items()}
        asking.join()
        say("MOVED" in moved[0], "handed over meanwhile")
        good = all(s.replace(".", "").isdigit() and float(s) < 5 for s in silence.values())
        say(good, f"open connections go on, longest silence in seconds: {json.dumps(silence)}")
        active, idle = idle, active

        until(40, lambda: all(state(r).get("failed") == [] for r in ROUTERS))
        say(use(True, internet=False), "the guest network without internet access")
        say("." not in seen(GUEST), "it does not reach the port forward then")
        say(use(False), "turned off")
        say("." not in seen(HOME) and "." not in seen(GUEST), "nobody inside reaches it at the public address")
        say("." in seen(PROVIDER), "and somebody on the internet still does")
    finally:
        server.kill()
        inside(HOME, "pkill", "-f", f"^python3 .*{TO}$")
        inside(ROUTERS[active], COMMAND, "back", before)
        inside(ROUTERS[active], COMMAND, "confirm")
        say(settings(active) == was, "the settings are as before")
    return 1 if changes.failed else 0


if __name__ == "__main__":
    sys.exit(main())
