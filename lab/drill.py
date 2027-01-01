"""Measure what a device notices when the active router stops. Run on the Proxmox host. About 50 s.

  python3 -B lab/drill.py                 OTHER=HOST before it if router b is on another host

The device sends a packet every 50 ms over IPv4 and IPv6, and keeps one connection open to a server on the pretend
internet, which answers every message. First the active router is stopped dead; then, once it is back, the other one
gives up in an orderly way. The last lines start with OK or FAILED.
"""

import json
import os
import shlex
import subprocess
import sys
import threading
import time

from names import ACTIVE, HOME, PROVIDER, ROUTERS

SECONDS = 48
MOST = {
    "stopped dead": (5, 8),
    "gave up in order": (2, 5),
}  # seconds of silence over IPv4 and IPv6: a good second above what was measured
TARGETS = {4: "198.51.100.1", 6: "2001:db8:ffff::1"}

SERVER = """
import socket, threading
s = socket.create_server(("::", 7007), family=socket.AF_INET6, dualstack_ipv6=True)
def serve(c):
    c.setsockopt(socket.IPPROTO_TCP, 44, 5000)  # as in the client below: its answer may be what was lost
    try:
        while d := c.recv(100):
            c.sendall(d)
    except OSError:
        pass
while True:
    threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
"""

CLIENT = """
import json, socket, sys, threading, time
seconds, targets, out = float(sys.argv[1]), json.loads(sys.argv[2]), {}
end = time.time() + seconds
def udp_like_ping(version, address):
    family = socket.AF_INET if version == "4" else socket.AF_INET6
    proto = socket.IPPROTO_ICMP if version == "4" else socket.IPPROTO_ICMPV6
    s = socket.socket(family, socket.SOCK_RAW, proto)
    s.setblocking(False)
    got, n = [], 0
    kind = (8, 0) if version == "4" else (128, 129)
    s.connect((address, 0))
    while time.time() < end:
        n += 1
        body = bytes([kind[0], 0, 0, 0, 77, 7]) + n.to_bytes(2, "big") + b"routemox"
        if version == "4":
            total = sum(int.from_bytes(body[i:i + 2], "big") for i in range(0, len(body), 2))
            while total >> 16:
                total = (total & 0xffff) + (total >> 16)
            body = body[:2] + (~total & 0xffff).to_bytes(2, "big") + body[4:]
        try:
            s.send(body)
        except OSError:
            pass
        time.sleep(0.05)
        try:
            while d := s.recv(200):
                d = d[20:] if version == "4" else d
                if d[0] == kind[1] and d[4:6] == bytes([77, 7]):
                    got.append(time.time())
        except OSError:
            pass
    out["ping" + version] = got
def connection(version, address):
    got = []
    out["tcp" + version] = got
    try:
        s = socket.create_connection((address, 7007), timeout=5)
        s.settimeout(45)
        # TCP waits twice as long before each new try (RFC 6298, section 5.5), up to minutes. Here at most 5 s, so that
        # a connection that survived shows it soon (TCP_RTO_MAX_MS in linux/tcp.h, since Linux 6.15).
        s.setsockopt(socket.IPPROTO_TCP, 44, 5000)
        while time.time() < end:
            s.sendall(b"x")
            if not s.recv(1):
                raise OSError("closed by the other end")
            got.append(time.time())
            time.sleep(0.05)
    except OSError as error:
        out["error" + version] = str(error)
jobs = [threading.Thread(target=f, args=(v, a)) for v, a in targets.items() for f in (udp_like_ping, connection)]
[j.start() for j in jobs]
[j.join(seconds + 50) for j in jobs]
print(json.dumps(out))
"""


def pct(what, container, *command):
    """A pct command, on the host that has this container: with OTHER=HOST in the environment, router b is on HOST."""
    words = ("pct", what, str(container), *(("--",) if what == "exec" else ()), *command)
    there = os.environ.get("OTHER") if container == ROUTERS["b"] else None
    return ("ssh", "-o", "BatchMode=yes", f"root@{there}", shlex.join(words)) if there else words


def sh(*command, **more):
    return subprocess.run(command, capture_output=True, text=True, check=False, **more).stdout


def role(ct):
    return sh(*pct("exec", ct, "cat", "/run/routemox/role")).strip()


def longest_gap(times, start, end):
    points = [start, *(t for t in times if start < t < end), end]
    return max(b - a for a, b in zip(points, points[1:], strict=False))


def main():
    server = subprocess.Popen(("pct", "exec", str(PROVIDER), "--", "python3", "-c", SERVER))
    time.sleep(1)
    active = next(r for r, ct in ROUTERS.items() if role(ct) == ACTIVE)
    other = "b" if active == "a" else "a"
    result = {}

    def client():
        targets = json.dumps({str(k): v for k, v in TARGETS.items()})
        done = sh("pct", "exec", str(HOME), "--", "python3", "-c", CLIENT, str(SECONDS), targets)
        result.update(json.loads(done))

    probe = threading.Thread(target=client)
    probe.start()
    began = time.time()
    events = []

    def at(second, label, *command):
        time.sleep(max(0, began + second - time.time()))
        events.append((time.time(), label))
        sh(*command)

    at(5, f"router {active} stops dead", *pct("stop", ROUTERS[active]))
    at(16, f"router {active} comes back", *pct("start", ROUTERS[active]))
    time.sleep(max(0, began + 33 - time.time()))
    print("before the orderly handover:", {r: role(ct) for r, ct in ROUTERS.items()})

    def keepalived(what):
        return pct("exec", ROUTERS[other], "systemctl", what, "keepalived")

    at(34, f"router {other} gives up in order", *keepalived("stop"))
    at(42, f"router {other} is ready again", *keepalived("start"))
    probe.join()
    server.kill()
    sh("pct", "exec", str(PROVIDER), "--", "pkill", "-f", "7007")
    ends, silence = [t for t, _ in events[1:]] + [began + SECONDS - 1], []
    for (start, label), end in zip(events, ends, strict=True):
        gaps = {k: round(longest_gap(v, start - 1, end), 2) for k, v in result.items() if not k.startswith("error")}
        silence.append(gaps)
        print(f"{label:<32} longest silence in seconds: {gaps}")
    broken = {k: v for k, v in result.items() if k.startswith("error")}
    print("connections broken:", broken or "none")
    print("now:", {r: role(ct) for r, ct in ROUTERS.items()})
    return silence, broken  # silence: for each event in order, {what: seconds}


def judged(silence, broken):
    """[(is it good, what)] about what `main` measured"""
    dead, _, orderly, _ = silence
    found = [
        (
            gaps["ping4"] < MOST[what][0] and gaps["ping6"] < MOST[what][1],
            f"{what}: silent for {gaps['ping4']} s over IPv4 and {gaps['ping6']} s over IPv6",
        )
        for gaps, what in ((dead, "stopped dead"), (orderly, "gave up in order"))
    ]
    return [*found, (not broken, f"open connections continue {broken or ''}".rstrip())]


if __name__ == "__main__":
    said = judged(*main())
    print(*(f"{'OK' if ok else 'FAILED'} {what}" for ok, what in said), sep="\n")
    sys.exit(not all(ok for ok, _ in said))
