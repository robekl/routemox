"""mDNS between two networks: a made-up phone at home and a made-up printer at the guests'. About a minute.

  python3 -B lab/discovery.py                 OTHER=HOST before it if router b is on another host

Run on the Proxmox host. The responses are not real DNS messages, only their first bytes are right. Each line starts
with OK or FAILED. At the end, the settings are as before, and the other router is active.
"""

import copy
import json
import subprocess
import sys
import time

import changes
from changes import inside, keep, say, settings, state, until
from drill import pct
from names import ACTIVE, COMMAND, GUEST, HOME, ROUTERS

# Sends each message once and prints what came: [text, address of the sender, TTL].
DEVICE = """
import json, socket, struct, sys, time
four, seconds, messages = sys.argv[1] == "4", float(sys.argv[2]), json.loads(sys.argv[3])
index = socket.if_nametoindex("eth0")
s = socket.socket(socket.AF_INET if four else socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("", 5353))
if four:
    group = socket.inet_aton("224.0.0.251") + struct.pack("@4si", bytes(4), index)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, group)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
    s.setsockopt(socket.IPPROTO_IP, 12, 1)  # IP_RECVTTL
else:
    group = socket.inet_pton(socket.AF_INET6, "ff02::fb") + struct.pack("@I", index)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, group)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
time.sleep(1)
for kind, text, to in messages:
    body = bytes((0, 0, 0x84, *bytes(9))) + text.encode()
    if kind == "query":  # one question that wants an answer to itself alone, and something it knows already
        body = bytes((0, 0, 0, 0, 0, 1, 0, 1, *bytes(4))) + bytes([len(text)]) + text.encode()
        body += bytes((0, 0, 255, 0x80, 1)) + b"lab known"
    s.sendto(body, (to or ("224.0.0.251" if four else "ff02::fb"), 5353))
end, got = time.time() + seconds, []
while (left := end - time.time()) > 0:
    s.settimeout(left)
    try:
        data, more, _, sender = s.recvmsg(9000, 100)
    except TimeoutError:
        break
    ttl = int.from_bytes(more[0][2], "little") if more else None
    start = 12 if data[2] & 0x80 else 13
    got.append([data[start:].split(bytes(1))[0].decode("ascii", "replace"), sender[0], ttl, b"known" in data])
print(json.dumps(got))
"""
RIGHT = [["answer"], ["question"]]


def talk(version, phone, printer):
    """Both at the same time. Returns what each of them heard from the other one."""
    jobs = []
    for container, messages in ((HOME, phone), (GUEST, printer)):
        command = pct("exec", container, "python3", "-c", DEVICE, str(version), "3", json.dumps(messages))
        jobs.append(subprocess.Popen(command, stdout=subprocess.PIPE, text=True))
    found = [json.loads(j.communicate()[0] or "[]") for j in jobs]
    return [[m for m in got if m[0].startswith("lab ")] for got in found]


def ask(version=4):
    """Which kinds of messages arrived at the phone and at the printer, and with which TTL"""
    mark = str(time.time())
    phone = [("query", f"lab question {mark}", None), ("response", f"lab secret {mark}", None)]
    printer = [("response", f"lab answer {mark}", None), ("query", f"lab curious {mark}", None)]
    heard = talk(version, phone, printer)
    say(not any(m[3] for got in heard for m in got), "queries carry only questions")
    return [sorted(m[0].split()[1] for m in got) for got in heard], {m[2] for got in heard for m in got}


def main():
    here = next((r for r in ROUTERS if state(r).get("role") == ACTIVE), None)
    if not say(here is not None, f"router {here} is active"):
        return 1
    before, other = settings(here), next(r for r in ROUTERS if r != here)
    try:
        found, _ = ask()
        say(found == [[], []], f"off: nothing passes {found}")
        new = copy.deepcopy(before)
        new["networks"]["home"]["can_reach"] = ["guest"]
        new["mdns"] = {"enabled": True, "networks": ["home", "guest"]}
        said = keep(here, new, "Device discovery")
        say("KEPT" in said, f"settings: {said.split()[:3]}")
        for version in (4, 6):
            found, ttl = ask(version)
            say(found == RIGHT, f"IPv{version}: the phone finds the printer, and not the reverse {found}")
            if version == 4:
                say(ttl == {255}, f"TTL: {ttl}")
        used = inside(ROUTERS[here], "systemctl", "show", "routemox-mdns", "-P", "MemoryCurrent").strip()
        say(used.isdecimal(), f"memory: {int(used) / 2**20 if used.isdecimal() else used} MB")
        said = inside(ROUTERS[here], COMMAND, "handover").strip()
        say(said.startswith("MOVED"), f"hand over: {said}")
        found, _ = ask()
        say(found == RIGHT, f"after it, router {other} does the same {found}")
        say(until(60, lambda: state(other).get("leases") == "hot-standby"), "both are in step")
    finally:
        now = next(r for r in ROUTERS if state(r).get("role") == ACTIVE)
        if settings(now) != before:
            say("KEPT" in keep(now, before, "As before"), "the settings are as before")
    return 1 if changes.failed else 0


if __name__ == "__main__":
    sys.exit(main())
