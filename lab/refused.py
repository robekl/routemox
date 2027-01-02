"""The firewall log: what it says about a device that may not do something, and what a flood from the internet changes.
About 5 minutes, and up to 5 more shortly before a full hour.

  python3 -B lab/refused.py                 OTHER=HOST before it if router b is on another host

Run on the Proxmox host. The provider sends 200,000 packets with made-up addresses, inside the lab only. Each line
starts with OK or FAILED. At the end, the settings are as before, and the same router as before is active.
"""

import json
import re
import sys
import time

import changes
from changes import inside, keep, say, settings, state, until
from names import ACTIVE, COMMAND, GUEST, GUEST_GATEWAY, HOME, PROVIDER, ROUTERS

UNIT = "routemox-firewall-log"
MOST_MB = 20
FLOOD = 200_000
# Tries to open each [address, port], and waits for none
TRY = """
import json, socket, sys
for to, port in json.load(sys.stdin):
    s = socket.socket(socket.AF_INET6 if ":" in to else socket.AF_INET)
    s.settimeout(0.3)
    try: s.connect((to, port))
    except OSError: pass
    s.close()
"""
# UDP packets from 250 addresses that nobody has (RFC 5737). Over IPv4, UDP may go without a checksum (RFC 768), and
# conntrack would call TCP with a wrong one invalid, which the log leaves out
SEND = """
import random, socket, struct, sys
to, port, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
for n in range(count):
    head = struct.pack(">BBHHHBBH", 0x45, 0, 28, n & 65535, 0, 60, 17, 0) + bytes([192, 0, 2, n % 250])
    s.sendto(head + socket.inet_aton(to) + struct.pack(">HHHH", 1024 + n % 60000, port, 8, 0), (to, 0))
"""
READ = """
import json, sys
sys.path.insert(0, "/opt/routemox")
from routemox import firewall_log
print(json.dumps(firewall_log.read()))
"""


def lines(router, since):
    """[{what each line says}] of the log since then"""
    text = inside(ROUTERS[router], "journalctl", "-t", UNIT, "-o", "cat", "--since", f"@{since}")
    found = [line.split() for line in text.splitlines() if line.startswith(("BLOCKED ", "LEFT-OUT "))]
    return [{"what": words[0], **dict(w.split("=", 1) for w in words[1:])} for words in found]


def rights(router):
    """What the program may do: everything that is not 0"""
    pid = inside(ROUTERS[router], "systemctl", "show", "--value", "-p", "MainPID", UNIT).strip()
    about = inside(ROUTERS[router], "cat", f"/proc/{pid}/status")
    found = dict(re.findall(r"^(Cap(?:Inh|Prm|Eff|Amb)|NoNewPrivs|Uid):\s+(\S+)", about, re.M))
    good = len(found) == 6 and found["NoNewPrivs"] == "1" and found["Uid"] != "0"
    return good and not any(int(v, 16) for k, v in found.items() if k.startswith("Cap")), found


def counted(router):
    """What the firewall has blocked from the internet, also what it did not hand over"""
    said = inside(ROUTERS[router], "nft", "list", "counter", "inet", "routemox", "blocked_internet")
    return int(re.search(r"packets (\d+)", said)[1])


def tries(device, *places):
    inside(device, "python3", "-c", TRY, stdin=json.dumps(places))


def turn_on(router, internet):
    said = keep(router, {**settings(router), "firewall_log": {"enabled": True, "internet": internet}}, "firewall log")
    good = "KEPT" in said and until(15, lambda: all(rights(r)[0] for r in ROUTERS))
    time.sleep(2)
    return good


def main():
    here = next((r for r in ROUTERS if state(r).get("role") == ACTIVE), None)
    say(here is not None, f"router {here} is active")
    idle = "b" if here == "a" else "a"
    before = inside(ROUTERS[here], COMMAND, "history").splitlines()[-1].split()[0]
    home = inside(HOME, "hostname", "-I").split()[0]
    mac = inside(GUEST, "cat", "/sys/class/net/eth0/address").strip()
    wan = re.search(r"inet (\S+)/", inside(ROUTERS[here], "ip", "-4", "-o", "address", "show", "dev", "wan"))[1]
    try:
        say(turn_on(here, False), "the firewall log is on")
        for router in ROUTERS:
            good, found = rights(router)
            say(good, f"the program on router {router} has no rights {found}")
        start = int(time.time())
        tries(GUEST, [home, 22], [home, 22], [GUEST_GATEWAY, 22])
        inside(PROVIDER, "python3", "-c", SEND, wan, "22", "5")
        wanted = {("home", f"{home}:22"), ("router", f"{GUEST_GATEWAY}:22")}
        mine = lambda: {(f["to"], f["destination"]) for f in lines(here, start) if f.get("mac") == mac}  # noqa: E731
        say(until(10, lambda: mine() == wanted), f"it says what the guest's device tried: {mine()}")
        found = lines(here, start)
        say({f["reason"] for f in found if f.get("mac") == mac} == {"no-rule"}, "and why")
        say(counted(here) >= 5, f"{counted(here)} packets from the internet were blocked")
        say(not any(f["from"] == "internet" for f in found), "and are not in it")
        page = lambda: json.loads(inside(ROUTERS[here], "python3", "-B", "-c", READ))  # noqa: E731
        good = until(75, lambda: len(page().get("attempts", ())) >= len(wanted))
        about = page()
        say(good, f"the page gets it too, and that {about.get('internet')} packets from the internet were blocked")

        say(turn_on(here, True), "now with attempts from the internet")
        time.sleep(62)  # so that the firewall's first numbers are known
        if time.time() % 3600 > 3600 - 300:  # a new hour has room for new lines
            time.sleep(3600 - time.time() % 3600)
        before_flood = counted(here)
        start = int(time.time())
        inside(
            PROVIDER,
            "systemd-run",
            "--quiet",
            "--unit=rmx-flood",
            "--collect",
            "python3",
            "-c",
            SEND,
            wan,
            "23",
            str(FLOOD),
        )
        time.sleep(1)
        tries(GUEST, [home, 2222])
        say(
            until(10, lambda: any(f.get("destination") == f"{home}:2222" for f in lines(here, start))),
            "a device's attempt is in the log during a flood from the internet",
        )
        say(until(60, lambda: inside(PROVIDER, "systemctl", "is-active", "rmx-flood").strip() != "active"), "it ended")
        say(not state(here).get("failed"), "the router works as before")
        left = lambda: sum(int(f["packets"]) for f in lines(here, start) if f["what"] == "LEFT-OUT")  # noqa: E731
        came = counted(here) - before_flood
        say(came > FLOOD / 2, f"{came} of its {FLOOD} packets got to the firewall")
        shown = lambda: sum(int(f["packets"]) for f in lines(here, start) if f["from"] == "internet")  # noqa: E731
        until(240, lambda: shown() >= came * 0.99)
        seen = [f for f in lines(here, start) if f["what"] == "BLOCKED" and f["from"] == "internet"]
        say(0 < len(seen) <= 300, f"{len(seen)} lines about the flood")
        say(abs(shown() - came) <= came * 0.01, f"and {left()} packets were left out, {shown()} of {came} together")
        used = inside(ROUTERS[here], "systemctl", "show", "--value", "-p", "MemoryCurrent", UNIT).strip()
        used = round(int(used) / 1048576, 1) if used.isdigit() else None
        say(used is not None and used < MOST_MB, f"the program uses {used} MB")

        moved = inside(ROUTERS[here], COMMAND, "handover").split()[:1]
        say(moved == ["MOVED"] and until(20, lambda: state(idle).get("role") == ACTIVE), "a handover")
        start = int(time.time())
        tries(GUEST, [home, 23])
        good = until(10, lambda: any(f.get("mac") == mac for f in lines(idle, start)))
        say(good, f"router {idle} writes down what it blocks")
    finally:
        inside(PROVIDER, "systemctl", "stop", "rmx-flood")
        now = next((r for r in ROUTERS if state(r).get("role") == ACTIVE), here)
        inside(ROUTERS[now], COMMAND, "back", before)
        inside(ROUTERS[now], COMMAND, "confirm")
        if now != here:
            until(30, lambda: "MOVED" in inside(ROUTERS[now], COMMAND, "handover") or state(here).get("role") == ACTIVE)
    off = lambda r: inside(ROUTERS[r], "systemctl", "is-active", UNIT).strip() != "active"  # noqa: E731
    say(until(20, lambda: all(map(off, ROUTERS))), "the firewall log is off again")
    table = inside(ROUTERS[here], "nft", "list", "table", "inet", "routemox")
    say("jump log_" not in table and table, "and the firewall has no rule for it")
    say(not any(state(r).get("failed", True) for r in ROUTERS), "both routers are well")
    return 1 if changes.failed else 0


if __name__ == "__main__":
    sys.exit(main())
