"""The journal of both routers on a syslog server: rsyslog on the device at home, with the configuration of the guide.
About 2 minutes.

  python3 -B lab/journal.py                 OTHER=HOST before it if router b is on another host

Run on the Proxmox host. Messages with a number are written on both routers, while the server is there, while it is
away and a router restarts, during a handover, and while it has another certificate. Each line starts with OK or
FAILED. At the end, the settings are as before, and the same router as before is active.
"""

import re
import subprocess
import sys
import time
from pathlib import Path

import changes
from changes import inside, keep, say, settings, state, until
from drill import pct
from names import ACTIVE, COMMAND, HOME, IDLE, ROUTERS

GUIDE = Path(__file__).resolve().parents[1] / "docs/reference/monitoring.md"
FOLDER, TLS, LOGS = "/etc/rsyslog.d", "/etc/rsyslog.d/tls", "/var/log/routemox"
UNIT, SERVER, MARK = "routemox-logs", "rmx-rsyslog", "routemox-lab-message"
MOST_MB = 40


def guide(begins):
    """The part of the guide between ``` that has these words: so the guide is tested too"""
    parts = re.findall(r"```\w*\n(.*?)```", GUIDE.read_text(), re.S)
    return next(p for p in parts if begins in p)


def serve():
    install = "command -v rsyslogd || { apt-get -qy update && apt-get -qy install --no-install-recommends rsyslog; }"
    inside(HOME, "sh", "-c", f"{install}; apt-get -qy install --no-install-recommends rsyslog-openssl")
    inside(HOME, "sh", "-c", f"mkdir -p {TLS}; rm -rf {LOGS}; mkdir {LOGS}")
    inside(HOME, "sh", "-c", f"cat >{FOLDER}/routemox.conf", stdin=guide('module(load="imtcp"'))
    certificate()


def server(on):
    """Apart from the device's own rsyslog, whose socket for local messages would start it again. True if it is so."""
    if on:
        command = ("rsyslogd", "-n", "-i", "NONE", "-f", f"{FOLDER}/routemox.conf")
        inside(HOME, "systemd-run", "--quiet", "--collect", f"--unit={SERVER}", *command)
    else:
        inside(HOME, "systemctl", "stop", SERVER)
    return until(10, lambda: ("6514" in inside(HOME, "ss", "-ltn")) == on)


def certificate():
    inside(HOME, "sh", "-c", f"cd {TLS} && {guide('openssl req -x509')}")
    server(False)
    server(True)


def arrived(router):
    """The numbers of the messages from this router, in the order in which they came"""
    text = inside(HOME, "sh", "-c", f"cat {LOGS}/routemox-{router}.* 2>/dev/null")
    return [int(n) for n in re.findall(rf"{MARK} (\d+)\b", text)]


def write(first, last):
    """On both routers"""
    for ct in ROUTERS.values():
        inside(ct, "sh", "-c", f"for n in $(seq {first} {last}); do echo {MARK} $n; done | systemd-cat -t rmx-lab")


def complete(last, seconds=20):
    return until(seconds, lambda: all(set(range(1, last + 1)) <= set(arrived(r)) for r in ROUTERS))


def sending(router):
    return state(router).get("sending") or {}


def main():
    here = next((r for r in ROUTERS if state(r).get("role") == ACTIVE), None)
    say(here is not None, f"router {here} is active")
    idle = "b" if here == "a" else "a"
    before = inside(ROUTERS[here], COMMAND, "history").splitlines()[-1].split()[0]
    serve()
    address = inside(HOME, "hostname", "-I").split()[0]
    write(900_001, 900_003)  # before it is on: these must not be sent
    on = {"enabled": True, "server": address, "certificate": inside(HOME, "cat", f"{TLS}/server.crt")}
    try:
        said = keep(here, {**settings(here), "logs": on}, "logs")
        say("KEPT" in said, f"logs are on: {said.split()[:2]}")
        good = until(20, lambda: all(sending(r) and not sending(r)["problem"] for r in ROUTERS))
        say(good, "both routers are connected, and accept a certificate for another name that was compared")
        write(1, 300)
        say(complete(300), "300 messages of each router have arrived")
        say(all(max(arrived(r)) < 900_000 for r in ROUTERS), "and nothing from before")
        for router, ct in ROUTERS.items():
            used = inside(ct, "systemctl", "show", "--value", "-p", "MemoryCurrent", UNIT).strip()
            used = round(int(used) / 1048576, 1) if used.isdigit() else None
            say(used is not None and used < MOST_MB, f"the program on router {router} uses {used} MB")

        say(server(False), "the server is off")
        write(301, 600)
        inside(ROUTERS[idle], "journalctl", "--sync")
        subprocess.run(pct("reboot", ROUTERS[idle]), capture_output=True, check=False)
        say(until(40, lambda: state(idle).get("role") == IDLE), f"router {idle} restarted before they were sent")
        say(
            until(20, lambda: all(sending(r).get("problem") for r in ROUTERS)),
            "the page says that nothing is sent",
        )
        say(not any(state(r).get("failed") for r in ROUTERS), "the routers mind nothing")
        say(server(True), "the server is back")
        say(complete(600, 75), "what it missed has arrived, also from before the restart")
        text = inside(HOME, "sh", "-c", f"cat {LOGS}/routemox-{idle}.*")
        # only the notice about that has no process ID: no program wrote it
        say(f" {UNIT} " not in text and f" {UNIT}[" in text, "and nobody says that something is missing")

        said = inside(ROUTERS[here], "systemd-run", "--quiet", "--unit=rmx-lab-writes", "sh", "-c", writes(601, 900))
        moved = inside(ROUTERS[here], COMMAND, "handover").split()[:1]
        say(moved == ["MOVED"], f"a handover while router {here} writes {said}")
        good = until(30, lambda: set(range(601, 901)) <= set(arrived(here)))
        say(good, f"no message of router {here} is missing")
        twice = {r: len(arrived(r)) - len(set(arrived(r))) for r in ROUTERS}
        print(f"   came twice: {twice}")

        certificate()
        good = until(75, lambda: all(sending(r).get("problem") == "wrong-certificate" for r in ROUTERS))
        say(good, "with another certificate, nothing is sent any more")
        count = {r: len(arrived(r)) for r in ROUTERS}
        write(901, 910)
        time.sleep(3)
        say({r: len(arrived(r)) for r in ROUTERS} == count, "really nothing")
        on["certificate"] = inside(HOME, "cat", f"{TLS}/server.crt")
        said = keep(idle, {**settings(idle), "logs": on}, "new certificate")
        arrives = lambda: all(set(range(901, 911)) <= set(arrived(r)) for r in ROUTERS)  # noqa: E731
        say("KEPT" in said and until(30, arrives), "once it was compared, everything arrives")
    finally:
        server(False)
        now = next((r for r in ROUTERS if state(r).get("role") == ACTIVE), here)
        inside(ROUTERS[now], COMMAND, "back", before)
        inside(ROUTERS[now], COMMAND, "confirm")
        inside(
            HOME,
            "sh",
            "-c",
            f"rm -rf {TLS} {LOGS} {FOLDER}/routemox.conf",
        )
        if now != here:
            until(30, lambda: "MOVED" in inside(ROUTERS[now], COMMAND, "handover"))
    off = until(
        15, lambda: not any("active" == inside(ct, "systemctl", "is-active", UNIT).strip() for ct in ROUTERS.values())
    )
    say(off, "turned off, the program has ended")
    left = [inside(ct, "sh", "-c", "ls /var/lib/routemox-logs/").split() for ct in ROUTERS.values()]
    say(left == [[], []], f"and its place is forgotten {left}")
    return 1 if changes.failed else 0


def writes(first, last):
    return f"for n in $(seq {first} {last}); do echo {MARK} $n | systemd-cat -t rmx-lab; sleep 0.02; done"


if __name__ == "__main__":
    sys.exit(main())
