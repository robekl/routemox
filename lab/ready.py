"""Does the lab have everything that the tests need? Run it before a test; lab/run.py does so by itself.

  python3 -B lab/ready.py            say what is not as it should be. Changes nothing. About 10 s
  python3 -B lab/ready.py repair     also put right what can be: the provider, devices without an address, the settings

Run on the Proxmox host, with OTHER=HOST before it if router b is on another host. Each line starts with OK or FAILED.

A test that needs something new from the lab gets it here and in lab/lab.py, never by hand: then the next one who runs
the test has it too, and a lab that an older version set up is noticed.
"""

import contextlib
import fcntl
import functools
import ipaddress
import json
import re
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from drill import TARGETS, pct
from names import (
    ACTIVE,
    COMMAND,
    GUEST,
    GUEST_NET,
    HOME,
    HOME_NET,
    IDLE,
    INSIDE,
    PROVIDER,
    ROUTERS,
    SYNC,
    WAN,
    WAN_MAC,
    answers,
    mine,
)

import lab
from routemox import settings as meaning

LOCK = "/run/routemox-lab.lock"
NAMES = {
    PROVIDER: "rmx-provider",
    HOME: "rmx-home",
    GUEST: "rmx-guest",
    **{number: f"routemox-{router}" for router, number in ROUTERS.items()},
}
FRESH_SECONDS = 3
RELEASE = "https://deb.debian.org/debian/dists/{}/Release"


def run(*command, stdin=None):
    """(did it work, what it printed)"""
    done = subprocess.run(command, input=stdin, capture_output=True, text=stdin is None, check=False)
    return done.returncode == 0, done.stdout


def inside(container, *command):
    return run(*pct("exec", container, *command))


def at_once(work, *items):
    """What `work` returns for each. A call of `pct` takes a second, and several together not longer."""
    with ThreadPoolExecutor(8) as pool:
        return list(pool.map(work, *items))


@contextlib.contextmanager
def alone():
    """Only one at a time changes something in the lab. BlockingIOError: another one does."""
    with open(LOCK, "w") as lock:  # noqa: PTH123
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


# ---- each looks at one thing, and returns what is wrong: nothing if all is well


def containers():
    return [one for found in at_once(container, NAMES, NAMES.values()) for one in found]


def container(number, name):
    wrong = []
    known, config = run(*pct("config", number))
    if not known or f"hostname: {name}" not in config.splitlines():
        wrong.append(
            f"container {number} is not {name}: make the lab with lab/lab.py up, and the routers with ./install"
        )
    elif number in ROUTERS.values() and not in_the_lab(config):  # a real one has the same name
        wrong.append(f"container {number} has a card outside the lab's networks: it is not the lab's router")
    elif "running" not in run(*pct("status", number))[1]:
        wrong.append(f"{name} is off: {' '.join(pct('start', number))}")
    return wrong


def in_the_lab(config):
    bridges = set(re.findall(r"\bbridge=([^,\s]+)", config))
    return INSIDE in bridges and bridges <= {INSIDE, WAN, SYNC}


def provider():
    """As lab.py of this version sets it up, and not of an older one or as a test left it."""
    texts = at_once(lambda path: inside(PROVIDER, "cat", path)[1], lab.PROVIDER_FILES)
    states = at_once(lambda s: inside(PROVIDER, "systemctl", "is-active", s)[1].strip(), lab.PROVIDER_SERVICES)
    wrong = [
        f"the provider's {path} is not the one of this version"
        for (path, text), now in zip(lab.PROVIDER_FILES.items(), texts, strict=True)
        if now != text
    ]
    wrong += [
        f"the provider's {service} does not run"
        for service, state in zip(lab.PROVIDER_SERVICES, states, strict=True)
        if state != "active"
    ]
    routes = json.loads(inside(PROVIDER, "ip", "-6", "-json", "route", "show")[1] or "[]")
    there = ipaddress.ip_address(lab.link_local(WAN_MAC))
    routes = [r for r in routes if "gateway" in r and r["dst"] != "default"]
    ways = [ipaddress.ip_network(r["dst"]) for r in routes if ipaddress.ip_address(r["gateway"]) == there]
    if not any(ipaddress.ip_network(lab.BLOCKS).subnet_of(way) for way in ways):
        wrong.append(f"the provider has no route to {lab.BLOCKS}, so nothing comes back to another IPv6 block")
    return wrong


def devices():
    return [one for found in at_once(device, (HOME, GUEST), (HOME_NET, GUEST_NET)) for one in found]


def device(number, net):
    wrong = []
    cards = json.loads(inside(number, "ip", "-json", "address", "show", "dev", "eth0")[1] or "[{}]")
    have = [a["local"] for a in cards[0].get("addr_info", []) if a.get("scope") == "global"]
    if not any(a.startswith(f"{net}.") for a in have):
        wrong.append(f"{NAMES[number]} has no IPv4 address of its network")
    if not any(ipaddress.ip_address(a) in ipaddress.ip_network(lab.BLOCK) for a in have if ":" in a):
        wrong.append(f"{NAMES[number]} has no IPv6 address of the provider's block")
    pings = at_once(lambda v: inside(number, "ping", f"-{v}", "-c", "2", "-W", "2", "-q", TARGETS[v])[0], TARGETS)
    for version, answered in zip(TARGETS, pings, strict=True):
        if not answered:
            wrong.append(f"{NAMES[number]} does not reach the pretend internet over IPv{version}")
    return wrong


def routers():
    states, ages, builds, wrong = {}, {}, set(), []
    look = "date +%s.%N && cat /run/routemox/status.json"  # its own clock: the one of this host may be another one
    for router, number in ROUTERS.items():
        try:
            now, _, said = inside(number, "sh", "-c", look)[1].partition("\n")
            states[router] = state = json.loads(said)
            ages[router] = float(now) - state["at"]
        except (ValueError, KeyError):
            return [f"router {router} says nothing"]
        builds.add(inside(number, "cat", "/opt/routemox/BUILD")[1])
    for router, state in states.items():
        for bad, what in (
            (ages[router] > FRESH_SECONDS, "has not looked at itself lately"),
            (state.get("failed") != [], f"has a fault: {state.get('failed')}"),
            (state.get("unconfirmed") is not False, "waits for a change to be confirmed"),
            (state.get("leases") != "hot-standby", "does not sync its leases"),
            (state.get("maintenance", {}).get("router"), "is in maintenance, or the other one is"),
        ):
            if bad:
                wrong.append(f"router {router} {what}")
    if {s.get("role") for s in states.values()} != {ACTIVE, IDLE}:
        wrong.append("not exactly one router is active")
    if len(builds) > 1:
        wrong.append("the routers have different programs")
    if len({s.get("settings") for s in states.values()}) > 1:
        wrong.append("the routers have different settings")
    return wrong


def settings():
    """Those of the installation. What an earlier test or a try by hand left changes what the next one measures."""
    try:
        now = json.loads(inside(ROUTERS["a"], COMMAND, "settings")[1])
    except ValueError:
        return ["router a does not tell its settings"]
    place = mine()
    fresh = [answers(setup, place)["site"] for setup in ((2, 3, 4) if "other" in place else (2,))]
    now, *fresh = (meaning.complete(meaning.trim(one)) for one in (now, *fresh))  # an undo writes the defaults too
    return [] if any(meaning.same(now, one) for one in fresh) else ["the settings are not those of the installation"]


@functools.cache
def newest(codename):
    """The newest point release of this Debian version, or None: testing has no number."""
    with urllib.request.urlopen(RELEASE.format(codename), timeout=10) as answer:  # noqa: S310
        found = re.search(r"^Version: (\S+)$", answer.read(4096).decode(), re.M)
    return found and found[1]


def behind():
    """{container: what is wrong} for each that does not have the newest point release of Debian."""
    look = ". /etc/os-release; echo $VERSION_CODENAME; cat /etc/debian_version"
    found = {}
    for number, said in zip(NAMES, at_once(lambda n: inside(n, "sh", "-c", look)[1].split(), NAMES), strict=True):
        if len(said) != 2:  # noqa: PLR2004
            found[number] = f"{NAMES[number]} does not say which Debian it has"
        elif (wanted := newest(said[0])) not in (None, said[1]):
            found[number] = f"{NAMES[number]} has Debian {said[1]}, and {wanted} is out"
    return found


def debian():
    """A result on an older point release does not count: nobody runs that."""
    try:
        return list(behind().values())
    except OSError as error:
        return [f"Debian does not tell its newest version: {error}"]


LOOKS = (containers, debian, provider, routers, settings, devices)


def problems():
    """Everything that is wrong. Without the containers, there is nothing else to look at."""
    found = containers()
    return found or [one for wrong in at_once(lambda look: look(), LOOKS[1:]) for one in wrong]


# ---- putting right


def active():
    return next((n for n in ROUTERS.values() if inside(n, "cat", "/run/routemox/role")[1].strip() == ACTIVE), None)


def repair():
    """Only after `containers` has found nothing: then all five are the lab's."""
    with contextlib.suppress(OSError):
        for number in behind():
            if number not in ROUTERS.values():  # `debian` tells about them: an update restarts what the tests measure
                run(*pct("exec", number, "sh", "-c", lab.UPGRADE))
                run(*pct("reboot", number))
    if provider():
        step = lab.provider_settings(None)
        run(*step.command, stdin=step.stdin)
        inside(PROVIDER, "systemctl", "daemon-reload")
        inside(PROVIDER, "systemctl", "restart", *lab.PROVIDER_SERVICES)
        time.sleep(3)
        if now := active():  # the block may be another one now
            inside(now, "networkctl", "reconfigure", "wan")
    if settings() and (now := active()):  # without an active router, this stays, and is said at the end
        inside(now, COMMAND, "back", "1")
        inside(now, COMMAND, "confirm")
    if not calm(30):
        for number in (HOME, GUEST):  # they ask for addresses again
            run(*pct("reboot", number))
        calm(40)


def calm(seconds):
    """Wait until the routers and the devices are well. Did that come?"""
    end = time.time() + seconds
    while routers() or devices():
        if time.time() > end:
            return False
        time.sleep(2)
    return True


def main():
    if sys.argv[1:] not in ([], ["repair"]):
        sys.exit(__doc__)
    found = problems()
    if found and sys.argv[1:] and not containers():
        print(*(f"to repair: {one}" for one in found), sep="\n")
        try:
            with alone():
                repair()
        except BlockingIOError:
            print("FAILED a test is running, and a repair would disturb it")
            return True
        found = problems()
    print(*([f"FAILED {one}" for one in found] or ["OK the lab is ready"]), sep="\n")
    return bool(found)


if __name__ == "__main__":
    sys.exit(main())
