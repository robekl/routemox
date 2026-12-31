"""Devices that may not use the internet, for a while or until someone allows it again.

This is not a setting: it counts at once, without a trial, because it can only take the internet from one device, and
one click gives it back. Both routers keep the same list on their disks, so it survives a failover and a restart. The
firewall knows a device by its MAC address (see `_blocked` in generate/firewall.py).

For each MAC address, the newest entry counts, whichever router it comes from:

  n        its number: the time in milliseconds, or one more than the last number if that is higher
  at       when, in milliseconds, by the clock of the router where it was changed
  until    when it ends, in seconds by this router's own clock; None: when someone allows it again
  minutes  how long it was meant to last, or None
  allowed  True: this device may use the internet again. Kept for a while, or the other router would bring the old
           block back
  by, on   who changed it, and on which router
"""

import fcntl
import hashlib
import json
import time
from pathlib import Path

from routemox import health, settings
from routemox.generate.firewall import BLOCKED, BLOCKED_AT, LEARNED_SECONDS
from routemox.leases import valid
from routemox.machine import read_json, run, write

NAME = "blocked.json"
LOADED = "blocked-loaded.json"  # in memory: what the firewall has, so that a failure or the end of a pause is noticed
MOST = 200  # devices blocked at the same time
LONGEST_MINUTES = 7 * 24 * 60
# What no longer blocks anything is kept for so long. A router that was off for longer may bring an old block back.
KEEP_SECONDS = 30 * 86400


class Full(Exception):  # noqa: N818 - no error, but an answer
    """As many devices are blocked as the list has room for."""


def wanted(mac, minutes=None):
    """What someone asked for, checked: (MAC address, minutes or None)"""
    mac, problems = str(mac or "").strip().lower().replace("-", ":"), []
    if not settings.MAC.fullmatch(mac):
        problems.append(settings.Problem("mac", "bad-format"))
    elif int(mac[:2], 16) & 1:
        problems.append(settings.Problem("mac", "multicast-mac"))
    if minutes is not None and (type(minutes) is not int or not 1 <= minutes <= LONGEST_MINUTES):
        problems.append(settings.Problem("minutes", "out-of-range", f"1-{LONGEST_MINUTES}"))
    if problems:
        raise settings.SettingsError(problems)
    return mac, minutes


# ---- the list


def proper(mac, entry):
    def number(value, empty=False):
        return (empty and value is None) or (type(value) in (int, float) and value >= 0)

    return (
        isinstance(mac, str)
        and bool(settings.MAC.fullmatch(mac))
        and isinstance(entry, dict)
        and type(entry.get("n")) is int
        and number(entry["n"])
        and number(entry.get("at"))
        and number(entry.get("until"), empty=True)
        and number(entry.get("minutes"), empty=True)
        and (entry.get("until") is None) == (entry.get("minutes") is None)
        and isinstance(entry.get("allowed"), bool)
        and isinstance(entry.get("by"), str)
        and entry.get("on") in settings.ROUTERS
    )


def merge(*lists):
    """The newest entry for each device. Of two that are the same, the first, so that its time does not move."""
    found = {}
    for one in lists:
        for mac, entry in one.items() if isinstance(one, dict) else ():
            if proper(mac, entry):
                known = found.get(mac)
                if not known or (entry["n"], entry["on"]) > (known["n"], known["on"]):
                    found[mac] = {"until": None, "minutes": None, **entry}  # with what a later version may add
    return found


def saved(kept, running, now):
    """This router's list. With a full disk, the newest is only in memory."""
    return current(merge(*(read_json(folder / NAME, {}) for folder in (running, kept))), now)


def keep(devices, kept, running):
    """Returns whether it is on the disk. If not, it counts from memory."""
    file, data = kept / NAME, json.dumps(devices).encode()
    try:
        if not file.exists() or file.read_bytes() != data:
            write(file, data)
        (running / NAME).unlink(missing_ok=True)
        return True
    except OSError:
        write(running / NAME, data)
        return False


def over(entry, now):
    return entry["allowed"] or (entry["until"] is not None and entry["until"] <= now)


def in_force(devices, now):
    """{MAC address: its entry}, only what blocks a device now"""
    return {mac: entry for mac, entry in devices.items() if not over(entry, now)}


def current(devices, now):
    """Without what has not blocked anything for a long time. And no pause lasts longer than it was meant to, should
    this router's clock have gone back meanwhile."""
    return {
        mac: {**e, "until": None if e["until"] is None else min(e["until"], now + e["minutes"] * 60)}
        for mac, e in devices.items()
        if not over(e, now) or now - e["at"] / 1000 < KEEP_SECONDS
    }


def identity(devices):
    """The same for the same entries, whatever this router's clock says about their ends."""
    known = sorted((mac, e["n"], e["on"]) for mac, e in devices.items())
    return hashlib.sha256(json.dumps(known).encode()).hexdigest()[:12]


def give(devices, now):
    """For the other router, whose clock may differ: how long it still lasts, not when it ends."""

    def left(e):
        return None if e["until"] is None else max(0, round(e["until"] - now))

    return {mac: {**e, "until": left(e)} for mac, e in devices.items()}


def take(devices, now):
    """What the other router gave. `current` sees to it that it is not longer than it was meant to be."""
    found = {}
    for mac, e in devices.items() if isinstance(devices, dict) else ():
        number = isinstance(e, dict) and type(e.get("until")) in (int, float)
        found[mac] = {**e, "until": now + e["until"]} if number else e
    return found


# ---- the firewall


def kea():
    return health.kea("lease4-get-all").get("arguments", {}).get("leases", [])


def leased(site, leases, now):
    """[(MAC address, IPv4 address)], as far as the settings and the DHCP server know, and whether that one answered. It
    may be starting. The firewall also learns an address with the first packet that the device sends."""
    found = [(r.mac, str(r.address)) for r in site.reservations if r.mac and r.address]
    try:
        return found + [(d["mac"], d["address"]) for d in valid(site, leases(), now)], True
    except (OSError, ValueError, KeyError, AttributeError):
        return found, False


def load(site, kept, running, run=run, clock=time.time, leases=None):
    """Fill the firewall's sets with the list, all at once. Returns whether it worked. If not, the watch service tries
    again, and also when a pause has ended (`loaded`), so that no address of that device stays behind.

    The time that is left is worked out anew each time, because an element that is added again keeps its old time
    (measured, nftables 1.1.3). An address stays as long as its device's block, but not longer than the firewall keeps
    what it learned by itself, because the device may get another one."""
    # This can take a second, so before the lock. If a block comes in meanwhile, the address of its device is missing
    # here, and `complete` below may say otherwise: whoever changes the list loads it again after that.
    some = in_force(saved(kept, running, clock()), clock())
    known, complete = leased(site, leases or kea, clock()) if some else ([], False)
    with Lock(running):  # or a block that comes in between would be in the list, but not in the firewall
        now = clock()
        devices = saved(kept, running, now)
        keep(devices, kept, running)  # a pause that was too long, because the clock went back, is shorter from now on
        blocks = in_force(devices, now)
        script = [f"flush set inet routemox {name}" for name in (BLOCKED, *BLOCKED_AT.values())]
        left = {mac: None if e["until"] is None else max(1, round(e["until"] - now)) for mac, e in blocks.items()}
        at = {address: min(left[mac] or LEARNED_SECONDS, LEARNED_SECONDS) for mac, address in known if mac in left}
        for name, elements in ((BLOCKED, left), (BLOCKED_AT[4], at)):
            if elements:
                words = [f"{what} timeout {s}s" if s else what for what, s in sorted(elements.items())]
                script.append(f"add element inet routemox {name} {{ {', '.join(words)} }}")
        works = run("nft", "; ".join(script)).returncode == 0
        about = {"identity": identity(blocks) if works else None, "at": now, "complete": complete or not blocks}
        write(running / LOADED, json.dumps(about).encode())
        return works


def loaded(devices, running, now):
    """Does the firewall have what counts now, with every address that the DHCP server knows? And since not too long, or
    these addresses are gone."""
    file, blocks = read_json(running / LOADED, {}), in_force(devices, now)
    fresh = not blocks or 0 <= now - file.get("at", 0) < LEARNED_SECONDS / 2
    # without the file, nothing was ever loaded, and the sets are empty
    return file.get("identity", identity({})) == identity(blocks) and fresh and file.get("complete", True)


class Blocked:
    """The list of one router. The keyword arguments are replaced in tests."""

    def __init__(self, changes, *, run=None, clock=None, leases=None):
        self.changes, self.run, self.clock = changes, run or changes.run, clock or changes.clock
        self.kept, self.running, self.leases = changes.kept, changes.running, leases

    def read(self):
        return saved(self.kept, self.running, self.clock())

    def in_force(self):
        return in_force(self.read(), self.clock())

    def change(self, mac, by, minutes=None, allowed=False):
        """Block a device, for some minutes or for good, or allow it again. Asked twice, it changes nothing more, but
        what did not work the first time is tried again. Returns what did:

          works  the firewall of this router has it
          saved  it survives a restart of this router
          told   the other router knows. None if there is none"""
        with Lock(self.running):
            now, devices = self.clock(), self.read()
            known, blocks = devices.get(mac), in_force(devices, now)
            for_good = mac in blocks and known["until"] is None
            if mac not in blocks and not allowed and len(blocks) >= MOST:
                raise Full
            if (mac in blocks) if allowed else not (for_good and minutes is None):
                devices[mac] = {
                    "n": max(round(now * 1000), known["n"] + 1 if known else 0),
                    "at": round(now * 1000),
                    "until": None if allowed or minutes is None else now + minutes * 60,
                    "minutes": None if allowed else minutes,
                    "allowed": allowed,
                    "by": by,
                    "on": self.changes.router,
                }
            kept = keep(devices, self.kept, self.running)
        works = self.load()
        # without the lock: the other router may be asking this one at the same moment
        return {"works": works, "saved": kept, "told": self.tell()}

    def hear(self, theirs):
        """The other router's list. Returns this one's, with what is new in it."""
        with Lock(self.running):
            now, mine = self.clock(), self.read()
            both = current(merge(mine, take(theirs, now)), now)
            news = identity(both) != identity(mine)
            if news:
                keep(both, self.kept, self.running)
        if news:
            self.load()
        return give(both, now)

    def tell(self):
        """Give the other router this list and take over what is new in its own. Returns whether it answered. If not,
        the watch service sees that the two differ, see `look_after_blocked` in live.py."""
        if not self.changes.site().pair:
            return None
        try:
            theirs = self.changes.partner("blocked", {"devices": give(self.read(), self.clock())})["devices"]
        except (OSError, KeyError, TypeError):  # also one that runs an older version, which does not know the question
            return False
        self.hear(theirs)
        return True

    def load(self):
        return load(self.changes.site(), self.kept, self.running, self.run, self.clock, self.leases)


class Lock:
    """The page, the command line, a change of the settings and the other router's questions are different programs. In
    memory, so that it works with a full disk too."""

    def __init__(self, folder: Path):
        folder.mkdir(parents=True, exist_ok=True)
        self.file = (folder / "blocked.lock").open("w")

    def __enter__(self):
        fcntl.flock(self.file, fcntl.LOCK_EX)

    def __exit__(self, *_):
        self.file.close()
