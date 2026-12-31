"""DNS names for devices that get their address by DHCP: NAME.DOMAIN and the way back, on both routers.

Each router's DHCP server knows all leases, so each router does this for itself. The records are only in the running
Unbound: a restart or a reload forgets them, and they are put back a few seconds later.
"""

import contextlib
import re
import threading
import time
from pathlib import Path

from routemox import health
from routemox.blocklist import LOAD_SECONDS
from routemox.change import Refused
from routemox.generate import dns
from routemox.generate.dns import DHCP_NAME_SECONDS as TTL
from routemox.leases import owner, valid
from routemox.machine import run

LOOK_SECONDS = 2
FULL_SECONDS = 30  # also when nothing seems to have changed: leases end
NOT_THERE = 3  # NXDOMAIN (RFC 1035, section 4.1.1)
CONTROL_SECONDS = 60  # Unbound does not answer while it reads the blacklist
MOST_REMOVED = 100_000  # 55 MB (measured)

LEASES = "var/lib/kea/kea-leases4.csv"  # the DHCP server writes here at once, on both routers

# Browsers and Windows look for these by themselves and trust what answers, so no device may claim them (CERT VU#598349;
# Microsoft's DNS server blocks the first two, "global query block list").
NEVER = {"wpad", "isatap", "localhost"}


def label(name):
    """What a device calls itself, as one part of a DNS name, or None. The DHCP server has already put a hyphen for each
    byte that is not allowed."""
    plain = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:63].strip("-")
    return plain if plain and plain not in NEVER else None


def holders(site, leases, now):
    """{name: device}. If several have the same name, the network that comes first in the settings wins, so a guest
    cannot take the name of a device that is at home, not even with its MAC address: every lease counts, and not one for
    each device. In one network, it is the device that asked for its address last. A name from the settings is never
    given away. A device with a reservation for its name only gets that one, in the network of the reservation."""
    wanted = site.dhcp_names
    order = {n: i for i, n in enumerate(site.networks) if wanted.enabled and n not in wanted.networks_left_out}
    taken, result, asked = dns.local_names(site), {}, []
    for d in sorted(valid(site, leases, now), key=lambda d: (-d["seen"], d["mac"])):
        r = owner(site, d)
        if r is None:
            asked += [d] if d["network"] in order else []
        elif r.address is None and r.network == d["network"]:
            result.setdefault(r.name, d)
    for d in sorted(asked, key=lambda d: (order[d["network"]], -d["seen"], d["mac"])):
        name = label(d["name"])
        if name and name not in taken:
            result.setdefault(name, d)
    return result


def records(site, leases, now):
    """{(owner, type, value)}"""
    out = set()
    for name, d in holders(site, leases, now).items():
        full = f"{name}.{site.domain}."
        out |= {(full, "A", d["address"]), (backwards(d["address"]), "PTR", full)}
    return out


def backwards(address):
    return ".".join(reversed(address.split("."))) + ".in-addr.arpa."


def parse(text):
    """{(owner, type, value): seconds} from "unbound-control list_local_data\""""
    found = {}
    for line in text.splitlines():
        words = line.split()
        if len(words) == 5 and words[1].isdecimal():
            found[words[0].lower(), words[3], words[4].lower()] = int(words[1])
    return found


def difference(wanted, there):
    """What to take away and what to add, as lines for Unbound. Only records with our TTL are ours. Whatever the
    settings say about a name or an address stays, and counts more than what a device calls itself."""
    fixed = {owner for (owner, _, _), seconds in there.items() if seconds != TTL}
    ours = {r for r, seconds in there.items() if seconds == TTL}
    wanted = {r for r in wanted if r[0] not in fixed}
    # By name, with everything it has: after taking away single records, the name would still exist, without an address
    # (remote.c, 1.26.3). Beside a record from the settings that is right.
    gone = {owner for owner, _, _ in ours - wanted} - fixed
    beside = {line(r) for r in ours if r[0] in fixed}
    return gone | beside, {line(r) for r in wanted if r[0] in gone or r not in ours}


def line(record):
    owner, kind, value = record
    return f"{owner} {TTL} IN {kind} {value}"


class Names(threading.Thread):
    """Beside the watch service, which never waits for it: Unbound may take a while to answer."""

    def __init__(
        self, site, leases, run=run, root=Path("/"), clock=time.time, code=health.code, lock=contextlib.nullcontext
    ):
        """leases: a function that asks the DHCP server, and may raise OSError or ValueError. code: asks for a name.
        lock: for as long as no settings may be put into effect."""
        super().__init__(daemon=True)
        self.site, self.ask, self.control, self.clock, self.code = site, leases, run, clock, code
        self.file = root / LEASES
        self.root, self.lock = root, lock
        self.leases = None  # nobody has said yet
        self.removed = 0  # since Unbound last read its files
        self.mark, self.at, self.said = None, 0, None
        self.example = None  # one of the names that Unbound has from here

    def run(self):
        while True:
            self.look()
            time.sleep(LOOK_SECONDS)

    def look(self):
        now = self.clock()
        try:
            mark = self.file.stat().st_mtime_ns if self.file.exists() else 0
            if mark != self.mark or not 0 <= now - self.at < FULL_SECONDS or self.forgotten():
                if self.put(now):
                    self.mark, self.at = mark, now
            self.said = None
        except Exception as error:  # noqa: BLE001 - nothing here may stop the thread
            words = f"names: {type(error).__name__} {error}"
            if words != self.said:  # not every time
                print(words, flush=True)
            self.said = words

    def forgotten(self):
        """After a restart or a reload. Asking for one name costs next to nothing."""
        return self.example is not None and self.code(self.example) == NOT_THERE

    def put(self, now):
        """Returns whether the DHCP server answered. If not, the leases from before count until they end, and without
        any from before, Unbound keeps what it has."""
        answered = True
        if self.site.dhcp_names.enabled or any(r.address is None for r in self.site.reservations):
            try:
                self.leases = self.ask()
            except (OSError, ValueError):
                answered = False
                if self.leases is None:
                    return False
        if self.removed >= MOST_REMOVED:
            with contextlib.suppress(Refused):  # settings are being changed: next time
                self.reload()
        there = parse(self.unbound("list_local_data"))
        wanted = records(self.site, self.leases or [], now)
        gone, new = difference(wanted, there)
        if gone:
            self.unbound("local_datas_remove", sorted(gone))
        if new:
            self.unbound("local_datas", sorted(new))
        self.removed += len(gone)
        self.example = next((owner.rstrip(".") for owner, kind, _ in sorted(wanted) if kind == "A"), None)
        return answered

    def reload(self):
        """Unbound never gives back the memory of a record that was taken away, until it reads its files again
        (localzone.c, "no memory recycling"). Without this, a device that says another name all the time could use up
        the memory."""
        with self.lock(), health.dns_is_loading(LOAD_SECONDS, self.root):  # or it could read a file not yet tested
            self.unbound("reload_keep_cache")
            self.unbound("status")  # answers when it is done
        self.removed = 0

    def unbound(self, command, given=()):
        done = self.control("unbound-control", command, seconds=CONTROL_SECONDS, given="".join(f"{g}\n" for g in given))
        if done.returncode != 0:
            raise OSError((done.stderr or done.stdout).strip())
        return done.stdout
