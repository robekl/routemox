"""The DNS blacklist: getting the list, checking it, and giving it to Unbound.

Only the active router has the internet, so it fetches the list, and the other one copies it over the link. Whatever
goes wrong, the last good list stays in use. The list is someone else's and under GPL-3.0, so Routemox holds no copy.
"""

import base64
import contextlib
import fcntl
import gzip
import hashlib
import ipaddress
import json
import os
import re
import time
import zlib
from pathlib import Path

from routemox import download, health, lookup
from routemox.download import Useless
from routemox.generate.dns import (
    DNS_OVER_TLS_PORT,
    LIST_FILE,
    LIST_ZONE,
    PRIVATE,
    always_allowed,
    decides,
    parents,
    topmost,
    zone,
)
from routemox.link import Unreachable
from routemox.machine import read_json, replace, run, write
from routemox.settings import BLOCKABLE, DNS_SERVICES, LIST_URL

STATE = "var/lib/routemox/blocklist.json"
LOCK = "run/routemox/blocklist-lock"
DAY = 86400
RETRY_SECONDS = 3600  # after a failure, while an older list is in use
FIRST_SECONDS = 300  # the same without any list
COPY_SECONDS = 60  # between two tries to copy it from the other router
# The list had 71,000 names in 4 million bytes in December 2026, and Unbound needs 83 MB for it. With 1.9 million names
# it would need the whole container (measured).
LARGEST = 15_000_000  # bytes
LEAST_NAMES, MOST_NAMES = 10_000, 300_000
SHRINK = 0.5  # a list with fewer names than this part of the last one is probably damaged
BELIEVE_SECONDS = 14 * DAY  # after so long, a much smaller list is probably meant
LOAD_SECONDS = 60  # it takes 1.3 s (measured); a slow host may need several times that
LOOK_UP_SECONDS = 10  # no more questions about a name after that: the page gives up after 20


def usable(name):
    """More than one part, so that no list can block everything that ends in "com"."""
    return "." in name and BLOCKABLE.fullmatch(name) is not None


def names(text):
    """The names that a policy zone answers as not existing, and nothing else that is in it. Such a zone could also send
    a name to another address, or say who may ask at all (Unbound's documentation, Response Policy Zones)."""
    found, lines = set(), 0
    for line in text.splitlines():
        words = line.split()
        if len(words) >= 3 and words[-2:] == ["CNAME", "."]:
            lines += 1
            name = words[0].lower().removeprefix("*.")
            if usable(name):
                found.add(name)
    said = re.search(r"^; Entries: (\d+)$", text, re.M)
    if said and lines < int(said[1]):
        raise Useless("cut-off")
    return sorted(topmost(found))


def check(found, before, now):
    """before: what is known about the list in use."""
    if len(found) < LEAST_NAMES:
        raise Useless("too-small")
    if len(found) > MOST_NAMES:
        raise Useless("too-large")
    recent = 0 <= now - before.get("at", 0) < BELIEVE_SECONDS
    if len(found) < SHRINK * before.get("names", 0) and recent:
        raise Useless("shrunk")


def fetch():
    return download.fetch(LIST_URL, LARGEST)


def due(state, now, active, online, theirs=None, kept=False):
    """Is it time to get a list? theirs: the id of the one that the active router uses, if this is the other one.
    kept: one is on the disk."""
    waited = now - state.get("asked", 0)
    if kept and not state.get("id") and waited >= FIRST_SECONDS:
        return True  # it only has to be read again, and that works without the internet too
    if not active:
        return bool(theirs) and theirs != state.get("id") and waited >= COPY_SECONDS
    if not online:
        return False
    if not state.get("id"):
        return waited >= FIRST_SECONDS
    fresh = 0 <= now - state.get("at", 0) < DAY  # a date in the future comes from a wrong clock
    return not fresh and waited >= RETRY_SECONDS


class Blocklist:
    """The keyword arguments are replaced in tests."""

    def __init__(self, changes, *, fetch=fetch, run=run, clock=time.time):
        self.changes, self.root = changes, changes.root
        self.fetch, self.run, self.clock = fetch, run, clock
        self.file = self.root / LIST_FILE.lstrip("/")
        self.last = self.file.with_suffix(".last")  # the last one that Unbound took, while it is given another one

    def state(self):
        """{"id": of the list that Unbound has, or None, "names": how many, "at": when it was made or last checked,
        "asked": the last try, "problem"}"""
        return read_json(self.root / STATE, {})

    def keep(self, **news):
        write(self.root / STATE, json.dumps({**self.state(), **news}).encode())

    def renew(self, active):
        """Get the newest list. Returns why that did not work, or None."""
        lock = self.root / LOCK
        lock.parent.mkdir(parents=True, exist_ok=True)
        with lock.open("w") as file:
            try:
                fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return "busy"
            try:
                self.keep(asked=int(self.clock()))
                self.get(active)
                return None
            except Useless as error:
                problem = str(error)
            except OSError as error:
                print(f"{type(error).__name__} {error}", flush=True)
                problem = "not-saved"
            with contextlib.suppress(OSError):  # a full disk; the watch service remembers when it asked
                self.keep(problem=problem)
            return problem

    def get(self, active):
        if not self.state().get("id") and self.again():
            return
        before, now = self.state(), int(self.clock())
        if active:
            found, at = names(self.fetch()), now
            check(found, before, now)
        else:
            found, at = self.copy(now)
            check(found, {}, now)  # not against the last one here: the other router has done that already
        here = identity(found)
        if here != before.get("id") or not self.file.exists():
            self.load(zone(found, at), before.get("id"))
        self.keep(id=here, names=len(found), at=at, problem=None)
        self.last.unlink(missing_ok=True)  # not earlier: until now, nothing said that the new one was accepted

    def copy(self, now):
        try:
            theirs = self.changes.partner("list")
        except Unreachable as error:
            raise Useless("no-answer") from error
        at = theirs.get("at") if isinstance(theirs, dict) else None
        if type(at) is not int or at < 0:
            raise Useless("damaged")
        return unpack(theirs.get("names")), min(at, now)

    def load(self, text, last_id):
        """last_id: of the list in use. Without one, a file that is there may be left over from a load that was cut off.

        While Unbound reads a damaged list it forgets the last one (measured, 1.26.3), so the last one is read again. It
        has a second name on the disk until another one is accepted, however often that fails."""
        if last_id and self.file.exists():
            self.last.unlink(missing_ok=True)
            os.link(self.file, self.last)  # takes no space, and write() below replaces only the first name
        self.keep(id=None)  # until it is certain what Unbound has
        try:
            write(self.file, text.encode())
        except OSError:
            self.keep(id=last_id)  # nothing has changed
            raise
        with health.dns_is_loading(LOAD_SECONDS, self.root):
            if self.read():
                return
            if not self.last.exists():
                self.file.unlink()
                self.read()
            elif self.go_back():
                self.last.unlink()
        raise Useless("not-loaded")

    def go_back(self):
        """To the last one that Unbound took. Both names stay until it takes it again, and no space is needed."""
        new = self.file.with_suffix(".back")
        new.unlink(missing_ok=True)
        os.link(self.last, new)
        replace(new, self.file)
        new.unlink(missing_ok=True)  # still there if both names were one file already (rename(2))
        return self.take()

    def take(self):
        """Let Unbound read the file that is there. If it takes it, that is written down."""
        if not self.read():
            return False
        found, known = self.names(), self.state()
        self.keep(id=identity(found), names=len(found), at=known.get("at") or int(self.file.stat().st_mtime))
        return True

    def again(self):
        """Nobody knows what Unbound has, after a power cut or when it took no list at all. One that is on the disk is
        better than none, and may be all there is without internet access."""
        if not kept(self.root):
            return False
        with health.dns_is_loading(LOAD_SECONDS, self.root):
            return self.go_back() if self.last.exists() else self.take()

    def read(self):
        return self.run("unbound-control", "auth_zone_reload", LIST_ZONE, seconds=LOAD_SECONDS).returncode == 0

    def give(self):
        """For the other router."""
        return {"names": pack(self.names()), "at": self.state().get("at", 0)}

    def names(self):
        """In the file every name comes twice, once with everything below it."""
        return names(self.file.read_text()) if self.file.exists() else []

    def why(self, name):
        """Who decides about this name: {"by": "record", "always", "allow", "block", "list" or None, "name": the one
        that fits}. record: a local DNS record, which comes before everything else."""
        site = self.changes.site()
        if record := decides(site, name):
            return {"by": "record", "name": record}
        own = site.blocking
        listed = set(self.names()) if own.enabled and self.state().get("id") else ()
        order = (("always", always_allowed(site)), ("allow", own.allow), ("block", own.block), ("list", listed))
        for by, known in order if own.any else ():
            for part in parents(name):
                if part in known:
                    return {"by": by, "name": part}
        return {"by": None, "name": None}


def hidden(site, name, found, end, ask=lookup.ask, ask_over_tls=lookup.ask_over_tls, clock=time.monotonic):
    """{"name", "address"} if the protection against DNS rebinding took the address of this name away, or None.

    name: the one that the address belongs to, which an exception has to name. Unbound does not say that it dropped
    something. So if it has no address at all, this asks the upstream DNS servers too.

    found: whether Unbound answered. If it did not, it has no address either, and asking it again only takes time.
    end: the time by `clock` after which no other question begins."""
    kinds = (lookup.A, lookup.AAAA)
    if found and any(ask(name, kind) for kind in kinds):
        return None
    services = [DNS_SERVICES[s] for s in site.dns_upstream]
    servers = [(address, service.hostname) for service in services for address in service.addresses]
    for kind in kinds:
        for address, host in servers:
            if clock() >= end:  # the page waits for this
                return None
            answer = ask_over_tls(name, kind, address, host, DNS_OVER_TLS_PORT)
            if answer is not None:
                servers = [(address, host)]  # this one answers, so the next question goes to it too
                for owner, text in answer:
                    # an address below a name that is allowed already is missing for another reason
                    if _leads_inside(text) and not set(parents(owner)) & set(site.private_domains):
                        return {"name": owner, "address": text}
                break
    return None


def _leads_inside(text):
    """0.0.0.0 and :: lead nowhere, so nothing is missing: some DNS servers block names that way."""
    address = ipaddress.ip_address(text)
    return not address.is_unspecified and any(address in ipaddress.ip_network(net) for net in PRIVATE)


def pack(found):
    return base64.b64encode(gzip.compress("\n".join(found).encode())).decode()


def unpack(text):
    try:
        reader = zlib.decompressobj(wbits=31)  # gzip (zlib manual), with a limit for what comes out
        data = reader.decompress(base64.b64decode(text, validate=True), LARGEST)
        found = data.decode().split("\n")
    except (ValueError, TypeError, zlib.error) as error:
        raise Useless("damaged") from error
    if not reader.eof or not all(map(usable, found)):
        raise Useless("damaged")
    return found


def identity(found):
    return hashlib.sha256("\n".join(found).encode()).hexdigest()[:12]


def kept(root=Path("/")):
    """Is one on the disk?"""
    file = root / LIST_FILE.lstrip("/")
    return file.exists() or file.with_suffix(".last").exists()


def there(root=Path("/")):
    """What the router tells the other one about its list."""
    return read_json(root / STATE, {}).get("id")
