"""What happened, and when: failovers, outages, devices coming and going, updates.

Each router writes down what it notices itself, in a file of its own, and keeps a copy of the other one's file. With
every message it says up to where its copy goes, and the other router sends what comes after that until it has arrived.
So both show the same list, also of the time just before one of them stopped. Changes of the settings are not in these
files: the history has them already.

All of this happens beside the watch service's own work, in a thread: a slow disk must not make this router look silent.

An event is {"n", "at", "kind", ...}: a number that only grows, which is the time it was written down; the time it
happened; and what. Both times are in milliseconds since 1970, UTC.
"""

import bisect
import contextlib
import datetime
import json
import os
import queue
import re
import threading
from pathlib import Path

from routemox import accounts, attackers, blocked, codes, faults, monitor, release, seen
from routemox.event_text import text
from routemox.generate.services import ORDERLY
from routemox.handover import ACTIVE, FRESH_SECONDS
from routemox.history import tidy
from routemox.leases import devices
from routemox.machine import read_json, write

NOTE_SECONDS = 3
ACCOUNT_CHANGES = ("account-new", "account-gone", "account-password", "second-on", "second-off", "key-new", "key-gone")
GROUPS = {
    "failover": ("active",),
    "internet": ("internet-down", "internet-back"),
    "router": ("started", "stopped", "silent", "answers"),
    "fault": ("fault", "fixed"),
    "update": ("updated",),
    "maintenance": ("maintenance-on", "maintenance-off"),
    "device": ("device-new", "device-back", "device-gone"),
    "attacker": ("attacker",),
    "block": ("blocked", "allowed"),
    "account": ("wrong-codes", "wrong-passwords", *ACCOUNT_CHANGES),
    # What people do with their own account, as often as they like. Apart, so that it never pushes out what is above
    "login": ("signed-in",),
    "own": ("own-password", "recovery-used", "recovery-new"),
    "settings": ("settings",),
}
GROUP = {kind: group for group, kinds in GROUPS.items() for kind in kinds}
ADMINS_ONLY = ("login", "own")  # they tell who signed in
KEEP = 1000  # events of each group for each router, so that devices coming and going never push out a failover
SPARE = 200  # so that the file is not written anew for every event
KIND = re.compile(r"[a-z][a-z0-9-]{0,29}")
LONGEST = 2000  # bytes of one event
PACKET = 1200  # bytes sent at a time: one packet that no network has to split
MOST_SHOWN = 10_000

SETTLE_SECONDS = 8  # a router that is active only for a moment did not take over; and by then the reason is known
SILENT_SECONDS = 10  # the other router starts its watch service again after every change of settings
FAULT_SECONDS = 15  # services need a moment when a router starts
OUTAGE_SECONDS = 10
BACK_SECONDS = 30  # a connection that comes and goes is one outage
FIXED_SECONDS = 60  # longer than a router that gave up comes back to look (apart.py), or each look would be an event
NEVER_SECONDS = 60  # the other router was not heard at all since this one started
DEVICES_SECONDS = {True: 30, False: 300}  # active or not. Asking for all leases keeps the DHCP server from its work
ALIVE_SECONDS = 15
MOST_DEVICES = 5000
MOST_LISTED = 300  # devices that were here before, on the page and for monitoring systems
REACHED_SECONDS = 30
WARN_AGAIN_SECONDS = 86400
SAVE_SECONDS = 600
STATUS = Path("/var/lib/dpkg/status")
UPDATED_SECONDS = 60  # without a further change: the update is finished
NAMES_LENGTH = 700
DPKG_SECONDS = 10
WAITING = 60  # seconds of work that may pile up behind a slow disk


def ms(seconds):
    return round(seconds * 1000)


# ---- one router's events in a file


def line(event):
    return json.dumps(event, separators=(",", ":")).encode() + b"\n"


def proper(event):
    return (
        isinstance(event, dict)
        and all(type(event.get(k)) is int and event[k] >= 0 for k in ("n", "at"))
        and isinstance(event.get("kind"), str)
        and bool(KIND.fullmatch(event["kind"]))
        and len(line(event)) <= LONGEST
    )


def read(file):
    """(events, oldest first; whether the whole file could be read). A power cut can leave half a line at its end."""
    try:
        data = file.read_bytes()
    except FileNotFoundError:
        return [], True
    events, whole = [], data.endswith(b"\n") or not data
    for one in data.splitlines():
        try:
            event = json.loads(one)
        except (ValueError, RecursionError):
            event = None
        if proper(event) and (not events or event["n"] > events[-1]["n"]):
            events.append(event)
        else:
            whole = False
    return events, whole


class Log:
    """Only the watch service writes, so there is nobody to wait for."""

    def __init__(self, file):
        self.file = file
        self.events, self.whole = read(file)

    @property
    def newest(self):
        return self.events[-1]["n"] if self.events else 0

    def add(self, *events):
        if not events and self.whole:
            return
        self.events += events
        kept = shorten(self.events)
        rewrite = not self.whole or len(kept) < len(self.events)
        self.events = kept
        self.whole = False  # until this has worked
        if rewrite:
            write(self.file, b"".join(map(line, kept)))
        else:
            self.file.parent.mkdir(parents=True, exist_ok=True)
            with self.file.open("ab") as file:
                file.write(b"".join(map(line, events)))
                file.flush()
                os.fsync(file.fileno())
        self.whole = True

    def after(self, n):
        """The next events for a router whose copy ends at n, as many as fit into one packet, but at least one."""
        found, size = [], 0
        for event in self.events[bisect.bisect_right(self.events, n, key=lambda e: e["n"]) :]:
            size += len(line(event))
            if found and size > PACKET:
                break
            found.append(event)
        return found

    def receive(self, events):
        """What the other router wrote down. Some of it may have been here already. Returns what is new."""
        fresh = []
        for event in events if isinstance(events, list) else []:
            if proper(event) and event["n"] > (fresh[-1]["n"] if fresh else self.newest):
                fresh.append(event)
        self.add(*fresh)
        return fresh


def shorten(events):
    """The newest ones of each group, once there are too many."""
    groups = {}
    for e in events:
        groups.setdefault(GROUP.get(e["kind"]), []).append(e)
    if all(len(found) <= KEEP + SPARE for found in groups.values()):
        return events
    return sorted((e for found in groups.values() for e in found[-KEEP:]), key=lambda e: e["n"])


# ---- noticing


class Timeline:
    """What this router notices. Each part returns [(when, kind, details)], and `step` writes them down."""

    def __init__(self, router, site, running, kept, leases, run):
        """leases: a function that asks the DHCP server, and may raise OSError or ValueError."""
        self.router, self.site, self.running, self.kept, self.leases, self.run = (
            router,
            site,
            running,
            kept,
            leases,
            run,
        )
        self.mine, self.theirs = (Log(kept / f"events/{r}.jsonl") for r in ("ab" if router == "a" else "ba"))
        self.state = read_json(running / "timeline.json", None)  # gone after a restart of the container
        self.known = read_json(kept / "devices.json", {})
        self.outage = None  # the newest event about the internet, of either router
        self.first = None  # when this service started
        self.heard = False  # the other router, since then
        self.early = []  # what was written down before that
        self.above = 0
        self.warned, self.reached_at = {}, 0  # {MAC address: when it last tried to reach a known attacker}
        for event in sorted(self.mine.events + self.theirs.events, key=lambda e: e["n"]):
            self.know(event)
        self.own = {"127.0.0.1", "::1"}
        for n in site.places.values():
            self.own |= {str(n.gateway), *(str(n.router(r)) for r in "ab")}
            if n.ipv6_subnet is not None:
                self.own |= {str(n.gateway_ipv6), *(str(n.router_ipv6(r)) for r in "ab")}
        self.up_since = self.down_since = None
        self.looked_at = self.saved_at = self.alive_at = 0
        self.addresses, self.addresses_at = {}, 0  # what seen.py knows, and when the firewall was last asked
        self.packages_at, self.packages_again = None, 0

    def receive(self, events):
        for event in self.theirs.receive(events):
            self.know(event)

    def step(self, now, mine, partner):
        """mine: this router's report. partner: the other one's newest report, or None while it is silent."""
        self.first = self.first or now
        if partner and not self.heard:
            self.heard = True
            self.number_above(partner.get("have") or 0)
        parts = [lambda: self.start(now), lambda: self.faults(now, mine), lambda: self.internet(now, mine)]
        if self.site.pair:
            parts += [lambda: self.role(now, mine, partner), lambda: self.partner(now, partner)]
            parts += [lambda: self.maintenance(mine.get("maintenance"))]
        parts += [lambda: self.devices(now, mine), lambda: self.attackers(now, mine), lambda: self.updates(now)]
        parts += [lambda: self.blocks(now, mine.get("blocked")), lambda: self.guesses(now), self.accounts]
        errors = []
        for part in parts:  # one that fails must not take the others' events with it
            try:
                self.note(now, part())
            except Exception as error:  # noqa: BLE001
                errors.append(error)
        write(self.running / "timeline.json", json.dumps(self.state).encode())
        if errors:
            raise errors[0]

    def number_above(self, n):
        """The other router may have newer events of this one than it has itself, if it was installed again, or restored
        from a backup. New ones need higher numbers, or they would never be sent."""
        self.above = n
        if self.early and self.early[0]["n"] <= n:
            for i, event in enumerate(self.early):
                event["n"] = n + 1 + i
            self.mine.whole = False  # write the file anew
        self.early = []

    def note(self, now, found):
        events = []
        # higher than everything known from either router, so that numbers follow the order of events if clocks differ
        above = max(self.above, self.mine.newest, self.theirs.newest)
        for at, kind, details in found:
            above = n = max(ms(now), above + 1)
            events.append({"n": n, "at": ms(at), "kind": kind, **details})
        for event in events:
            self.know(event)
        if self.site.pair and not self.heard:
            self.early += events
        self.mine.add(*events)  # also without any: something may not have got onto the disk before

    def start(self, now):
        alive = self.kept / "alive"  # its date says when this router last ran
        found = []
        if self.state is None:
            self.state = {}
            details = {}
            if alive.exists():
                last = next(
                    (e["kind"] for e in reversed(self.mine.events) if e["kind"] in ("started", "stopped")), None
                )
                ran = alive.stat().st_mtime
                noted = self.noted(ran)
                details = {"off": max(0, round(now - ran)), "sudden": last == "started" and not noted}
            found = [(now, "started", details)]
        self.state.setdefault("began", now)
        if not 0 <= now - self.alive_at < ALIVE_SECONDS:
            self.alive_at = now
            alive.parent.mkdir(parents=True, exist_ok=True)
            alive.touch()
        return found

    def noted(self, ran):
        """Did it stop in an orderly way after it last ran, although nobody had the time to write that down here? An
        older note is about an earlier stop. `stop` may come a moment after the note. It counts once: left there, one
        from a clock that was ahead would hide later stops."""
        note = self.kept / Path(ORDERLY).name
        try:
            at = note.stat().st_mtime
            note.unlink()
        except OSError:
            return False
        return at >= ran - NOTE_SECONDS

    def stop(self, now, why=None):
        """The container is being shut down or restarted."""
        (self.kept / "alive").touch()
        self.note(now, [(now, "stopped", {"why": why} if why else {})])

    def role(self, now, mine, partner):
        role, before = mine["role"], self.state.get("role")
        if not role or role == before:
            self.state["turning"] = None
            return []
        turning = self.state.get("turning")  # kept there, because the watch service may start again meanwhile
        if not turning or turning["role"] != role:
            turning = self.state["turning"] = {"role": role, "at": now, "leaving": None, "fault": None, "silent": False}
        if partner:
            turning["leaving"] = turning["leaving"] or partner.get("leaving")
            if failed := partner.get("failed"):
                turning["fault"] = {"why": "fault", "failed": faults.current({"failed": failed})}
        elif self.heard or now - self.first > FRESH_SECONDS:  # or this service has just started
            turning["silent"] = True
        if now - turning["at"] < SETTLE_SECONDS:
            return []
        self.state |= {"role": role, "turning": None}
        if role != ACTIVE:
            return []
        if turning["leaving"]:
            why = turning["leaving"]
        elif before is None:
            why = {"why": "started"}
        elif turning["silent"]:
            why = {"why": "silent"}  # one that is shutting down, or starting, reports faults too
        else:
            why = turning["fault"] or {}
        return [(turning["at"], "active", why)]

    def maintenance(self, fact):
        """The router where someone changed it writes that down once, also if it was turned off right after that."""
        if not fact or not fact.get("here") or fact["on"] != self.router or fact["n"] == self.state.get("maintenance"):
            return []
        self.state["maintenance"] = fact["n"]
        kind, which = ("maintenance-on", fact["router"]) if fact["router"] else ("maintenance-off", fact["ended"])
        if any(e["kind"] == kind and e["at"] == fact["at"] for e in self.mine.events):
            return []
        return [(fact["at"] / 1000, kind, {"which": which, "by": tidy(fact["by"])[:63]})]

    def blocks(self, now, identity):
        """Who blocked which device, or allowed it again. The router where someone did that writes it down once."""
        if identity == self.state.get("blocked"):
            return []
        known = {(e["kind"], e.get("mac"), e["at"]) for e in self.mine.events}
        found = []
        for mac, entry in blocked.saved(self.kept, self.running, now).items():
            kind = "allowed" if entry["allowed"] else "blocked"
            if entry["on"] == self.router and (kind, mac, entry["at"]) not in known:
                about = self.known.get(mac, {})
                about = {part: about.get(part) for part in ("name", "address", "network")}
                details = {"mac": mac, **about, "by": tidy(entry["by"])[:63], "minutes": entry["minutes"]}
                found.append((entry["at"] / 1000, kind, details))
        self.state["blocked"] = identity
        return found

    def guesses(self, now):
        """Somebody has the password of an account and tries one code after the other. Once for each row of them."""
        told, found = self.state.setdefault("guesses", {}), []
        for name, about in codes.counted(self.running).items():
            wrong, since = about["wrong"], about["since"]
            if wrong >= codes.Guard.FREE and told.get(name) != since:
                told[name] = since
                found.append((about["at"], "wrong-codes", {"name": tidy(name)[:63], "times": wrong}))
        return found

    def accounts(self):
        """Who signed in to the web page, who made, changed or removed an account, and rows of wrong passwords. The
        router where that happened writes it down."""
        told, found = self.state.get("accounts", 0), []
        for one in accounts.notes(self.running):
            if one["at"] > told and GROUP.get(one["kind"]) in ("account", *ADMINS_ONLY):
                self.state["accounts"] = one["at"]
                details = {k: tidy(one[k])[:63] for k in ("name", "by", "address") if one.get(k)}
                if details.get("address") in self.own:
                    del details["address"]  # Tailscale and an SSH tunnel connect from the router itself
                found.append(
                    (one["at"], one["kind"], {**details, **({"times": one["times"]} if "times" in one else {})})
                )
        return found

    def partner(self, now, partner):
        if partner:
            self.state["heard"] = partner["at"]
            silent = self.state.pop("silent", None)
            return [(now, "answers", {"seconds": round(now - silent)})] if silent else []
        heard = self.state.get("heard")
        since, limit = (heard, SILENT_SECONDS) if heard else (self.state["began"], NEVER_SECONDS)
        if "silent" not in self.state and now - since >= limit:
            self.state["silent"] = since
            return [(since, "silent", {})]
        return []

    def faults(self, now, mine):
        """A fault that comes and goes is one fault, and it ends when it stays away."""
        failed = faults.current(mine)
        known, found = self.state.setdefault("faults", {}), []
        for name in failed:
            fault = known.setdefault(name, {"since": now, "told": False})
            fault["good"] = None
            if not fault["told"] and now - fault["since"] >= FAULT_SECONDS:
                fault["told"] = True
                found.append((fault["since"], "fault", {"what": name}))
        for name in [n for n in known if n not in failed]:
            fault = known[name]
            fault["good"] = good = fault.get("good") or now
            if not fault["told"] or now - good >= FIXED_SECONDS:
                del known[name]
                if fault["told"]:
                    found.append((good, "fixed", {"what": name, "seconds": round(good - fault["since"])}))
        return found

    def internet(self, now, mine):
        """An outage may begin on one router and end on the other, so what counts is the last event of either."""
        if mine["role"] != ACTIVE:
            self.up_since = self.down_since = None
            return []
        if mine["internet"]:
            self.up_since, self.down_since = self.up_since or now, None
        else:
            self.up_since, self.down_since = None, self.down_since or now
        down = self.down_since and now - self.down_since >= OUTAGE_SECONDS
        up = self.up_since and now - self.up_since >= BACK_SECONDS
        if not down and not up:
            return []
        last = self.outage
        if bool(down) == bool(last and last["kind"] == "internet-down"):
            return []
        if down:
            return [(self.down_since, "internet-down", {"route": bool(mine["route"])})]
        if self.up_since * 1000 > last["at"]:
            return [(self.up_since, "internet-back", {"seconds": round(self.up_since - last["at"] / 1000)})]
        return [(now, "internet-back", {})]  # the clocks differ, or it worked here all along: nobody knows how long

    # ---- devices

    def know(self, event):
        """What an event says. Only events say whether a device is known to be here: so whichever router becomes active
        writes down exactly what nobody has yet. One that arrives late does not count."""
        if GROUP.get(event["kind"]) == "internet" and (not self.outage or event["n"] > self.outage["n"]):
            self.outage = event
        mac = event.get("mac")
        if event["kind"] == "attacker" and isinstance(mac, str):
            self.warned[mac] = max(event["at"] / 1000, self.warned.get(mac, 0))
        if GROUP.get(event["kind"]) == "device" and isinstance(mac, str):
            before = self.known.get(mac, {})
            if event["at"] >= before.get("at", 0):
                about = {k: event.get(k) for k in ("name", "address", "network")}
                last = max(event["at"] // 1000, before.get("last", 0))
                self.known[mac] = {**about, "at": event["at"], "last": last, "here": event["kind"] != "device-gone"}

    def devices(self, now, mine):
        """The active router writes; the other one only learns when each device last asked for its address."""
        active = mine["role"] == ACTIVE
        if self.site.pair and self.state.get("role") != ACTIVE:
            active = False  # not for long yet: the other router's last events may still be on their way
        if 0 <= now - self.looked_at < DEVICES_SECONDS[active]:
            return []
        # Before the DHCP server is asked, which may not answer: the firewall forgets after a while. With a time of its
        # own, because a DHCP server that does not answer is asked again every second.
        if not 0 <= now - self.addresses_at < DEVICES_SECONDS[active]:
            self.addresses_at, kept = now, seen.Seen(self.kept, self.running)
            with contextlib.suppress(OSError):  # no room in memory: the last ones still count
                self.addresses = kept.look(self.site, mine.get("prefixes") or {}, self.run, now)
        try:
            leases = self.leases()
        except (OSError, ValueError):
            return []  # it is restarting, or stopped: nobody has left because of that
        self.looked_at = now
        every = devices(self.site, leases, now)
        leased = [d for d in every if d["until"] and d["until"] > now]
        here = {d["mac"]: d for d in sorted(leased, key=lambda d: d["seen"])}  # of two with one MAC address, the last
        found = []
        for mac, d in here.items():
            about = {"name": tidy(d["reserved"] or d["name"])[:63], "address": d["address"], "network": d["network"]}
            before = self.known.get(mac)
            if before and before["here"]:
                before |= {**about, "last": max(d["seen"], before["last"])}
            elif active:
                # not before it was last here, or it would still count as gone
                kind, at = ("device-back", max(d["seen"], before["last"])) if before else ("device-new", d["seen"])
                found.append((at, kind, {"mac": mac, **about}))
        for mac, k in self.known.items() if active else ():
            if k["here"] and mac not in here:
                about = {part: k[part] for part in ("name", "address", "network")}
                found.append((k["last"], "device-gone", {"mac": mac, **about}))
        if active:
            self.note(now, found)  # before the next lines, which may fail
        write(self.running / monitor.LISTED, json.dumps(self.listed(every, self.addresses, now)).encode())
        if found or not 0 <= now - self.saved_at < SAVE_SECONDS:
            self.saved_at = now
            newest = sorted(self.known, key=lambda mac: self.known[mac]["last"])[-MOST_DEVICES:]
            self.known = {mac: self.known[mac] for mac in newest}
            write(self.kept / "devices.json", json.dumps(self.known).encode())
        return []

    def listed(self, found, addresses, now):
        """For monitor.py: each MAC address once, where it was seen last, and those that were here before. addresses:
        what seen.py knows. A device without a lease has a static address, or only IPv6."""
        rows = {}
        for d in sorted(found, key=lambda d: d["seen"] or 0):
            if d["mac"]:
                name = tidy(d["reserved"] or d["name"])[:63]
                here = bool(d["until"] and d["until"] > now)
                place = {"address": d["address"], "network": d["network"]}
                about = {"here": here, "lease": here, "last_renewal": d["seen"]}
                rows[d["mac"]] = {"mac": d["mac"], "name": name, **place, **about}
        gone = sorted(self.known.items(), key=lambda one: one[1]["last"], reverse=True)[:MOST_LISTED]
        for mac, k in gone:
            before = {"mac": mac, "name": k["name"] or "", "address": k["address"], "network": k["network"]}
            rows.setdefault(mac, {**before, "here": False, "lease": False, "last_renewal": None})
            if not rows[mac]["last_renewal"]:  # a reservation, or a device that is gone
                rows[mac]["last_renewal"] = k["last"]
        for mac, networks in addresses.items():
            nothing = {"name": "", "address": None, "here": False, "lease": False, "last_renewal": None}
            last = seen.latest(networks)
            row = rows.setdefault(mac, {"mac": mac, **nothing, "network": last[1]})
            place = None if row["lease"] else seen.here(self.site, networks, now, row["last_renewal"])
            if place:
                old = row["address"] if row["network"] == place["network"] else None
                row |= {"here": True, "network": place["network"], "address": place["address"] or old}
        for mac, row in rows.items():
            row["ipv6"] = seen.ipv6(addresses.get(mac))
        return {"at": int(now), "devices": sorted(rows.values(), key=lambda d: d["mac"])}

    def attackers(self, now, mine):
        """Which devices tried to reach one of the networks that attackers.py lists. One event a day for each device: a
        device with malware may try a thousand addresses."""
        if mine["role"] != ACTIVE or not self.site.attackers.spamhaus or 0 <= now - self.reached_at < REACHED_SECONDS:
            return []
        self.reached_at, found = now, []
        for r in attackers.reached(self.run):
            at = now - r["ago"]
            # not the same try again a day later, only because the firewall still remembers it
            # Either way: nft counts whole seconds, so the same try can also seem to be a moment earlier.
            if abs(at - self.warned.get(r["mac"], 0)) >= WARN_AGAIN_SECONDS:
                self.warned[r["mac"]] = at
                about = self.known.get(r["mac"], {})
                about = {part: about.get(part) for part in ("name", "address", "network")}
                to = r["to"][0]["address"] if r["to"] else None
                found.append((at, "attacker", {"mac": r["mac"], **about, "to": to}))
        return found

    # ---- updates

    def updates(self, now):
        """Compare what is installed with what was, whoever changed it. dpkg writes its status file anew each time."""
        try:
            changed = STATUS.stat().st_mtime
        except OSError:
            return []
        if changed == self.packages_at or 0 <= now - changed < UPDATED_SECONDS:
            return []
        if 0 <= now - self.packages_again < UPDATED_SECONDS:
            return []
        installed = packages(self.run)
        if not installed:
            self.packages_again = now
            return []
        self.packages_at = changed
        file = self.kept / "packages.json"
        before = read_json(file, None)
        if installed == before:
            return []
        names = sorted(p for p in {*installed, *(before or {})} if installed.get(p) != (before or {}).get(p))
        if before is None:
            write(file, json.dumps(installed).encode())
            return []
        shown, size = [], 0
        for name in names:
            size += len(name) + 3
            if size > NAMES_LENGTH:
                break
            shown.append(name)
        at = now if names == ["routemox"] else changed
        self.note(now, [(at, "updated", {"count": len(names), "names": shown})])  # before the next line, which may fail
        write(file, json.dumps(installed).encode())
        return []


def packages(run):
    """{name: version}, Routemox itself included."""
    done = run("dpkg-query", "-W", "-f", "${Package} ${db:Status-Status} ${Version}\\n", seconds=DPKG_SECONDS)
    if done.returncode != 0:
        return {}
    words = (one.split() for one in done.stdout.splitlines())
    found = {w[0]: w[2] for w in words if len(w) == 3 and w[1] == "installed"}
    if found and (version := release.known()):
        found["routemox"] = version
    return found


class Recorder(threading.Thread):
    """Runs the timeline beside the watch service, which never waits for it: it hands over a report every second, and
    takes what is ready for the other router."""

    def __init__(self, make):
        super().__init__(daemon=True)
        self.make = make  # not done yet: reading the files may fail too
        self.work = queue.Queue(maxsize=WAITING)
        self.have = 0  # up to where the copy of the other router's events goes
        self.packet = []  # events the other router lacks
        self.has = None  # up to where its copy of this router's events goes, as far as known
        self.ending = threading.Event()
        self.stopped = self.why = None  # when the container began to stop, and why if that is known
        self.timeline = None
        self.said = None

    def hand(self, *work):
        with contextlib.suppress(queue.Full):
            self.work.put_nowait(work)

    def run(self):
        while not self.ending.is_set():
            work = self.work.get()
            if work and not self.ending.is_set():  # what waits behind a slow disk is left out in the end
                self.take(*work)
        if self.stopped and self.timeline:
            try:
                self.timeline.stop(self.stopped, self.why)
            except OSError as error:
                print(f"timeline: {type(error).__name__} {error}", flush=True)
            self.packet = [] if self.has is None else self.timeline.mine.after(self.has)

    def take(self, now, mine, partner, news):
        try:
            if not self.timeline:
                self.timeline = self.make()
            if news:
                self.timeline.receive(news)
            self.have = self.timeline.theirs.newest
            try:
                self.timeline.step(now, mine, partner)
            finally:
                if partner and partner.get("have") is not None:
                    self.has = partner["have"]
                self.packet = self.timeline.mine.after(self.has) if partner and self.has is not None else []
            self.said = None
        except Exception as error:  # noqa: BLE001 - nothing here may stop the thread
            words = f"timeline: {type(error).__name__} {error}"
            if words != self.said:  # not every second
                print(words, flush=True)
            self.said = words

    def finish(self, seconds, stopped=None, why=None):
        """End the thread, but do not wait longer than this. stopped: the container stops, which is an event too, and
        `packet` then has it. Returns whether that worked."""
        if not self.is_alive():
            return False
        self.stopped, self.why = stopped, why
        self.ending.set()
        with contextlib.suppress(queue.Full):
            self.work.put_nowait(None)  # it may be waiting for work
        self.join(seconds)
        return not self.is_alive()


# ---- showing


def mark(folder):
    """Changes when there is something new."""
    found = (folder / f"{r}.jsonl" for r in "ab")
    return "-".join(str(f.stat().st_mtime_ns) if f.exists() else "" for f in found)


def everything(folder, entries):
    """Both routers' events, and the changes of the settings. Newest first."""
    found = [{**e, "router": r} for r in "ab" for e in read(folder / f"{r}.jsonl")[0]]
    for e in entries:
        at = ms(datetime.datetime.fromisoformat(e.at).timestamp())
        about = {"number": e.number, "by": e.by, "change": e.shown_as, "label": e.label, "of": e.of}
        found.append({"n": at, "at": at, "kind": "settings", "router": None, **about})
    return sorted(found, key=lambda e: (e["at"], e["n"]), reverse=True)


def choose(events, wanted):
    """What the page asked for. wanted: "groups", "router", "device" (a MAC address), "from" and "to" (milliseconds),
    and "most". What is missing or None does not matter. A change of the settings belongs to both routers."""
    groups, router, device, first, last = (wanted.get(k) for k in ("groups", "router", "device", "from", "to"))
    most = wanted.get("most") or 100
    kinds = ((groups, list), (router, str), (device, str), (first, int), (last, int), (most, int))
    if not all(value is None or type(value) is kind for value, kind in kinds):
        raise ValueError("a filter has the wrong type")
    groups = None if groups is None else {g for g in GROUPS if g in groups[: len(GROUPS)]}
    names = {}
    for e in events:
        if "mac" in e:
            names.setdefault(e["mac"], e.get("name") or e["mac"])
    found = [
        e
        for e in events
        if (groups is None or GROUP.get(e["kind"]) in groups)
        and (router is None or e["router"] in (router, None))
        and (device is None or e.get("mac") == device)
        and (first is None or e["at"] >= first)
        and (last is None or e["at"] <= last)
    ]
    most = max(1, min(most, MOST_SHOWN))
    return {
        "events": [{**{k: v for k, v in e.items() if k != "n"}, "text": text(e)} for e in found[:most]],
        "more": len(found) > most,
        "devices": sorted(([mac, name] for mac, name in names.items()), key=lambda d: d[1].lower()),
    }
