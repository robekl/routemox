"""Changing settings on running routers, so that a mistake cannot cut you off.

The active router leads. It tries the new settings on the idle router first, then on itself, and both go back to the old
ones by themselves unless someone confirms in time. A confirmed change goes into the history. A router that missed one
fetches it from the other.
"""

import base64
import contextlib
import datetime
import fcntl
import hashlib
import json
import subprocess
import time
from pathlib import Path

from routemox import (
    accounts,
    acme,
    apply,
    effects,
    firewall_log,
    handover,
    keys,
    link,
    monitor,
    offsite,
    public_keys,
    public_name,
    seen,
    settings,
    setup,
    tailscale,
    wireguard,
)
from routemox.attackers import Attackers
from routemox.blocked import Blocked
from routemox.blocklist import Blocklist
from routemox.generate.failover import HOLD_FILE
from routemox.generate.services import HOST_KEY as HOST_KEY_FILE
from routemox.generate.services import MONITOR_STATE
from routemox.handover import ACTIVE, FRESH_SECONDS, IDLE, Refusal
from routemox.history import MISSING, Conflict, Entry, History, differences, take_back
from routemox.link import Unreachable
from routemox.machine import read_json, remove, run, write, write_private

CONFIRM_SECONDS = 120
TRY_SECONDS = 240  # longest time for trying the change on both routers, before the clock above starts
LOCK_SECONDS = 10
TRY_AGAIN_SECONDS = (60, 300, 1800)  # after using the newest settings failed once, twice, or more often
AGAIN_SECONDS = 60  # until the next attempt, when going back was impossible, for example because the disk is full

# Not in the history, but the same on both routers: certificates, the login at the email provider, and the web page's
# accounts. The built-in certificate and the host key for SSH too, so that a browser or ssh that trusts them does not
# complain after a failover.
CUSTOM = ("tls/custom.crt", "tls/custom.key")
EMAIL_LOGIN = "secrets/email-login"
HOST_KEY = [HOST_KEY_FILE.removeprefix("/etc/routemox/") + end for end in ("", ".pub")]
BACKUP_KEY = [offsite.KEY + end for end in ("", ".pub")]
# These need no trial, and they change by themselves or without the settings: a page that is open does not mind
ALONE = (accounts.FILE, keys.FILE, *acme.AUTOMATIC)
PRIVATE = (
    *("tls/built-in.crt", "tls/built-in.key", *HOST_KEY, *CUSTOM, EMAIL_LOGIN, accounts.FILE, accounts.KEY),
    *BACKUP_KEY,
    public_name.SECRET,
    wireguard.KEY,
    keys.FILE,
    *acme.AUTOMATIC,
)
# 13.2 and older do not know these. Each router says in its report that it does
LATER = (keys.FILE,)
READABLE = (keys.FILE,)  # for monitor.py, which has no rights. Only hashes are in it
# What the install script decides. Going back, or restoring a backup from elsewhere, leaves these alone.
INSTALLED = ("routers", "sync_addresses", "reserved_vlans")

WORDS = {
    **handover.WORDS,
    "waiting": "Another change is still waiting to be confirmed.",
    "busy": "Settings are being changed right now.",
    "changed-meanwhile": "The settings, their defaults or a file such as the certificate have changed since you opened "
    "them.",
    "nothing-changed": "These are the settings already in use.",
    "install-script": "Only the install script can change this: {}.",
    "other-dns-login": "The saved token is for another DNS provider, server or user. Enter the one that belongs to it.",
    "other-login": "The saved email login is not for {}. Under “DNS, NTP, email”, enter that server and its login.",
    "missing-file": "This needs a file that has not been uploaded: {}.",
    "no-such-change": "There is no change with that number.",
    "first-change": "There is nothing older to go back to.",
    "changed-since": "This has been changed again since: {}. Undo that first, or go back to an older version.",
    "silent": "The other router does not answer. It would get the change when it is back.",
    "failed-there": "The other router did not work with these settings, so nothing was changed: {}.",
    "failed-here": "This router did not work with these settings, so both went back: {}.",
    "nothing-waiting": "No change is waiting to be confirmed.",
    "all-networks": "This would change the VLAN or the VRRP number of every network at once, and meanwhile the routers "
    "could not hear each other. Change one network after the other. If there is only one, stop the idle router’s "
    "container in Proxmox first, and start it again after the change.",
    "two-steps": "One router would get {}, which the other router still has. First give the routers two other "
    "addresses, then change them again.",
    "password-first": "This changes who has access, so enter your password again.",
    "removed-key": "This would allow a key for SSH or WireGuard again that was removed since. To allow it, add it "
    "under “Access”.",
    "no-host-key": "A key that this needs could not be made, so nothing was changed. Is the disk full?",
}


class Refused(Exception):
    def __init__(self, *refusals):
        self.refusals = refusals
        super().__init__("; ".join(f"{r.code} {r.detail}".strip() for r in refusals))


class Changes:
    """Everything about settings on this router. The keyword arguments are replaced in tests."""

    def __init__(self, router, *, root=Path("/"), run=run, partner=None, applier=None, settle=None, clock=time.time):
        self.router, self.root, self.clock = router, root, clock
        self.folder = root / "etc/routemox"
        self.kept = root / "var/lib/routemox"
        self.running = root / "run/routemox"
        self.run = run
        self.lost = None, []  # see `apart`
        self.off = None, ()  # the settings, and which private files do not count with them
        self.history = History(self.kept / "history")
        self.partner = partner or (lambda verb, given=None: link.ask(router, self.site(), verb, given))
        self.applier = applier or apply.Applier(router, root, run)
        self.settle = settle or apply.settle

    # ---- what is there

    def text(self):
        return (self.folder / "site.yaml").read_text()

    def site(self):
        return settings.load(self.text())

    def pending(self):
        return read_json(self.kept / "pending.json", None)

    def version(self):
        """Equal on both routers when they use the same settings."""
        return hashlib.sha256(self.text().encode()).hexdigest()[:16]

    def opened(self):
        """What a page was opened with, to notice a change by someone else since. The defaults count too: the page fills
        them in, so after an update it would send the older version's as if someone had chosen them. The files that come
        with the settings, such as a certificate, count as well."""
        files = {name: about["sha"] for name, about in self.private().items() if name not in ALONE}
        more = json.dumps([settings.DEFAULTS, files], sort_keys=True)
        return f"{self.version()}-{hashlib.sha256(more.encode()).hexdigest()[:16]}"

    def private(self):
        """{name: {"sha", "at"}} of the private files that are there. at: when it was uploaded; 0 for one made here."""
        times = read_json(self.kept / "private.json", {})
        # The host key counts only while people may sign in, and the key for the backup only while that is on. During an
        # update, the other router may still have a version that does not know these files. Such a version refuses
        # settings with SSH for people, or with a backup, too.
        text = self.text()
        if self.off[0] != text:  # asked every second, and reading all settings takes a while
            site = settings.load(text)
            self.off = (
                text,
                (
                    *(() if site.ssh_keys else HOST_KEY),
                    *(() if site.backup else BACKUP_KEY),
                    *(() if site.needs_dns_provider else (public_name.SECRET,)),
                    *(() if site.page_name else acme.AUTOMATIC),
                    *(() if site.vpn else (wireguard.KEY,)),
                ),
            )
        return {
            name: {"sha": hashlib.sha256((self.folder / name).read_bytes()).hexdigest(), "at": times.get(name, 0)}
            for name in PRIVATE
            if (self.folder / name).is_file() and name not in self.off[1]
        }

    def digest(self):
        """Equal on both routers when neither has anything the other one lacks, and both use the same settings."""
        files = sorted((name, about) for name, about in self.private().items() if name not in self.unknown_there())
        everything = self.version(), self.history.ids(), self.history.complete(), files
        return hashlib.sha256(repr(everything).encode()).hexdigest()[:16]

    def unknown_there(self):
        """Private files that the other router's version does not know. They must not count, or it would try to catch up
        again and again."""
        partner = read_json(self.running / "partner.json", {})
        return [name for name in LATER if name not in partner.get("knows", ())] if partner else []

    def behind(self):
        """Nothing is waiting, and the settings in use are not the newest ones: using them failed or was cut short."""
        newest = self.history.newest()
        if not newest or not self.history.complete():
            return False  # the newest one is damaged: what is in use may be newer than what can be read
        return newest.settings != self.text() and not self.pending()

    @contextlib.contextmanager
    def lock(self):
        self.running.mkdir(parents=True, exist_ok=True)
        with (self.running / "settings-lock").open("w") as file:
            end = time.monotonic() + LOCK_SECONDS
            while True:
                try:
                    fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() > end:
                        raise Refused(Refusal("busy")) from None
                    time.sleep(0.1)
            yield

    def begin(self):
        """The first entry: the settings as installed."""
        if not self.history.ids():
            self.history.add(self.history.next(self.text(), "install script", "installed"))

    # ---- on this router only; the other one asks for these over SSH

    def try_out(self, entry, files, seconds):
        """Use the settings now, and go back by itself after `seconds`. Returns what failed; then it has gone back."""
        try:
            settings.load(entry.settings)
        except settings.SettingsError:  # the two routers may not have the same version of Routemox
            return ["settings"]
        with self.lock():
            if self.pending():
                raise Refused(Refusal("waiting"))
            old = {name: self.read_private(name) for name in files}
            # written first: whatever happens next, this router finds its way back
            waiting = {"entry": entry.facts, "id": entry.id, "until": self.clock() + seconds}
            waiting |= {"before": self.text(), "files": old, "trying": True}  # until `wait`: nobody can confirm it yet
            write_private(self.kept / "pending.json", _json(waiting))
            failed = self.use(waiting["before"], entry.settings, files)
            if failed:
                self.go_back(waiting)
            return failed

    def use(self, before, after, files, check=True, roles=None, carry_on=False):
        """roles: what this router may be afterward. Normally what it was: a change must not cause a failover. If it
        was neither active nor idle, because of a fault, this change may be the repair."""
        was = apply.role(self.root)
        roles = roles or ((was,) if was in (ACTIVE, IDLE) else (ACTIVE, IDLE))
        self.complete = False  # True once every step was at least tried, and not cut short by an error
        try:
            self.write_private_files(files)
            failed = self.applier.apply(before, after, tuple(files), carry_on)
            self.complete = True
            return failed or (self.settle(settings.load(after), roles) if check else [])
        except (OSError, ValueError, KeyError, settings.SettingsError, subprocess.SubprocessError) as error:
            return [f"{type(error).__name__} {error}"]

    def go_back(self, waiting):
        """The change stays on record as waiting until the old settings are really back."""
        if self.history.get(waiting["id"]):  # it was confirmed, and the power failed before that was finished
            self.finish(waiting)
            return []
        now, before = waiting["entry"]["settings"], waiting["before"]
        failed = self.use(now, before, waiting["files"], roles=(ACTIVE, IDLE), carry_on=True)
        if self.complete:
            remove(self.kept / "pending.json")
        else:
            print(f"going back failed, next attempt in {AGAIN_SECONDS} s: {', '.join(failed)}", flush=True)
            with contextlib.suppress(OSError):
                again = {**waiting, "until": self.clock() + AGAIN_SECONDS}
                write_private(self.kept / "pending.json", _json(again))
        return failed

    def wait(self, id, seconds):
        with self.lock():
            waiting = self.waiting(id)
            write_private(
                self.kept / "pending.json", _json({**waiting, "until": self.clock() + seconds, "trying": False})
            )

    def waiting(self, id=None):
        waiting = self.pending()
        if not waiting or id not in (None, waiting["id"]):
            raise Refused(Refusal("nothing-waiting"))
        return waiting

    def keep(self, id):
        """The change was confirmed. Asking twice does no harm."""
        with self.lock():
            waiting = self.pending()
            if self.history.get(id) and (not waiting or waiting["id"] != id):
                return
            waiting = self.waiting(id)
            if self.text() != waiting["entry"]["settings"] and not self.history.get(id):
                # the power failed while it was tried, so it was never really in use
                raise Refused(Refusal("failed-here", ", ".join(self.go_back(waiting)) or "settings"))
            self.finish(waiting)

    def finish(self, waiting):
        """Every step may be done twice. Removing the record of the waiting change is the last one."""
        entry = Entry.read(waiting["entry"])
        self.history.add(entry)
        at = int(datetime.datetime.fromisoformat(entry.at).timestamp() * 1000)  # the same on both routers
        self.remember_times(dict.fromkeys(waiting["files"], at))
        remove(self.kept / "pending.json")

    def drop(self, id=None):
        with self.lock():
            return self.go_back(self.waiting(id))

    def lapse(self):
        """Go back if nobody confirmed in time. A clock that jumped must not keep a change waiting for hours."""
        with self.lock():
            waiting = self.pending()
            if waiting and self.lapsed(waiting):
                return self.go_back(waiting)
        return None

    def lapsed(self, waiting):
        left = waiting["until"] - self.clock()
        return left <= 0 or left > TRY_SECONDS + CONFIRM_SECONDS

    # ---- private files

    def read_private(self, name):
        if name not in PRIVATE:
            raise ValueError(name)
        path = self.folder / name
        return base64.b64encode(path.read_bytes()).decode() if path.is_file() else None

    def shared_key(self, names, make=None):
        """Make a key that both routers use, unless it is there. If only the other router has it, that one counts:
        somebody may have given it to another machine already."""
        if self.site().pair and not all(map(self.read_private, names)):
            with contextlib.suppress(Unreachable):  # or a version that does not know this file
                theirs = {name: self.partner("file", {"name": name})["data"] for name in names}
                if all(theirs.values()):
                    self.write_private_files(theirs)
        (make or setup.host_key)(self.root, self.run, f"/etc/routemox/{names[0]}")
        return {name: self.read_private(name) for name in names}

    def write_private_files(self, files):
        """files: {name: base64 text, or None for none}"""
        for name, data in files.items():
            if name not in PRIVATE:
                raise ValueError(name)
            if data is None:
                (self.folder / name).unlink(missing_ok=True)
            else:
                put = write if name in READABLE else write_private
                put(self.folder / name, base64.b64decode(data, validate=True))

    def share(self, name, data):
        """Write a private file that needs no trial, such as the accounts, and hand it to the other router. If that one
        does not answer, it fetches the file later. data: the content, or a function that makes it while nobody else
        writes."""
        with self.lock():
            text = base64.b64encode(data() if callable(data) else data).decode()
            # always later than before, also when the clock was set back
            at = max(int(self.clock() * 1000), self.private().get(name, {"at": 0})["at"] + 1)
            self.write_private_files({name: text})
            self.remember_times({name: at})
            self.use_now(name)
        partner = read_json(self.running / "partner.json", None)
        if partner and self.clock() - partner["at"] <= FRESH_SECONDS:
            self.tell_partner("file", {"name": name, "data": text, "at": at})

    def receive(self, name, data, at):
        """A file the other router shared. Only what needs no trial: everything else is tried first."""
        if name not in ALONE or type(at) is not int:
            raise ValueError(name)
        if name == acme.PEM and not acme.usable(base64.b64decode(data, validate=True), self.clock()):
            raise ValueError(name)  # nginx would not start again with it
        with self.lock():
            if at > self.private().get(name, {"at": -1})["at"]:
                self.write_private_files({name: data})
                self.remember_times({name: at})
                self.use_now(name)

    def use_now(self, name):
        if name == acme.PEM:
            self.run("systemctl", "reload", "nginx")

    def keys_used(self):
        """{hash of a monitoring key: when it was last used on this router}"""
        return monitor.uses(self.root / MONITOR_STATE)

    def remember_times(self, times):
        if times:
            before = read_json(self.kept / "private.json", {})
            write(self.kept / "private.json", _json(before | times))

    # ---- for people: these lead both routers

    def keep_numbers(self, raw, kind, undone=()):
        """A network that stays on its card keeps its VRRP number, also when its third octet changes or another network
        would take the number. With another one, keepalived would start it anew, and its gateway would have another MAC
        address. If all changed, the routers could not hear each other, and both would be active meanwhile.

        A number that someone chose counts. Older settings bring theirs along, unless the routers could not hear each
        other then. undone: the networks whose number a change had set that is taken back now."""
        # an undone change can bring a network back whose number another one has chosen since
        site = settings.check(with_numbers(raw, {}) if kind == "undo" else raw)
        was, back = self.site(), kind in ("back", "restore")
        if back and heard(was, site):
            return raw
        used = {n.interface: n.vrrp_id for n in was.networks.values()}
        here = {name: used[n.interface] for name, n in site.networks.items() if n.interface in used}
        chosen = chosen_numbers(raw)
        kept = {name: n for name, n in here.items() if name not in undone and (back or name not in chosen)}
        if kind != "change":
            theirs = {*kept.values(), *(chosen[name] for name in chosen if name in here)}
            chosen = {
                n: number for n, number in chosen.items() if n not in kept and (n in here or number not in theirs)
            }
        # What counts anyway is not written down, unless someone chose a number that is in use: then the check says so.
        usual = {name: settings.usual_number(n.subnet) for name, n in site.networks.items()}
        kept = {name: n for name, n in kept.items() if n != usual[name] or n in chosen.values()}
        raw = with_numbers(raw, chosen | kept)
        # A free number is written down by the change that brings the network, so that no later one has to.
        free = {name: n.vrrp_id for name, n in settings.check(raw).networks.items() if n.vrrp_id != usual[name]}
        return with_numbers(raw, chosen_numbers(raw) | free)

    def refusals(self, text, site, files, base):
        """Why not. What is not final may be overridden."""
        mine, partner = (read_json(self.running / f"{name}.json", {}) for name in ("status", "partner"))
        was = self.site()
        if partner and self.clock() - partner["at"] > FRESH_SECONDS:
            partner = {}  # it stopped, and what it last said no longer counts
        found = []
        if mine.get("role") != ACTIVE:
            if partner.get("role") == ACTIVE:
                return [Refusal("not-active")]
            # if neither is, because of a fault, someone must still be able to repair the settings
            found.append(Refusal("not-active", final=False))
        if self.pending() or partner.get("unconfirmed"):
            return [Refusal("waiting")]
        if base is not None and base != self.opened():
            return [Refusal("changed-meanwhile")]
        if settings.same(meaning(text), meaning(self.text())) and not files:
            return [Refusal("nothing-changed")]
        before, after = (settings.read(t).get("reserved_vlans") or [] for t in (self.text(), text))
        same = {
            "routers": was.routers == site.routers,
            "sync_addresses": was.sync == site.sync,
            "reserved_vlans": sorted(before) == sorted(after),
        }
        owned = [k for k in INSTALLED if not same[k]]
        if owned:
            found.append(Refusal("install-script", ", ".join(owned)))
        needed = [
            *(CUSTOM if site.certificate == "custom" and site.https else ()),
            *([EMAIL_LOGIN] if site.email or site.alerts else ()),
            *([public_name.SECRET] if site.needs_dns_provider else ()),
        ]
        missing = [n for n in needed if n not in files and not (self.folder / n).is_file()]
        if missing:
            found.append(Refusal("missing-file", ", ".join(missing)))
        elif (site.email or site.alerts) and EMAIL_LOGIN not in files:
            provider = "[{}]:{}".format(*site.email_provider)
            if (self.folder / EMAIL_LOGIN).read_text().split(" ")[0] != provider:
                found.append(Refusal("other-login", "{}:{}".format(*site.email_provider)))
        if site.needs_dns_provider and public_name.SECRET not in files and public_name.SECRET not in missing:
            if not public_name.unpack((self.folder / public_name.SECRET).read_text(), site.dns_provider):
                found.append(Refusal("other-dns-login"))
        if site.pair:
            if taken := crossed(was, site):
                found.append(Refusal("two-steps", str(taken)))
            if partner and not heard(was, site):
                found.append(Refusal("all-networks"))
            if not partner:
                found.append(Refusal("silent", final=False))
            elif partner.get("failed"):
                found.append(Refusal("failing", ", ".join(partner["failed"]), final=False))
            elif partner.get("settings") != mine.get("settings"):
                found.append(Refusal("other-settings", final=False))
        return found

    def propose(
        self,
        raw,
        by,
        *,
        label="",
        kind="change",
        of=None,
        files=None,
        base=None,
        anyway=False,
        start=None,
        undone=(),
        ssh_too=True,
        preview=False,
    ):
        """Try new settings on both routers. They stay for good only after `confirm`.

        start: called with the work that remains once nothing speaks against the change, to do it in the background.
        undone: see `keep_numbers`. ssh_too: may this change who can sign in over SSH, and from where?
        preview: change nothing, and say what would happen."""
        files = {name: data for name, data in (files or {}).items() if data != self.read_private(name)}
        raw = self.keep_numbers(raw, kind, undone)
        site = settings.check(raw)
        text = settings.write(settings.trim(raw))  # only what someone changed
        if settings.load(text) != site:  # a safeguard: what is written must mean what was checked
            raise settings.SettingsError([settings.Problem("file", "not-yaml")])
        found = self.refusals(text, site, files, base)
        if preview:
            changes = differences(meaning(self.text()), meaning(text))
            return {"changes": changes, "effects": effects.of(self.site(), site, self.router, files), "refused": found}
        if not ssh_too and ssh_access(text) != ssh_access(self.text(), text) and not any(r.final for r in found):
            raise Refused(Refusal("password-first"))
        if any(r.final or not anyway for r in found):
            raise Refused(*found)
        self.begin()
        was = self.site()
        for names, on, make in (
            (HOST_KEY, site.ssh_keys and not was.ssh_keys, None),
            (BACKUP_KEY, site.backup and not was.backup, None),
            ([wireguard.KEY], site.vpn and not was.vpn, wireguard.make_key),
            ([acme.PEM], site.page_name and not was.page_name, acme.seed),
        ):
            if on:
                keys = self.shared_key(names, make)  # both routers use the same one from the start
                if not all(keys.values()):
                    raise Refused(Refusal("no-host-key"))
                files = {**files, **keys}
        if was.dns_provider and not site.dns_provider and (self.folder / public_name.SECRET).is_file():
            files = {**files, public_name.SECRET: None}  # a token that nothing needs is not kept
        entry = self.history.next(text, by, kind, label, of)
        both = site.pair and not any(r.code in ("silent", "failing") for r in found)
        if start:
            start(lambda: self.carry_out(entry, files, both), entry)
            return entry
        return self.carry_out(entry, files, both)

    def carry_out(self, entry, files, both):
        if both:
            given = {"entry": entry.facts, "files": files, "seconds": TRY_SECONDS}
            self.applier.expect(self.text(), entry.settings)
            try:
                failed = self.partner("try", given)["failed"]
            except Unreachable:
                self.tell_partner("drop", {"id": entry.id})
                raise Refused(Refusal("silent", final=False)) from None
            if failed:
                raise Refused(Refusal("failed-there", ", ".join(failed)))
        hold = self.root / HOLD_FILE.lstrip("/")
        hold.write_text("1\n")  # stay active, should both routers be silent for a moment
        try:
            failed = self.try_out(entry, files, TRY_SECONDS)
        finally:
            hold.write_text("0\n")
        if failed:
            if both:
                self.tell_partner("drop", {"id": entry.id})
            raise Refused(Refusal("failed-here", ", ".join(failed)))
        self.wait(entry.id, CONFIRM_SECONDS)
        if both:
            self.tell_partner("wait", {"id": entry.id, "seconds": CONFIRM_SECONDS})
        return entry

    def tell_partner(self, verb, given):
        """Without an answer both still end up the same: the other one goes back by itself, and catches up."""
        try:
            self.partner(verb, given)
            return True
        except Unreachable:
            return False

    def confirm(self, id=None):
        """Returns the number, and whether the other router knows. id: only if this is the change that waits."""
        waiting = self.waiting(id)
        self.keep(waiting["id"])
        told = self.site().pair and self.tell_partner("keep", {"id": waiting["id"]})
        going = read_json(self.kept / "going-back.json", {})
        if going.get("change") == waiting["id"]:
            self.decide([going["to"]])
        return waiting["entry"]["number"], told

    def cancel(self, id=None):
        waiting = self.waiting(id)
        failed = self.drop(waiting["id"])
        if self.site().pair:
            self.tell_partner("drop", {"id": waiting["id"]})
        return failed

    def undo(self, number, by, **more):
        """Take back one change and keep all later ones."""
        entry, previous = self.find(number)
        try:
            # without the defaults: a file written by hand may name them, and leaving them out changes nothing
            now, after, before = map(meaning, (self.text(), entry.settings, previous.settings))
            raw = take_back(now, after, before)
        except Conflict as error:
            raise Refused(Refusal("changed-since", ", ".join(".".join(p) for p in error.places))) from None
        undone = {name for name, _ in chosen_numbers(before).items() ^ chosen_numbers(after).items()}
        if people(raw) - people(settings.read(self.text())):
            if entry.kind not in ("back", "restore"):
                raise Refused(Refusal("removed-key"))
            raw = self.keep_ssh(raw)  # everything else in that change comes back
        return self.propose(self.adopt(raw), by, kind="undo", of=entry.number, undone=undone, **more)

    def differences(self, number):
        """What one change did: [(where, before, after)]"""
        entry, previous = self.find(number)
        return differences(meaning(previous.settings), meaning(entry.settings))

    def find(self, number):
        """number: or the id of an entry, because two routers that were changed apart may both have used a number"""
        entry, previous = self.history.before(number)
        if not entry:
            raise Refused(Refusal("no-such-change"))
        if not previous:
            raise Refused(Refusal("first-change"))
        return entry, previous

    def back_to(self, number, by, **more):
        """Use all settings as they were after this change."""
        entry, _ = self.history.before(number)
        if not entry:
            raise Refused(Refusal("no-such-change"))
        older = self.keep_ssh(self.adopt(settings.read(entry.settings)))
        made = self.propose(older, by, kind="back", of=entry.number, **more)
        if not more.get("preview"):
            with contextlib.suppress(OSError):  # then somebody may be asked once more, see `apart`
                write(self.kept / "going-back.json", _json({"change": made.id, "to": entry.id}))
        return made

    def restore(self, text, by, **more):
        return self.propose(self.keep_ssh(self.adopt(settings.read(text))), by, kind="restore", **more)

    # ---- after both routers were changed while apart

    def apart(self):
        """The changes that lost, as long as nobody has decided about them. The page asks for this every few seconds, so
        it is worked out only when the history has changed."""
        ids = self.history.ids()
        if self.lost[0] != ids:
            lost, counts = self.history.lines()
            now = [(e.number, meaning(e.settings)) for e in counts] if lost else []
            # if the same settings came into use at that time or later, there is nothing left to choose
            self.lost = ids, [e for e in lost if not any(n >= e.number and m == meaning(e.settings) for n, m in now)]
        seen = set(read_json(self.kept / "apart.json", []))
        return [e for e in self.lost[1] if e.id not in seen]

    def decide(self, ids):
        """On both routers. If the other one does not hear it, it asks once more after a failover."""
        ids = self.decided(ids)
        if self.site().pair:
            self.tell_partner("decided", {"ids": ids})

    def ask_only_from_now_on(self):
        """An older version that did not ask left no list. What was changed apart then was settled long ago."""
        if not (self.kept / "apart.json").exists():
            write(self.kept / "apart.json", _json([e.id for e in self.history.lines()[0]]))

    def decided(self, ids):
        """Nobody has to be asked about these anymore. Returns all of them, for the other router."""
        known = read_json(self.kept / "apart.json", [])
        there = set(self.history.ids())
        all_of_them = sorted({i for i in (*known, *ids) if isinstance(i, str) and i in there})
        if all_of_them != known:
            write(self.kept / "apart.json", _json(all_of_them))
        return all_of_them

    def adopt(self, raw):
        """Older settings, or another site's, with what the install script decided here."""
        if not isinstance(raw, dict):
            return raw  # the check says what is wrong with it
        now = settings.read(self.text())
        result = {k: v for k, v in raw.items() if k not in INSTALLED or k in now}
        for key in INSTALLED:
            value = now.get(key, MISSING)
            if value is not MISSING:
                result[key] = value
        return result

    def keep_ssh(self, raw):
        """These older settings, but with today's keys and networks for SSH, like the passwords. So the key of a stolen
        laptop does not come back after it was removed.

        Settings without SSH stay without it. They may be for an older version of Routemox that does not know it: `back`
        in installer/update.py restores such settings before it brings that version back."""
        networks = raw.get("networks") if isinstance(raw, dict) else None
        if not isinstance(networks, dict) or not all(isinstance(n, dict) for n in networks.values()):
            return raw  # the check says what is wrong with it
        now = settings.read(self.text())
        known = bool(raw.get("ssh") and now.get("ssh"))
        open_now = {name for name, n in now["networks"].items() if n.get("ssh")} if known else set()
        result = {k: v for k, v in raw.items() if k != "ssh"}
        result["networks"] = {
            name: {**{k: v for k, v in n.items() if k != "ssh"}, **({"ssh": True} if name in open_now else {})}
            for name, n in networks.items()
        }
        # The VPN of that time, but with today's devices, so that a stolen phone stays out too
        theirs, ours, tunnel = raw.get("wireguard"), now.get("wireguard") or {}, False
        if isinstance(theirs, dict):
            rest = {k: v for k, v in theirs.items() if k not in ("devices", "ssh")}
            tunnel = bool(known and ours.get("ssh") and theirs.get("enabled"))
            result["wireguard"] = {**rest, "devices": ours.get("devices", []), **({"ssh": True} if tunnel else {})}
        if known:
            # without a way to connect, it cannot be on
            theirs = raw.get("tailscale")
            away = isinstance(theirs, dict) and theirs.get("enabled")  # the check says what is wrong with it
            on = bool(now["ssh"].get("enabled") and (away or tunnel or open_now & set(networks)))
            result["ssh"] = {**now["ssh"], "enabled": on}
        return result

    # ---- catching up

    def catch_up(self):
        """Fetch what the other router has and this one lacks, and use the newest settings. Returns what failed."""
        with self.lock():
            if self.pending():
                return []
            try:
                theirs = self.partner("history")
            except Unreachable:
                if not self.behind():
                    raise
                theirs = {"ids": [], "files": {}, "role": None}  # what is here already must still be used
            have = {i for i in self.history.ids() if self.history.get(i)}  # a damaged one is fetched again
            missing = [i for i in theirs["ids"] if i not in have]
            if missing:
                try:
                    self.history.receive(self.partner("entries", {"ids": missing})["entries"])
                except (settings.SettingsError, ValueError, TypeError):  # from a later version, as a rule
                    self.write_trouble(["settings"], theirs)
                    raise
            self.decided(theirs.get("decided", []))  # an older version may not know this
            mine = self.private()
            files, times = {}, {}
            for name, their in theirs["files"].items():
                if name not in PRIVATE:
                    continue  # the other router has a newer version of Routemox already
                own = mine.get(name, {"sha": None, "at": -1})
                # one made by each router itself: the active router's stays, because browsers may trust it already
                newer = their["at"] > own["at"] or (their["at"] == own["at"] and theirs["role"] == ACTIVE)
                if newer and their["sha"] != own["sha"]:
                    files[name] = self.partner("file", {"name": name})["data"]
                if newer:
                    times[name] = their["at"]
            before, newest = self.text(), self.history.newest()
            after = newest.settings if newest and self.history.complete() else before
            if after == before and not files:
                self.remember_times(times)
                (self.running / "catch-up.json").unlink(missing_ok=True)
                return []
            old = {name: self.read_private(name) for name in files}
            # No health check: these settings are confirmed, and a router with another fault still needs them.
            failed = self.use(before, after, files, check=False)
            if failed:
                self.use(after, before, old, check=False, carry_on=True)
                self.write_trouble(failed, theirs)
            else:
                self.remember_times(times)
                (self.running / "catch-up.json").unlink(missing_ok=True)
                if not self.site().dns_provider:  # removed while this router was off
                    (self.folder / public_name.SECRET).unlink(missing_ok=True)
            return failed

    def write_trouble(self, failed, theirs):
        newest, count = self.history.newest(), self.trouble().get("count", 0) + 1
        note = {"newest": newest and newest.id, "count": count, "at": self.clock(), "failed": failed}
        write(self.running / "catch-up.json", _json({**note, "theirs": theirs.get("digest")}))

    def trouble(self):
        """How often the newest settings could not be used here, and why. Empty if they never were tried in vain."""
        note = read_json(self.running / "catch-up.json", {})
        newest = self.history.newest()
        return note if note and note["newest"] == (newest and newest.id) else {}

    def may_try(self, theirs=None):
        """Each failed attempt reloads services twice, so the next one waits longer. Anything new is tried at once:
        here, or at the other router, whose digest is `theirs`."""
        note = self.trouble()
        if not note or (theirs and note["theirs"] and theirs != note["theirs"]):
            return True
        wait = TRY_AGAIN_SECONDS[min(note["count"], len(TRY_AGAIN_SECONDS)) - 1]
        return not 0 <= self.clock() - note["at"] < wait

    def changing(self):
        """Is somebody putting settings into effect right now?"""
        self.running.mkdir(parents=True, exist_ok=True)
        with (self.running / "settings-lock").open("w") as file:
            try:
                fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
        return False

    # ---- answering the other router

    def answer(self, verb, given):
        if verb == "history":
            found = {"ids": self.history.ids(), "files": self.private(), "role": apply.role(self.root)}
            return {**found, "digest": self.digest(), "decided": self.decided([])}
        if verb == "entries":
            return {"entries": [e.facts for e in map(self.history.get, given["ids"]) if e]}
        if verb == "file":
            if "data" in given:
                self.receive(given["name"], given["data"], given["at"])
                return {}
            return {"data": self.read_private(given["name"])}
        if verb == "try":
            entry = Entry.read(given["entry"])
            return {"failed": self.try_out(entry, given["files"], given["seconds"])}
        if verb == "wait":
            self.wait(given["id"], given["seconds"])
        elif verb == "keep":
            self.keep(given["id"])
        elif verb == "drop":
            self.drop(given["id"])
        elif verb == "list":
            return Blocklist(self).give()
        elif verb == "attackers":
            return Attackers(self).give()
        elif verb == "force":  # see `choose` in live.py
            file = self.running / "forced"
            write(file, b"") if given.get("on") else file.unlink(missing_ok=True)
        elif verb == "decided":
            self.decided(given["ids"] if isinstance(given.get("ids"), list) else [])
        elif verb == "named":
            public_name.PublicName(self).hear(given)
        elif verb == "backed-up":
            offsite.Offsite(self).hear(given)
        elif verb == "blocked":
            return {"devices": Blocked(self).hear(given.get("devices"))}
        elif verb == "seen":
            return {"devices": seen.Seen(self.kept, self.running).hear(given.get("devices"), self.clock())}
        elif verb == "keys-used":
            return {"used": self.keys_used()}
        elif verb == "attempts":
            return firewall_log.read(self.root)
        elif verb == "tailscale":
            return tailscale.state(self.site(), self.root, self.run)
        else:
            raise ValueError(verb)
        return {}


def people(raw):
    """The public keys in these settings, for SSH and for WireGuard. They are valid: they were in use, or come from such
    settings."""
    devices = (raw.get("wireguard") or {}).get("devices") or []
    ssh = {public_keys.identity(line) for line in (raw.get("ssh") or {}).get("keys") or []}
    return ssh | {("wireguard", d.get("public_key")) for d in devices}


def ssh_access(text, left=None):
    """What these settings say about SSH and Tailscale, with the networks by VLAN, because a name says nothing about who
    is in one.
    left: only for networks that are still in those other settings."""
    raw = meaning(text)
    still = {n["vlan"] for n in meaning(left or text)["networks"].values()}
    away = raw.get("tailscale") or {}
    return (
        raw.get("ssh"),
        away.get("enabled") and away,
        raw.get("wireguard"),
        # with the saved token, a name could be led somewhere else
        raw.get("dns_provider"),
        raw.get("public_name"),
        {n["vlan"] for n in raw["networks"].values() if n.get("ssh")} & still,
    )


def chosen_numbers(raw):
    """The VRRP numbers that these settings name: {network: number}"""
    return {name: n["vrrp_id"] for name, n in raw["networks"].items() if n.get("vrrp_id") is not None}


def with_numbers(raw, numbers):
    """These settings with only these VRRP numbers"""
    networks = {
        name: {k: v for k, v in n.items() if k != "vrrp_id"} | ({"vrrp_id": numbers[name]} if name in numbers else {})
        for name, n in raw["networks"].items()
    }
    return {**raw, "networks": networks}


def heard(was, now):
    """Is there a network in which the routers still hear each other's VRRP while only one of them has the new settings?
    It needs the same card and the same VRRP number. One such network is enough, because a router becomes active in all
    networks or in none (the sync group in generate/failover.py)."""
    old, new = ({(n.interface, n.vrrp_id) for n in site.networks.values()} for site in (was, now))
    return bool(old & new)


def crossed(was, now):
    """An address that one router would get while the other one still has it. One router changes after the other, and
    until then the first one's kernel drops everything that comes from an address of its own, VRRP too. Then both would
    be active."""
    for r in settings.ROUTERS:
        theirs = {n.router(settings.other(r)) for n in was.networks.values()}
        for n in now.networks.values():
            if n.router(r) in theirs:
                return n.router(r)
    return None


def meaning(text):
    """The settings in a file, written so that two files that mean the same look the same: without what only repeats a
    default, and with the few that are always kept, which a file written by hand may leave out."""
    return settings.complete(settings.trim(settings.read(text)))


def _json(value):
    return json.dumps(value).encode()
