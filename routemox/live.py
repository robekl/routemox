"""What a running router does by itself.

`changed` is called by keepalived when this router becomes active or idle. `watch` runs all the time: it tells the other
router how this one is doing, keeps the internet connection going, and keeps the IPv6 announcements right.
"""

import contextlib
import fcntl
import ipaddress
import json
import os
import signal
import socket
import sys
import time
from pathlib import Path

from routemox import (
    acme,
    apart,
    attackers,
    blocked,
    blocklist,
    change,
    firewall_log,
    handover,
    health,
    link,
    logs,
    maintenance,
    metrics,
    offsite,
    providers,
    public_name,
    reach,
    release,
    seal,
    settings,
    stale,
)
from routemox import wireguard as vpn
from routemox.alerts import Alerts, Sender
from routemox.change import Changes
from routemox.faults import GAVE_UP
from routemox.generate import services, wireguard
from routemox.generate.common import HEARTBEAT_PORT, INSIDE, WAN, hostname
from routemox.generate.failover import ALONE, ASIDE, HOLD_FILE, STAY
from routemox.generate.firewall import LOG_COUNTERS, STANDBY, gateway_cards, standby
from routemox.machine import COMMAND, TOOK_TOO_LONG, container, read_json, run, write
from routemox.names import Names
from routemox.timeline import Recorder, Timeline

RUN = Path("/run/routemox")
KEPT = Path("/var/lib/routemox")  # survives a restart
UNSAVED = "unsaved"  # the folder in RUN for what a full disk did not take
SITE = Path("/etc/routemox/site.yaml")
SHAPING = Path("/etc/routemox/shaping.tc")
CARDS = Path("/sys/class/net")
RADVD = Path("/etc/radvd.conf")
ACTIVE = handover.ACTIVE
IP_FREEBIND = 15  # <linux/in.h>; Python has no name for it. Listen even before the address is there.
MODEM = "192.168.100.1"  # where cable modems answer; others may not, so this is only one of the signs
ASIDE_SECONDS = 4  # the other router takes over within one second; after this, take everything back
COPIES_SECONDS = 5
APART_SECONDS = 10  # a confirmed change reaches the other router a moment later; that is no reason to fetch it
NO_LEASE_SECONDS = 20  # networkd waits longer and longer between tries; asking again now is much quicker
CHANGE_SECONDS = 8  # for one command of a role change: the other router is waiting for the internet side
WRONG_SECONDS = 3  # keepalived and what was done about it differ for this long: do it again
LOOK_SECONDS = 5  # between looks at the inside networks while the other router is silent
NO_BLOCK_SECONDS = 600  # IPv4 works and the provider's IPv6 block does not come back: it is gone
FREE_SECONDS = 5
IN_VAIN_SECONDS = 20  # active again and giving up again takes about 10 seconds if nothing has changed
UPDATE_ANYWAY_SECONDS = 14 * 86400
DHCP = "kea-dhcp4-server"
GOODBYE_SECONDS = 1
ATTACKERS_SECONDS = 600
BLOCKED_SECONDS = 5  # whoever blocks a device tells the other router and the firewall at once
BLOCKED_AGAIN_SECONDS = 60
STANDBY_SECONDS = 10  # how often it is looked at whether the firewall knows that this router is idle
SEEN_AGAIN_SECONDS = 600
CHOSEN_SECONDS = 60  # see `chosen`
CERTIFICATE_SECONDS = 60  # how often it is looked at whether it is time to renew it
LOGS_SECONDS = 60  # without a word from logs.py. It writes every 5, but a connection can take longer
LOGS_FAULT_SECONDS = 900
VPN_SECONDS = 10  # how often it is looked at whether WireGuard is as the settings say
NAME_SECONDS = 15  # how often the public address is looked at
NAME_LIMIT_SECONDS = 120  # the longest that telling it to the provider may take
PRIVATE_SECONDS = 300  # so long without a public address, before that is a fault
BACKUP_SECONDS = 600  # the longest that sending many missed copies may take
LIST_SECONDS = 600  # for a new blacklist. The download has a limit of its own, but not the beginning of the answer
# After a handover for maintenance: the time for the other router to report internet, and then for the role to come
# back. Together longer than its own one try takes, which also brings it back.
ONLINE_SECONDS = 15
BACK_SECONDS = 15
QUIET_SECONDS = 10  # an idle router's DHCP server stays quiet this long at a time


def write_json(path, value):
    write(path, json.dumps(value).encode())


# ---- becoming active or idle


def queues_of(active, site):
    """How to look at the queues. Only the active router shapes anything, see `commands`."""
    return metrics.queues if active and site.wan.shaping.enabled else dict


def commands(active, site):
    """Every command for the change, in order."""
    copy = site.pair
    if active:
        return [
            # the connections the other router had, before the first of their packets arrives
            *([("conntrackd", f"-{step}") for step in "cfRB"] if copy else []),
            ("networkctl", "up", WAN),
            *([("tc", "-batch", str(SHAPING))] if site.wan.shaping.enabled else []),
            *([("systemctl", "start", "radvd")] if site.ipv6_networks else []),
            # nothing waits for it: without the kernel's module it fails, and everything else works
            *([("systemctl", "start", "--no-block", wireguard.SERVICE)] if site.vpn else []),
        ]
    return [
        *([("systemctl", "stop", wireguard.SERVICE)] if site.vpn else []),
        *([("systemctl", "stop", "miniupnpd")] if site.port_mapping.enabled else []),
        *([("systemctl", "stop", "radvd")] if site.ipv6_networks else []),
        # Taking the internet side down makes the kernel forget every connection that used it. conntrackd would copy
        # that to the router that is just taking over, so it is stopped first (measured).
        *([("systemctl", "stop", "conntrackd")] if copy else []),
        ("networkctl", "down", WAN),
        *([("systemctl", "start", "conntrackd"), ("conntrackd", "-t"), ("conntrackd", "-n")] if copy else []),
    ]


def changed(state, site):
    """keepalived may call this again before the last call is finished. Calls wait for each other, and each acts on the
    newest state."""
    RUN.mkdir(parents=True, exist_ok=True)
    (RUN / "role").write_text(state)
    # for mdns.py, which has no rights. keepalived starts this with a umask that would close both (keepalived.conf(5))
    RUN.chmod(0o755)
    (RUN / "role").chmod(0o644)
    if state == ACTIVE and site.pair:  # at once: an earlier change may take long, and devices are waiting
        take(site, tries=1)
    with (RUN / "changing").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = (RUN / "role").read_text()
        done = RUN / "done"
        if done.exists() and done.read_text() == state:
            return
        if site.pair:
            take(site)
        if state == ACTIVE and site.ipv6_networks:
            try:
                announce(site, recall_json("prefixes.json"))
            except OSError as error:  # a full disk. The internet matters more, and the watch service tries again
                print(f"announcements: {error}", flush=True)
        # keepalived makes no router active whose firewall is not loaded (health.py). But that check runs every other
        # second, and without a firewall the internet side must not come up even for that long.
        complete = state != ACTIVE or not health.failures({"firewall": health.firewall})
        if not complete:
            print("the firewall is not loaded, so the internet side stays down", flush=True)
        for command in commands(state == ACTIVE, site) if complete else ():
            result = run(*command, seconds=CHANGE_SECONDS)
            if result.returncode != 0:
                print(f"{' '.join(command)}: {result.stderr.strip()}", flush=True)
                complete = complete and command[0] != "networkctl"
        if complete:  # otherwise the watch service does it again
            done.write_text(state)
        else:
            done.unlink(missing_ok=True)


def take(site, tries=2):
    """Take what is sent to the gateways, or ignore it, whatever the newest role asks for. Only one at a time reads the
    role and acts on it: otherwise a change to idle that is still going on could have the last word, and the active
    router would ignore its devices.

    The active router must take it, so it tries again after an error. Not after a program that hangs: the internet side
    waits for this."""
    with (RUN / "gateways").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        active = read_text(RUN / "role") == ACTIVE
        for _ in range(tries if active else 1):
            done = run("nft", standby(site, active), seconds=CHANGE_SECONDS)
            if done.returncode == 0:
                return
            print(f"gateways: {done.stderr.strip()}", flush=True)
            if done.returncode == TOOK_TOO_LONG:
                return


def stand_by(site):
    """A firewall that was just loaded takes what is sent to the gateways. On the idle router, this puts that right
    within 10 seconds. Not while the role changes: `changed` does it itself then, and knows the newest role."""
    with (RUN / "changing").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        role = read_text(RUN / "role")
        if not role or read_text(RUN / "done") != role:
            return
        done = run("nft", "--json", "list", "set", "inet", "routemox", STANDBY, seconds=health.NFT_SECONDS)
        with contextlib.suppress(ValueError, KeyError, StopIteration):  # not loaded yet
            there = next(p["set"] for p in json.loads(done.stdout)["nftables"] if "set" in p).get("elem", [])
            if set(there) != (set() if role == ACTIVE else gateway_cards(site)):
                take(site)


def gateway_here(site):
    """Does this router have the gateway address right now? keepalived gives and takes all of them together."""
    n = next(iter(site.networks.values()))
    return f" {n.gateway}/" in run("ip", "-4", "-o", "address", "show", "dev", n.gateway_interface).stdout


# ---- IPv6 announcements


def announce(site, prefixes):
    """Write radvd's file. True if it changed. prefixes: {network: {prefix: when it was replaced, or None}}"""
    known = [
        services.Announced(name, ipaddress.IPv6Network(prefix), replaced is None)
        for name, found in prefixes.items()
        if name in site.networks
        for prefix, replaced in found.items()
    ]
    text = services.radvd(site, known)
    if RADVD.exists() and RADVD.read_text() == text:
        return False
    write(RADVD, text.encode())
    return True


def delegated(site, addresses):
    """{network: prefix} that networkd took from the provider's block. addresses: `ip -j -6 address`"""
    found = {}
    cards = {n.interface: n for n in site.ipv6_networks}
    for card in addresses:
        network = cards.get(card.get("ifname"))
        for a in card.get("addr_info", []) if network else []:
            prefix = ipaddress.ip_network(f"{a['local']}/64", strict=False)
            if a.get("scope") == "global" and prefix != network.local_ipv6:
                found[network.name] = str(prefix)
    return found


def merge(prefixes, now_has, now):
    """A prefix that another one replaced is announced as old for a day. One that is only missing, because the
    internet connection is down or this router has just become active, stays as it was: devices must not drop it over
    a gap."""
    result = {}
    for name in {*prefixes, *now_has}:
        kept = {p: t for p, t in prefixes.get(name, {}).items() if t is None or now - t < services.OLD_BLOCK_SECONDS}
        current = now_has.get(name)
        if current:
            old = sorted(((t or now, p) for p, t in kept.items() if p != current), reverse=True)
            kept = {p: t for t, p in old[: services.MOST_OLD_BLOCKS]} | {current: None}
        result[name] = kept
    return result


# ---- always running

ROOT = Path("/")
BLOCKLIST = ROOT / blocklist.STATE


def is_report(message):
    """Has it what every report has? Else one odd packet would end this service."""
    failed = message.get("failed", [])
    return (
        isinstance(message.get("role", 0), str | None)
        and isinstance(failed, list)
        and all(isinstance(f, str) for f in failed)
    )


class Watch:
    def __init__(self, router, site):
        self.router, self.site = router, site
        self.partner = settings.other(router) if site.pair else None
        self.container = container()
        self.program = release.known()  # what runs, also while a newer one is being put in place
        self.no_lease_since = None
        self.had_route = self.online = False
        self.socket = None
        self.changes = Changes(router)
        self.settings = self.changes.version() if SITE.exists() else ""
        self.pings = reach.Pings([a for s in site.dns_upstream for a in settings.DNS_SERVICES[s].addresses])
        self.heard = None
        self.silent_since = None
        self.aside_since = None
        self.copies = {}
        self.copies_at = 0
        self.decided = None
        self.apart_since = None
        self.meter = metrics.Meter(read_json(RUN / "metrics.json", None))
        self.wrong_since = None
        self.rival = apart.Rival(router)
        self.seal = seal.Seal()
        self.seal.go_on(RUN / "partner.json", time.monotonic())
        self.both = None  # {"since", "reach"} while both are active
        self.given_up = None  # see apart.may_return
        self.returned = None  # {"at", "why", "vain"}: the last time it came back after giving up
        self.reach = None  # how many devices this router reaches now, while the other one has given up
        self.leases = []
        self.looked_at = 0
        self.no_block_since = {}
        self.stay_since = None
        self.dhcp_quiet_at = None
        self.leaving = None  # why this router is stepping aside
        self.list_asked = self.attackers_asked = 0
        self.good_since = None  # since when every service here works
        self.backup_again = self.name_again = 0  # not before
        self.private_since = None
        self.vpn_wrong, self.vpn_again = 0, 0  # looks in a row at which it was not right
        self.certificate_problem, self.certificate_again = None, 0
        self.logs_silent_since = None
        self.name_problem = None  # why the public name does not lead here
        self.seen_at = self.counted_at = 0
        self.stood_at = 0
        self.blocked_due = {}  # {what is to be done about blocked devices: when}
        self.stale, self.stale_at = [], 0
        self.calm_since = None
        self.news = None  # events from the other router
        self.troubles = set()  # what a full disk did not take: said once
        self.recorder = Recorder(lambda: Timeline(router, site, RUN, KEPT, all_leases, run))
        self.names = Names(site, all_leases, lock=self.changes.lock)
        self.alerts = Sender(Alerts(router, site, self.changes.folder, KEPT))

    def open(self):
        if held() < 0:  # left over from an earlier run. A 1 is not: settings are being changed right now
            step_aside(False)
        run("systemctl", "--no-block", "start", DHCP)  # stopped after giving up; otherwise this does nothing
        self.pings.open()
        self.recorder.start()
        self.names.start()
        self.alerts.start()
        if self.partner:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.socket.setsockopt(socket.IPPROTO_IP, IP_FREEBIND, 1)
            self.socket.bind((str(self.site.sync_address(self.router)), HEARTBEAT_PORT))
            self.socket.setblocking(False)

    def listen(self):
        """The newest message from the other router, if any."""
        newest = None
        while True:
            try:
                data, sender = self.socket.recvfrom(65535)  # as long as a UDP packet can be
                if sender[0] != str(self.site.sync_address(self.partner)):
                    continue
                message = self.seal.open(data, time.monotonic())
                if message is None:
                    continue
                if isinstance(message.get("events"), list):
                    self.news = message["events"]
                elif is_report(message):
                    newest = message
            except BlockingIOError:
                return newest
            except OSError:
                return None

    def tell(self, message):
        try:
            address = str(self.site.sync_address(self.partner)), HEARTBEAT_PORT
            self.socket.sendto(self.seal.pack(message, time.monotonic()), address)
        except OSError:
            pass  # the link is down; the other router notices the silence

    @contextlib.contextmanager
    def despite_a_full_disk(self, what):
        """This service must go on, and say it once."""
        try:
            yield
            self.troubles.discard(what)
        except OSError as error:
            if what not in self.troubles:
                print(f"{what}: {error}", flush=True)
            self.troubles.add(what)

    def note(self, name, value):
        """`remember`, but with a full disk the value waits in memory, and counts from there."""
        waiting = RUN / UNSAVED / name
        with self.despite_a_full_disk(name):
            try:
                remember(name, value)
                waiting.unlink(missing_ok=True)
            except OSError:
                if read_text(waiting) != value:
                    write(waiting, value.encode())
                raise

    def save_the_rest(self):
        for waiting in (RUN / UNSAVED).glob("*"):
            self.note(waiting.name, read_text(waiting))

    def internet(self, active, now):
        """Keep the internet connection going on the active router. Returns whether it has a way out."""
        words = run("ip", "-4", "route", "show", "default", "dev", WAN).stdout.split() if active else []
        route = "via" in words
        if route:
            self.note("gateway", words[words.index("via") + 1])
        if not active or route:
            self.no_lease_since = None
        elif self.no_lease_since is None:
            self.no_lease_since = now
        elif now - self.no_lease_since >= NO_LEASE_SECONDS:
            run("networkctl", "reconfigure", WAN)
            self.no_lease_since = now
        # with a fixed address the route is there at once, even while the modem still starts; so the answers count too
        online = active and self.pings.there()
        if (route and not self.had_route) or (online and not self.online):
            # Unbound remembers for minutes that the servers did not answer
            run("unbound-control", "flush_infra", "all")
        if route and not self.had_route and self.site.port_mapping.enabled:
            # it reads the internet address only when it starts (measured)
            run("systemctl", "restart", "miniupnpd")
        self.had_route, self.online = route, online
        return route

    def ipv6(self, active, now):
        before = recall_json("prefixes.json")  # kept, so that an old block is still taken back (RFC 9096, section 3.5)
        if active:
            found = json.loads(run("ip", "-j", "-6", "address", "show").stdout or "[]")
            blocks = delegated(self.site, found)
            after = merge(before, blocks, now)
            for name in after:
                # IPv4 works, so this is not just a gap
                missing = self.site.networks.get(name) and name not in blocks and self.online
                since = self.no_block_since.setdefault(name, now) if missing else self.no_block_since.pop(name, now)
                if missing and (not self.site.wan.ipv6 or now - since >= NO_BLOCK_SECONDS):
                    after[name] = {p: t or now for p, t in after[name].items()}
            if after != before:
                self.note("prefixes.json", json.dumps(after))
            with self.despite_a_full_disk("announcements"):
                if announce(self.site, after):
                    run("systemctl", "reload-or-restart", "radvd")
            return after
        return before

    def in_step(self, now):
        """How well connections and leases are copied. Asked for every few seconds only."""
        if self.partner and now - self.copies_at >= COPIES_SECONDS:
            self.copies_at = now
            internal, external = connection_counts(run("conntrackd", "-s").stdout)
            try:
                pairs = health.kea("status-get")["arguments"]["high-availability"]
                leases = pairs[0]["ha-servers"]["local"]["state"]
            except (OSError, ValueError, KeyError, IndexError):
                leases = None
            self.copies = {"connections": internal, "copied": external, "leases": leases}
        return self.copies

    def look_after_role(self, mine, now):
        """Step aside when asked to, or when only this router has no internet: for the one try, or because the other one
        had internet and asks for the role back.

        A router in maintenance is left alone, unless it was active with internet, and this one took over and had none
        since. After a power cut nobody knows that of either, and the modem may only need longer."""
        partner = self.heard
        if self.aside_since is not None:
            moved = partner and partner["at"] >= self.aside_since and partner["role"] == handover.ACTIVE
            if moved or now - self.aside_since > ASIDE_SECONDS:
                # moved: this router is idle from now on. Not moved: it takes everything back.
                step_aside(False)
                self.aside_since = self.leaving = None
                print("moved" if moved else "taken back", flush=True)
            return
        asked = RUN / "asked"
        if asked.exists():
            self.leave(mine, {"why": "asked", "by": read_text(asked)}, now)
            asked.unlink(missing_ok=True)  # only now, so that `moving` sees one or the other
            return
        active = mine["role"] == handover.ACTIVE
        there, better = active and self.pings.there(), RUN / "better"  # a file, because this service may start again
        if there:
            better.unlink(missing_ok=True)
        elif not active and partner and partner["role"] == handover.ACTIVE and partner.get("internet"):
            better.touch()
        modem = active and not there and reach.modem_answers({MODEM, *filter(None, [recall("gateway")])})
        tried = max(filter(None, (mine["tried"], (partner or {}).get("tried"))), default=None)
        refused = handover.refusals(mine, partner, now)
        possible = not any(r.final for r in refused)
        left_alone = not better.exists() and "in-maintenance" in [r.code for r in refused]
        ready = possible and not mine["unconfirmed"] and not left_alone
        seen = {"active": active, "internet": there, "modem": modem, "ready": ready, "tried": tried}
        self.silent_since, decided = handover.one_try(self.silent_since, seen, now)
        if possible and not there and partner.get("back"):
            decided = "try"
        if decided != self.decided:
            print(f"internet: {decided}", flush=True)
            self.decided = decided
        if decided == "try":
            self.note("tried", str(int(now)))
            self.leave({**mine, "tried": int(now)}, {"why": "internet"}, now)

    def look_after_truth(self, role, now):
        """keepalived starts a program for each change of role, and two of them may overtake each other. So compare what
        was done with what keepalived really does."""
        if self.changes.changing():  # the settings in use and those in the file may differ for a moment
            self.wrong_since = None
            return
        if self.partner and gateway_here(self.site) != (role == ACTIVE):
            right = handover.IDLE if role == ACTIVE else ACTIVE
        elif role and read_text(RUN / "done") != role:
            right = role
        else:
            self.wrong_since = None
            return
        self.wrong_since = self.wrong_since or now
        if now - self.wrong_since >= WRONG_SECONDS:
            print(f"put right: {role} to {right}", flush=True)
            self.wrong_since = None
            changed(right, self.site)

    def look_after_both(self, mine, now):
        """The other router is active too, or silent. See apart.py."""
        partner = self.heard if self.heard and now - self.heard["at"] <= handover.FRESH_SECONDS else None
        if self.given_up:
            self.look_after_return(partner, now)
            return
        if mine["role"] != ACTIVE:
            self.rival.close()
            self.both = None
            if held() == ALONE:
                hold(0)
            return
        if partner:
            self.rival.close()
            there, theirs = partner["role"] == ACTIVE, partner.get("reach")
        else:
            there, theirs = self.rival.look(now, recall("gateway") or MODEM, self.both and self.both["reach"])
        if there:
            self.both = self.both or {"since": now, "reach": None}
            lasted = now - self.both["since"]
            if self.both["reach"] is None and lasted >= 1:
                self.both["reach"] = self.look_inside(now)[0]
            if apart.gives_up(self.router, self.both["reach"], theirs, lasted):
                self.give_up(self.both["reach"], theirs, partner, now)
            return
        self.both = None
        if partner:
            if held() == ALONE:
                hold(0)
            if GAVE_UP not in partner.get("failed", ()):
                self.reach = None
            elif now - self.looked_at >= LOOK_SECONDS:
                self.reach = self.look_inside(now)[0]  # it compares, and comes back if it reaches more
        elif held() in (0, ALONE) and now - self.looked_at >= LOOK_SECONDS:
            answered, asked, _ = self.look_inside(now)
            hold(ALONE if asked and not answered else 0)

    def look_inside(self, now):
        self.looked_at = now
        return apart.look_inside(self.site, self.partner, now, self.leases)

    def give_up(self, reach, theirs, partner, now):
        print(f"both active: this router reaches {reach} devices, the other one {theirs}, so it gives up", flush=True)
        last = self.returned
        soon = last and 0 <= now - last["at"] < IN_VAIN_SECONDS
        vain = {last["why"]: last["vain"].get(last["why"], 0) + 1} if soon else {}
        self.given_up = {"at": now, "answered": reach, "heard": now if partner else None, "vain": vain}
        self.given_up["more_since"] = None
        self.both = self.reach = None
        hold(ASIDE)
        # The other router's DHCP server does not answer while this one runs (Kea's manual, hot-standby). Without
        # waiting: it takes up to half a minute to stop while the link is down (measured).
        run("systemctl", "--no-block", "stop", DHCP)

    def look_after_return(self, partner, now):
        hold(ASIDE)  # a change of settings writes there too
        if partner:
            self.given_up["heard"] = now
        elif self.given_up["heard"] is None and now - self.looked_at < LOOK_SECONDS:
            return
        answered, _, partner_inside = self.look_inside(now)
        # without the link the other one's number is not known, only that this one lost with its own
        theirs = partner.get("reach") if partner else self.given_up["answered"]
        more = theirs is not None and answered >= theirs + apart.MORE_DEVICES
        self.given_up["more_since"] = (self.given_up["more_since"] or now) if more else None
        seen = {"partner_inside": partner_inside, "partner": partner}
        why = apart.may_return(self.given_up, seen, now)
        if why:
            print(f"both active: over ({why})", flush=True)
            self.returned = {"at": now, "why": why, "vain": self.given_up["vain"]}
            self.given_up = None
            run("systemctl", "--no-block", "start", DHCP)
            hold(0)

    def look_after_dhcp(self, mine, now):
        """Without the link, each DHCP server believes that the other one is gone, and both would hand out the same
        addresses (Kea's manual, max-unacked-clients). So the idle router's stays quiet, a few seconds at a time."""
        if self.given_up:
            return  # it does not run
        silent = not self.heard or now - self.heard["at"] > handover.FRESH_SECONDS
        try:
            if silent and mine["role"] != ACTIVE:
                if self.dhcp_quiet_at is None or now - self.dhcp_quiet_at >= QUIET_SECONDS / 3:
                    health.kea("dhcp-disable", **{"max-period": QUIET_SECONDS, "origin": "user"})
                    self.dhcp_quiet_at = now
            elif self.dhcp_quiet_at is not None:
                health.kea("dhcp-enable", origin="user")
                self.dhcp_quiet_at = None
        except (OSError, ValueError):
            pass  # it is restarting, or not well, which the health check says

    def look_after_settings(self, mine, now):
        """Start over when they changed, go back if nobody confirmed them, and fetch what the other router has."""
        if SITE.exists() and self.changes.version() != self.settings:
            self.recorder.finish(1)  # an event cut off in the middle would be written again
            os.execv(sys.executable, [sys.executable, "-m", "routemox", "watch"])  # noqa: S606
        waiting = self.changes.pending()
        if waiting and self.changes.lapsed(waiting):
            start("lapse")
        mine["history"], mine["entries"] = self.changes.digest(), len(self.changes.history.ids())
        partner = self.heard if self.heard and now - self.heard["at"] <= handover.FRESH_SECONDS else {}
        if not mine["entries"] and mine["role"] == ACTIVE and (not self.partner or partner.get("entries") == 0):
            with self.despite_a_full_disk("history"):
                self.changes.begin()
        apart = self.changes.behind() or (partner and partner.get("history") != mine["history"])
        if not apart or waiting or partner.get("unconfirmed"):
            self.apart_since = None
        elif self.apart_since is None:
            self.apart_since = now
        elif now - self.apart_since >= APART_SECONDS and self.changes.may_try(partner.get("history")):
            self.apart_since = now
            start("catch-up")
        mine["behind"] = bool(self.changes.trouble())
        # left over from a change whose program was stopped
        idle = held() == STAY and not waiting and not self.changes.changing()
        self.stay_since = (self.stay_since or now) if idle else None
        if idle and now - self.stay_since >= FREE_SECONDS:
            hold(0)

    def look_after_list(self, mine, now):
        """The DNS blacklist: a new one every day, or the one that the active router has."""
        partner = self.heard if self.heard and now - self.heard["at"] <= handover.FRESH_SECONDS else {}
        theirs = partner.get("list") if partner.get("role") == ACTIVE else None
        if not self.site.blocking.enabled or mine["unconfirmed"]:
            return
        state = read_json(BLOCKLIST, {})
        # not only from the file: with a full disk, or a clock that was wrong, it would be asked for every second
        asked = [t for t in (state.get("asked", 0), self.list_asked) if t <= now]
        state["asked"] = max(asked, default=0)
        # the download needs this router's own DNS server, which comes up later than the connection after a restart
        online = mine["internet"] and "dns" not in mine["failed"]
        if blocklist.due(state, now, mine["role"] == ACTIVE, online, theirs, blocklist.kept()):
            self.list_asked = now
            start("new-list", seconds=LIST_SECONDS)

    def look_after_attackers(self, mine, now):
        """The firewall's lists of known attackers: new ones every day, or those that the active router has."""
        partner = self.heard if self.heard and now - self.heard["at"] <= handover.FRESH_SECONDS else {}
        theirs = partner.get("attackers") if partner.get("role") == ACTIVE else None
        if mine["unconfirmed"]:
            return
        if 0 <= now - self.attackers_asked < attackers.COPY_SECONDS:
            return  # the program that was started may not have written anything down yet
        state, tried = attackers.about(ROOT, attackers.STATE), attackers.tries(ROOT)
        online = mine["internet"] and "dns" not in mine["failed"]
        if attackers.due(self.site, state, tried, now, mine["role"] == ACTIVE, online, theirs):
            self.attackers_asked = now
            start("new-attackers", seconds=ATTACKERS_SECONDS)

    def backup_problem(self):
        """Why the settings are not on the other machine, once that is not only for a moment."""
        state = offsite.Offsite(self.changes).state(self.site.backup) if self.site.backup else {}
        return state.get("problem") if state.get("tries", 0) >= offsite.TELL_AFTER else None

    def look_after_backup(self, mine, now):
        """A copy of each confirmed change goes to another machine."""
        if not self.site.backup or mine["role"] != ACTIVE or mine["unconfirmed"] or now < self.backup_again:
            return
        sent = offsite.Offsite(self.changes).state(self.site.backup)
        if offsite.due(self.site.backup, sent, self.changes.history.ids(), now):
            self.backup_again = now + 30  # the program that was started may not have written anything down yet
            if offsite.Offsite(self.changes).missing(self.site.backup):  # an entry that cannot be read is not sent
                start("send-backup", seconds=BACKUP_SECONDS)

    def look_after_vpn(self, active, now):
        """Is WireGuard as the settings say, and only on the active router? If not, it is set up again. Nothing waits
        for it at a change or a failover, so what fails there is noticed here. Returns whether it is wrong for a while:
        right after a failover it is only on its way."""
        if self.site.vpn and not 0 <= self.vpn_again - now <= VPN_SECONDS:
            self.vpn_again, root = now + VPN_SECONDS, Path("/")
            good = vpn.right(self.site, root, run) if active else not vpn.there(root)
            self.vpn_wrong = 0 if good else self.vpn_wrong + 1
            if self.vpn_wrong % 3 == 2:  # the second look in a row, and then every third
                run("systemctl", *(("reload-or-restart", "--no-block") if active else ("stop",)), wireguard.SERVICE)
        return self.vpn_wrong >= 2

    def look_after_certificate(self, mine, now):
        """The one from Let's Encrypt. The active router renews it; both say when something is wrong with it."""
        if not self.site.page_name:
            self.certificate_problem = None
        elif not 0 <= self.certificate_again - now <= CERTIFICATE_SECONDS:
            self.certificate_again = now + CERTIFICATE_SECONDS
            state = acme.Acme(self.changes).state(self.site)
            found, active = acme.about(self.changes.folder, self.site.page_name), mine["role"] == ACTIVE
            self.certificate_problem = acme.problem(state, found, now, active)
            ready = mine["role"] == ACTIVE and not mine["unconfirmed"] and self.online
            if ready and acme.due(state, now):
                start("renew-certificate", seconds=2 * acme.ISSUE_SECONDS)

    def sending_logs(self, now):
        """How it goes, for the page, and a fault if it has not worked for a while: a server at home restarts too. The
        program itself tries again and again."""
        if not self.site.logs:
            return {}
        about = logs.heard(logs.STATE)
        if about and 0 <= now - about["at"] <= LOGS_SECONDS:
            self.logs_silent_since = None
        else:
            self.logs_silent_since = since = self.logs_silent_since or now
            if now - since < LOGS_SECONDS:  # it has just been turned on
                return {"sending": None, "logs": None}
            about = {"problem": "not-running", "said": "", "since": since, "sent": None}
        lasting = about["problem"] and now - about["since"] >= LOGS_FAULT_SECONDS
        known = {part: about[part] for part in ("problem", "said", "since", "sent")}
        return {"sending": known, "logs": about["problem"] if lasting else None}

    def look_after_name(self, mine, now):
        """The public name leads to the address that the active router has now."""
        if not self.site.public_name.update or mine["role"] != ACTIVE or mine["unconfirmed"]:
            self.name_problem = None
            return
        if 0 <= self.name_again - now <= NAME_SECONDS:
            return
        self.name_again = now + NAME_SECONDS
        wanted, problem = public_name.addresses(self.site)
        state = public_name.PublicName(self.changes).state(self.site)
        lasting = state.get("tries", 0) >= public_name.TELL_AFTER
        lasting = lasting or state.get("problem") in {*providers.FINAL, "strange"}
        # some modems hand out an address of their own while they start
        self.private_since = (self.private_since or now) if problem else None
        private = problem and now - self.private_since >= PRIVATE_SECONDS
        self.name_problem = problem if private else (state.get("problem") if lasting else None)
        # without internet access, trying would only make the next wait longer
        if self.online and public_name.due(self.site.dns_provider.service, state, wanted, now):
            start("send-name", seconds=NAME_LIMIT_SECONDS)

    def look_after_blocked(self, mine, now):
        """Whoever blocks a device tells the firewall and the other router at once. This is for when one of them did not
        answer then, and for the end of a pause: only then does the firewall forget all addresses of that device."""
        partner = self.heard if self.heard and now - self.heard["at"] <= handover.FRESH_SECONDS else {}
        theirs = partner.get("blocked")  # None: it runs an older version, which does not know about it
        wrong = {
            "load-blocked": not blocked.loaded(blocked.saved(KEPT, RUN, now), RUN, now),
            "share-blocked": theirs not in (None, mine["blocked"]),
        }
        for what, is_wrong in wrong.items():
            if not is_wrong:
                self.blocked_due.pop(what, None)
            elif now >= self.blocked_due.setdefault(what, now + BLOCKED_SECONDS):
                self.blocked_due[what] = now + BLOCKED_AGAIN_SECONDS
                start(what)

    def look_after_standby(self, now):
        if self.partner and not 0 <= now - self.stood_at < STANDBY_SECONDS:
            self.stood_at = now
            stand_by(self.site)

    def look_after_seen(self, mine, now):
        """The router that stands by does not see what devices send. So it gets the list of their addresses now and
        then, and has it when it takes over. That is more often than a device without a lease would seem to be gone."""
        partner = self.heard if self.heard and now - self.heard["at"] <= handover.FRESH_SECONDS else {}
        shortest = min(n.lease_minutes for n in self.site.networks.values()) * 60
        due = not 0 <= now - self.seen_at < min(SEEN_AGAIN_SECONDS, shortest / 2)
        # without "seen" in its report, it runs an older version, which does not know the question
        if mine["role"] == ACTIVE and partner.get("seen") and due:
            self.seen_at = now
            start("share-seen")

    def look_after_firewall_log(self, now):
        """What the firewall counted, for the program that writes its log. It has no right to ask for that itself."""
        if self.site.firewall_log and not 0 <= now - self.counted_at < firewall_log.MINUTE:
            self.counted_at, found = now, {"at": now}
            for side, name in LOG_COUNTERS.items():
                done = run("nft", "--json", "list", "counter", "inet", "routemox", name, seconds=health.NFT_SECONDS)
                with contextlib.suppress(ValueError, KeyError, TypeError):  # not loaded yet
                    parts = json.loads(done.stdout)["nftables"] if done.returncode == 0 else []
                    found[side] = next(p["counter"]["packets"] for p in parts if "counter" in p)
            write_json(firewall_log.COUNTED, found)

    def look_after_updates(self, mine, now):
        """Services that still use files from before an update. The router that stands by restarts for that; the active
        one only says so (see stale.py)."""
        if not 0 <= now - self.stale_at < stale.LOOK_SECONDS:
            # during an update, much of it is true only for a moment
            self.stale, self.stale_at = stale.services() if stale.settled(now) else [], now
        mine["stale"] = self.stale
        if not self.calm(mine, now):
            self.calm_since = None
        elif self.calm_since is None or self.calm_since > now:
            self.calm_since = now
        elif self.stale and now - self.calm_since >= stale.CALM_SECONDS and stale.settled(now):
            last = int(recall("restarted-for-update") or 0)
            if last <= now and (stale.updated() or 0) <= last:
                return  # nothing was installed since then, so another restart would not help either
            try:
                remember("restarted-for-update", str(int(now)))
            except OSError:  # a full disk: it would restart again and again
                return
            if not restart():  # try again after the same wait
                (KEPT / "restarted-for-update").unlink(missing_ok=True)
                self.calm_since = None

    def calm(self, mine, now):
        """Does this router stand by, with nothing going on, and does the other one do all the work?"""
        partner = self.heard if self.heard and now - self.heard["at"] <= handover.FRESH_SECONDS else {}
        return bool(
            mine["role"] == handover.IDLE == read_text(RUN / "done")
            and not mine["held"]  # someone is working on it
            and not mine["failed"]
            and mine.get("leases") == "hot-standby"
            and partner.get("role") == ACTIVE
            and partner.get("internet")
            and not partner.get("leaving")  # it is about to step aside, and this router has to take over
            and health.well(partner, now)
            and not (mine["unconfirmed"] or partner.get("unconfirmed") or self.changes.changing())
            and not (self.given_up or self.aside_since)
        )

    def leave(self, mine, why, now):
        self.leaving = why
        mine = {**mine, "leaving": why}
        write_json(RUN / "status.json", {**mine, "at": now})
        self.tell(mine)  # the other one must know before it takes over
        step_aside(True)
        self.aside_since = now

    def chosen(self, role, now):
        """Is this router active although it has a fault, because someone wanted that? It ends when the other one takes
        over, or when the fault has gone for a while: the next one shall count again."""
        try:
            age = now - health.FORCED.stat().st_mtime
        except OSError:
            return False
        repaired = self.good_since is not None and now - self.good_since >= CHOSEN_SECONDS
        if not 0 <= age < CHOSEN_SECONDS and (role != ACTIVE or repaired):
            health.FORCED.unlink(missing_ok=True)
        return role == ACTIVE

    def step(self, now):
        role = read_text(RUN / "role")
        if not self.partner and role != ACTIVE and health.failures({"firewall": health.firewall}) == []:
            # A router on its own is always active. keepalived does not say so when it starts that way (measured).
            # Without its firewall it stays off the internet.
            changed(ACTIVE, self.site)
            role = ACTIVE
        self.look_after_truth(role, now)
        self.look_after_standby(now)
        active = role == ACTIVE
        if active:
            self.pings.tick()
        route = self.internet(active, now)
        self.save_the_rest()
        fact = maintenance.read(KEPT, RUN)
        forced = self.chosen(role, now)
        mine = {
            "router": self.router,
            "pair": self.site.pair,
            "role": role,
            "failed": health.failures({"firewall": health.firewall, "dhcp": health.dhcp, "dns": self.dns}),
            "connected": connected(),
            "internet": active and self.pings.there(),
            "route": route,
            "prefixes": self.ipv6(active, now) if self.site.ipv6_networks else {},
            "settings": self.settings,
            "unconfirmed": self.changes.pending() is not None,
            "tried": int(recall("tried") or 0) or None,
            "reach": self.both["reach"] if self.both else self.reach,
            "have": self.recorder.have,
            "leaving": self.leaving,
            "alerts": self.alerts.problem,
            "program": self.program,
            "knows": change.LATER,
            "container": self.container,
            "list": blocklist.there(),
            "attackers": attackers.there(self.site),
            "maintenance": fact,
            "forced": forced,
            "backup": self.backup_problem(),
            "public_name": self.name_problem,
            "wireguard": self.look_after_vpn(active, now),
            "certificate": self.certificate_problem,
            **self.sending_logs(now),
            "blocked": blocked.identity(blocked.saved(KEPT, RUN, now)),
            "seen": True,  # this version knows the question, see `look_after_seen`
            "held": fact["router"] == self.router,
            "back": wants_back(now),
            **self.in_step(now),
        }
        self.good_since = None if mine["failed"] else self.good_since or now
        if self.given_up:
            mine["failed"].append(GAVE_UP)
        self.look_after_settings(mine, now)
        self.look_after_list(mine, now)
        self.look_after_attackers(mine, now)
        self.look_after_blocked(mine, now)
        self.look_after_seen(mine, now)
        self.look_after_firewall_log(now)
        self.look_after_backup(mine, now)
        self.look_after_name(mine, now)
        self.look_after_certificate(mine, now)
        self.look_after_updates(mine, now)
        if self.meter.step(now, metrics.counters(), self.pings.history, active, queues_of(active, self.site)):
            write_json(RUN / "metrics.json", self.meter.keep())
        mine["point"] = self.meter.newest
        write_json(RUN / "status.json", {**mine, "at": now})
        if self.partner:
            self.tell(mine)
            heard = self.listen()
            if heard:
                self.heard = {**heard, "at": now}
                with self.despite_a_full_disk("maintenance"):
                    maintenance.hear(heard.get("maintenance"), KEPT, RUN)
                self.meter.hear(heard.get("point"))
                write_json(RUN / "partner.json", self.heard)
                if not active and heard.get("role") == ACTIVE and heard.get("prefixes"):
                    # ready to announce the same block at once, should this router become active
                    if recall_json("prefixes.json") != heard["prefixes"]:
                        self.note("prefixes.json", json.dumps(heard["prefixes"]))
            self.look_after_both(mine, now)
            self.look_after_dhcp(mine, now)
            if not self.given_up:
                self.look_after_role(mine, now)
        partner = self.heard if self.heard and now - self.heard["at"] <= handover.FRESH_SECONDS else None
        self.recorder.hand(now, mine, partner, self.news)
        self.news = None
        if partner and self.recorder.packet:
            self.tell({"events": self.recorder.packet})

    def dns(self):
        return health.dns_or_loading(f"{hostname(self.router)}.{self.site.domain}")

    def forever(self):
        signal.signal(signal.SIGTERM, lambda *_: sys.exit())
        print(f"router {self.router}, container {self.container or 'unknown'}, version {self.program}", flush=True)
        self.open()
        with contextlib.suppress(OSError):  # a full disk: then somebody may be asked about it
            self.changes.ask_only_from_now_on()
        try:
            while True:
                started = time.monotonic()
                self.step(time.time())
                time.sleep(max(0.05, 1 - (time.monotonic() - started)))
        except SystemExit:
            self.say_goodbye()
            raise

    def say_goodbye(self):
        """If the container is shutting down, and not only this service, that is a line in the timeline. keepalived is
        stopped after this service (systemd.unit(5), "After="), and only then the other router takes over. So this takes
        a second at most, whether it works or not."""
        end = time.monotonic() + GOODBYE_SECONDS
        now = time.time()
        why = read_text(RUN / "restarting") or None
        # one that this program asked for needs no question, which can take too long just then
        stopping = bool(why) or (
            run("systemctl", "is-system-running", seconds=GOODBYE_SECONDS).stdout.strip() == "stopping"
        )
        if self.recorder.finish(max(0.05, end - time.monotonic()), now if stopping else None, why) and stopping:
            if self.partner and self.recorder.packet:
                self.tell({"events": self.recorder.packet})


def all_leases():
    answer = health.kea("lease4-get-all")
    if answer.get("result") not in (0, 3):  # 3: no leases (Kea manual, "lease4-get-all")
        raise ValueError(answer.get("text"))
    return answer.get("arguments", {}).get("leases", [])


def start(command, seconds=None):
    """In a unit of its own: it outlives a restart of this service, and a second one is refused while it runs. seconds:
    then it is stopped."""
    limit = [f"--property=RuntimeMaxSec={seconds}"] if seconds else []
    run("systemd-run", "--collect", "--quiet", f"--unit=routemox-{command}", *limit, COMMAND, command)


def restart():
    """The whole container, for a finished update. The file tells the timeline why, and is gone after the start."""
    print("restart: an update replaced files in use", flush=True)
    write(RUN / "restarting", b"update")
    done = run("systemctl", "--no-block", "reboot")
    if done.returncode != 0:
        print(f"restart: {done.stderr.strip()}", flush=True)
        (RUN / "restarting").unlink()
    return done.returncode == 0


def safe_to_update(site, now):
    """Not while the other router is off or has a problem, or one is in maintenance: this update might bring the same
    problem here. But a router whose partner is gone for good must not stay without security updates for ever.

    The wait counts from the first night that was skipped, whatever the reasons are. It starts anew after a night that
    was not skipped, and with another maintenance, also if no night came between the two."""
    fact = maintenance.read(KEPT, RUN)
    if not site.pair or (health.well(health.partner(), now) and not fact["router"]):
        (KEPT / "updates-wait-since").unlink(missing_ok=True)
        return True
    since, _, during = (recall("updates-wait-since") or "").partition(" ")
    if not since or (fact["router"] and during != str(fact["n"])):
        since = int(now)
        remember("updates-wait-since", f"{since} {fact['n'] if fact['router'] else ''}".strip())
    return now - int(since) >= UPDATE_ANYWAY_SECONDS


def connected(cards=CARDS):
    """Is the card for the inside networks plugged in? Not before `./install connect`. Then the role is FAULT, and that
    is as it should be."""
    try:
        return (cards / INSIDE / "carrier").read_text().strip() == "1"
    except OSError:  # a card that is off says nothing
        return False


def connection_counts(text):
    """(own connections, those copied from the other router) from `conntrackd -s`; None where it does not say."""
    found = {}
    cache = None
    for line in text.splitlines():
        if line.startswith("cache "):
            cache = line.split()[1].rstrip(":")
        elif cache and line.startswith("current active connections"):
            found[cache] = int(line.split()[-1])
    return found.get("internal"), found.get("external")


def step_aside(yes):
    hold(ASIDE if yes else 0)


def hold(value):
    """keepalived watches this file: far below zero means that this router must not be active."""
    Path(HOLD_FILE).write_text(f"{value}\n")


def read_text(path):
    try:
        return path.read_text()
    except OSError:
        return ""


def held():
    try:
        return int(Path(HOLD_FILE).read_text())
    except (OSError, ValueError):
        return 0


def remember(name, value):
    """Raises OSError if the disk is full."""
    if read_text(KEPT / name) != value:
        write(KEPT / name, value.encode())


def recall(name):
    return (read_text(RUN / UNSAVED / name) or read_text(KEPT / name)).strip() or None


def recall_json(name):
    try:
        return json.loads(recall(name) or "{}")
    except ValueError:
        return {}


# ---- asked for by hand


CONDITIONS = ("internet", "standby")
WAIT_SECONDS = {"internet": 30, "standby": 90}  # the DHCP servers need the longest to get in step after a restart


def wait(what):
    """Wait until this router has internet access, or until the other one could take over. False: it took too long."""
    end = time.monotonic() + WAIT_SECONDS[what]
    while True:
        mine, partner = (read_json(RUN / f"{name}.json", {}) for name in ("status", "partner"))
        fresh = mine and time.time() - mine["at"] <= handover.FRESH_SECONDS
        if fresh and (mine["internet"] if what == "internet" else not handover.refusals(mine, partner, time.time())):
            return True
        if time.monotonic() > end:
            return False
        time.sleep(0.5)


def choose(router, site, yes=True):
    """Tell the other router that it was chosen in spite of its fault. Its health check then overlooks that, or it would
    give the role back after two looks. Returns whether it is ready now, which takes two good looks."""
    try:
        link.ask(router, site, "force", {"on": yes})
    except link.Unreachable:
        return False
    end = time.monotonic() + handover.FORCE_SECONDS
    while yes and read_json(RUN / "partner.json", {}).get("role") != handover.IDLE:
        if time.monotonic() > end:
            return False
        time.sleep(0.2)
    return True


def gateway_answers(site):
    """Is a router active? For one that is not itself, and hears nothing from the other one."""
    return run("ping", "-n", "-c", "1", "-W", "1", str(site.way_in.gateway)).returncode == 0


def hand_over(router, site, anyway=False, by="", wait=handover.FORCE_SECONDS, careful=False, force=False):
    """by: who asked. careful: the other router must also have internet then, if this one had it. That is always so
    while this one is in maintenance, because the other one would hand back late, or not at all. force: also if the
    other one has a fault or does not answer. Returns the word for what happened, and the refusals. MOVED, REFUSED or
    TAKEN-BACK."""
    if not site.pair:
        return "REFUSED", [handover.Refusal("no-other-router")]
    mine, partner = (read_json(RUN / f"{name}.json", {}) for name in ("status", "partner"))
    found = handover.refusals(mine, partner, time.time())
    if any(not (force and (r.forceable or not r.final)) and (r.final or not anyway) for r in found):
        return "REFUSED", found
    insisted, aside = {r.code for r in found if r.final}, False
    if insisted - {"silent"} and not choose(router, site):
        choose(router, site, yes=False)
        return "REFUSED", [handover.Refusal("not-forced")]
    careful = mine.get("internet") and (careful or maintenance.read(KEPT, RUN)["router"] == router)
    write(RUN / "asked", by.encode())
    try:
        until = time.monotonic() + (2 * wait if "silent" in insisted else wait)
        while time.monotonic() < until:
            time.sleep(0.2)
            partner = read_json(RUN / "partner.json", {})
            if partner.get("role") == ACTIVE and (RUN / "role").read_text() != ACTIVE:
                code = settled() if careful else None
                return ("REFUSED", [handover.Refusal(code)]) if code else ("MOVED", [])
            if "silent" in insisted:  # it says nothing, so what counts is whether the gateway address answers
                if aside and read_text(RUN / "role") == ACTIVE:
                    return "TAKEN-BACK", []
                aside = aside or read_text(RUN / "role") != ACTIVE
                # the address may be back here before keepalived has said so, and then this router answers itself
                if aside and gateway_answers(site) and not gateway_here(site):
                    return "MOVED", []
        if aside:
            return "REFUSED", [handover.Refusal("nobody-active")]
        if insisted - {"silent"}:
            choose(router, site, yes=False)
        return "TAKEN-BACK", []
    finally:
        (RUN / "asked").unlink(missing_ok=True)  # or it would happen later, long after this answer


def wants_back(now):
    """Does this router ask for the role that it has just handed over? See `settled`."""
    try:
        return 0 <= now - (RUN / "back").stat().st_mtime <= BACK_SECONDS
    except OSError:
        return False


def settled():
    """After this router had internet and handed over: does the other one have it too? That cannot be checked before,
    because its internet side is off while idle. If it does not say so for a while, this router asks for the role back.
    Returns None if all is well, or the code of the refusal."""
    began, asked = time.monotonic(), False
    try:
        while (passed := time.monotonic() - began) < ONLINE_SECONDS + BACK_SECONDS:
            if read_text(RUN / "role") == ACTIVE:
                return "no-internet-there" if asked else "came-back"  # someone may have handed over
            partner = read_json(RUN / "partner.json", {})
            fresh = partner and time.time() - partner["at"] <= handover.FRESH_SECONDS
            if fresh and partner.get("internet"):  # only the active one says so
                return None
            if passed >= ONLINE_SECONDS and not asked:
                asked = True
                (RUN / "back").touch()
            time.sleep(0.2)
        return "not-returned"
    finally:
        (RUN / "back").unlink(missing_ok=True)


def moving():
    """Is a handover under way, as far as this router knows?"""
    reports = [read_json(RUN / f"{name}.json", {}) for name in ("status", "partner")]
    leaving = [r for r in reports if r.get("leaving") and time.time() - r["at"] <= handover.FRESH_SECONDS]
    return bool(leaving) or (RUN / "asked").exists()


def maintain(router, site, which, anyway=False, by="", ending=None, active=None):
    """which: the router that goes into maintenance, or None to end it. If it is this one, and active, the other one
    takes over first, also if this one is in maintenance already.

    What the person saw, if that is known: `ending`, the router whose maintenance is to end, and `active`, whether this
    router was active. Returns the word for what happened, and the refusals. SET, REFUSED or TAKEN-BACK."""

    def no(*codes):
        return "REFUSED", [handover.Refusal(code) for code in codes]

    if not site.pair:
        return no("no-other-router")
    now, is_active = maintenance.read(KEPT, RUN)["router"], read_text(RUN / "role") == ACTIVE
    if active not in (None, is_active):
        return no("moved-meanwhile")
    if which and now and which != now:
        return no("one-in-maintenance")
    if which and which != router and not is_active:
        return no("not-here")
    if which and moving():
        return no("moving")
    moved = []
    if which == router and is_active:
        result, refused = hand_over(router, site, anyway, by, careful=True)
        if result != "MOVED":
            return result, refused
        moved = ["moved"]
    try:
        maintenance.change(which, by, router, KEPT, ending=ending, running=RUN)
    except maintenance.Changed:
        return no("one-in-maintenance" if which else "moved-meanwhile", *moved)
    except OSError as error:
        print(f"maintenance: {error}", flush=True)
        return no("not-saved", *moved)
    return "SET", []
