"""The root service behind the web page. It does only what is listed in ACTIONS, and checks the account every time.

The web program passes on one request per connection to a socket: a line of JSON each way. It is not trusted: the
session token is checked here, so a fault there cannot turn a viewer into an admin.
"""

import base64
import contextlib
import ipaddress
import json
import socketserver
import threading
import time

from routemox import (
    accounts,
    acme,
    alerts,
    attackers,
    blocked,
    certificate,
    change,
    codes,
    firewall_log,
    handover,
    health,
    keys,
    live,
    logs,
    maintenance,
    names,
    offsite,
    ondemand,
    public_keys,
    public_name,
    seen,
    settings,
    stale,
    tailscale,
    timeline,
    wake,
    wireguard,
)
from routemox.accounts import ADMIN, VIEWER
from routemox.apply import role
from routemox.blocked import Blocked
from routemox.blocklist import LOOK_UP_SECONDS, Blocklist, hidden
from routemox.change import CUSTOM, EMAIL_LOGIN, HOST_KEY, Changes, Refused
from routemox.handover import ACTIVE, Refusal
from routemox.history import MISSING, tidy
from routemox.leases import devices
from routemox.link import Unreachable
from routemox.machine import read_json
from routemox.page_facts import FACTS

LONGEST = 1_100_000  # bytes in a request: what the web program accepts, and what it adds
MOST_SHOWN = 20  # addresses of attackers that one device tried to reach
SAME_AGAIN_SECONDS = 600
WRITING_SECONDS = 180  # the firewall log writes for the page every minute
RENEW_SECONDS = 900
LOOK_SECONDS = 5  # for each of up to three connections to a syslog server; the page waits for 20
NOW_SECONDS = 15  # for "Back up now"; the page waits for 20
ANSWER_SECONDS = 1  # so that the page hears that it begins
GONE_SECONDS = 60
WORDS = {
    **change.WORDS,
    "in-a-pair": "This router restarts by itself while it stands by. Hand over first.",
    "restarted": "Nothing needs a restart any more.",
    "updating": "An update is being installed. Try again in a few minutes.",
    "sign-in": "Sign in first.",
    "wrong-password": "The name or password is wrong.",
    "not-your-password": "This is not your password.",
    "repeated-name": "There is an account with this name already.",
    "too-many": "Too many tries. Wait a minute.",
    "own-account": "Change your own password under “Your password”.",
    "not-allowed": "Your account can look but not change anything.",
    "new-password-first": "Choose a password of your own first.",
    "bad-password": f"Enter a password of up to {accounts.LONGEST:,} characters.",
    "bad-name": "Use lowercase letters, digits, dots and dashes, and start with a letter.",
    "last-admin": "At least one admin must stay.",
    "no-alerts": "Turn on email alerts and save first.",
    "test-running": "This is being tried already.",
    "no-such-account": "There is no such account.",
    "bad-key-name": f"Give the key a name of up to {keys.LONGEST_NAME} characters.",
    "repeated-key": "There is a key with this name already.",
    "no-such-key": "There is no key with this name. Somebody may have removed it.",
    "too-many-keys": f"There can be {keys.MOST} keys. Remove one first.",
    "https-for-keys": "Open this page with https:// first. Over HTTP others could read the key.",
    "https-only": "Open this page with https:// first. Over HTTP others could read the private key.",
    "https-for-login": "Open this page with https:// first. Over HTTP others could read the password.",
    "https-for-token": "Open this page with https:// first. Over HTTP others could read the token.",
    "bad-token": "This is no token or password: it is too long, or has more than letters, digits and signs in it.",
    "https-for-codes": "Open this page with https:// first. Over HTTP others could read the key for your app.",
    "code-needed": "Enter the code from your authenticator app.",
    "wrong-code": "This code is not right, or it was used already. Wait for the next one.",
    "wrong-code-now": "This code does not fit. The router's clock says {}. The clock of your phone must say the same.",
    "codes-wait": "Too many wrong codes. Try again in {}.",
    "codes-over": "Too many wrong codes in a row. An admin can turn off the second factor of this account, or "
    "`routemox account NAME --no-code` on the active router.",
    "recovery-elsewhere": "A recovery code works only on the active router's page.",
    "has-code": "This account has a second factor already. Turn it off first.",
    "no-code": "This account has no second factor.",
    "later-version": "This account signs in with something that this version of Routemox does not know. Another admin "
    "can turn that off on the page “Access”. Or run `routemox account NAME --no-code` on the active router.",
    "older-router": "The other router does not answer, or has another version of Routemox. It would let people in "
    "without the code. Try again when both have this version.",
    "not-a-certificate": "This is not a certificate in PEM form.",
    "not-a-key": "This is not a private key in PEM form, or it has a password.",
    "key-does-not-fit": "This key does not belong to the certificate.",
    "too-weak": "This certificate or its key is too weak. Use RSA with at least 2048 bits, or ECDSA with 256.",
    "expired": "This certificate has expired.",
    "not-valid-yet": "This certificate is not valid yet.",
    "wrong-order": "The certificates must be in order: yours first, then the one that signed it, and so on.",
    "too-large": "This is too large.",
    "no-host": "The other machine does not answer at this address and port, or shows no key.",
    "no-page-name": "Choose the certificate from Let's Encrypt and save first.",
    "renew-wait": "The last attempt was only a few minutes ago. Let's Encrypt allows few of them in an hour, so wait a "
    "little.",
    "https-for-vpn": "Open this page with https:// first. Over HTTP others could read the key for your device.",
    "no-vpn": "Turn on WireGuard and save first.",
    "vpn-full": "There is no address left for another device. Remove one first.",
    "no-endpoint": "The router has no public address now, and dynamic DNS is off. A device would not find it.",
    "no-name-yet": "Turn on dynamic DNS and save first.",
    "no-backup": "Turn on the automatic backup and save first.",
    "too-many-blocked": f"At most {blocked.MOST} devices can be blocked. Allow one of them first.",
    "dhcp-silent": "The DHCP server does not answer, so this list is missing.",
    "not-undone": "Going back did not fully work: {}. The router’s log says more.",
    "bad-login": "Enter the provider's user name and password, each on one line. Letters with accents do not work.",
    **{f"logs-{code}": text for code, text in logs.WORDS.items()},
    "failed": "That did not work. The router's log says more.",
}


def refuse(code, detail=""):
    raise Refused(Refusal(code, detail))


class Control:
    def __init__(self, router, changes=None, clock=time.time):
        self.router, self.clock = router, clock
        self.changes = changes or Changes(router)
        self.accounts = accounts.Accounts(self.changes.folder, clock)
        self.tries, self.guesses = accounts.Tries(clock), accounts.Guesses(self.changes.running, clock)
        self.guard = codes.Guard(self.changes.running, clock)
        self.running = self.changes.running
        self.job = {}  # what is going on in the background, or how it ended
        self.told = None  # the job whose end somebody was told
        self.turn = threading.Lock()  # one at a time for everything that changes settings
        self.testing = threading.Lock()

    def working(self):
        """Is something going on besides requests, or did something fail that nobody has seen yet? Then this program
        must not end."""
        untold = self.job.get("refused") and self.job is not self.told
        return bool(self.job.get("running") or untold or self.turn.locked() or self.testing.locked())

    # ---- requests

    def answer(self, request):
        """{"ok": value}, {"refused": [...]} or {"problems": [...]}"""
        try:
            action, given = request["action"], request.get("given") or {}
            if action == "facts":
                return {"ok": FACTS}  # nothing secret: they are in the page that everyone gets before signing in
            address = place(request.get("address"))
            if action == "sign-in":
                name, account = self.sign_in(given, address)
                # the whole address: of IPv6, `address` has only the part that the devices of a network share
                accounts.note(self.running, self.clock(), "signed-in", name=name, address=request.get("address"))
                return {"ok": {"name": name}, "token": self.accounts.token(name, account)}
            who = self.accounts.who(request.get("token"))
            if not who:
                refuse("sign-in")
            name, account, began = who
            needed, act = ACTIONS[action]
            if needed == ADMIN and account["role"] != ADMIN:
                refuse("not-allowed")
            if account["once"] and action not in ("state", "own-password", "sign-out"):
                refuse("new-password-first")
            asker = {"name": name, "role": account["role"], "once": account["once"], "https": bool(request["https"])}
            asker |= {"address": address, "second": bool(account.get("second"))}
            with self.turn if action in CHANGING else contextlib.nullcontext():
                result = {"ok": act(self, given, asker)}
            if action in NEW_SESSION:
                result["token"] = self.accounts.token(name, self.accounts.all()[name])
            elif began:
                # for the account as it was: if it has signed out since, this token is worthless too
                result["token"] = self.accounts.token(name, account, began)
            return result
        except Refused as error:
            return {"refused": [explain(r) for r in error.refusals]}
        except accounts.Crowded:
            return {"refused": [explain(Refusal("too-many"))]}
        except certificate.BadCertificate as error:
            return {"refused": [explain(Refusal(error.code))]}
        except settings.SettingsError as error:
            return {"problems": [vars(p) for p in error.problems]}
        except Exception as error:  # noqa: BLE001 - whatever it is, the page must get an answer
            # the name of the action comes from the browser
            print(f"{request.get('action')!r}: {type(error).__name__} {error}", flush=True)
            return {"refused": [explain(Refusal("failed"))]}

    def sign_in(self, given, address):
        name = given["name"]
        # nothing is remembered about a name that no account can have
        if not isinstance(name, str) or not accounts.NAME.fullmatch(name):
            refuse("wrong-password")
        account = self.prove(name, given["password"], address)
        if account.get("needs"):
            # A later version of Routemox writes here what else this account needs, which this version cannot ask for:
            # the password alone must not be enough
            refuse("later-version")
        if account.get("second"):
            self.second(name, account, given.get("code"))
        return name, account

    def second(self, name, account, given):
        """The code of the app, or a recovery code. Refuses if it is neither."""
        if given is None or given == "":
            refuse("code-needed")
        known = account["second"]
        what, more = self.guard.check(name, known["secret"], given, known["recovery"])
        if what == "right":
            return
        if what == "wait":
            refuse("codes-wait", f"{more} seconds" if more < 120 else f"{-(-more // 60)} minutes")
        if what != "recovery":
            refuse({"over": "codes-over", "wrong": "wrong-code"}[what])
        if not self.may_change_people():  # its list of accounts would become the newest
            refuse("recovery-elsewhere")

        def change(everyone):
            left = ((everyone.get(name) or {}).get("second") or {}).get("recovery", [])
            if more not in left:  # used at the same moment
                refuse("wrong-code")
            left.remove(more)

        self.change_people(change)  # and if it cannot be saved, nobody is signed in: it would count again
        self.guard.forget(name)
        accounts.note(self.running, self.clock(), "recovery-used", name=name)

    def prove(self, name, password, address, wrong="wrong-password"):
        """The account, if this is its password. wrong: the code of the refusal if it is not."""
        if self.tries.blocked((name, address)):
            refuse("too-many")
        possible = isinstance(password, str) and len(password) <= accounts.LONGEST
        account = possible and self.accounts.right(name, password)
        if not account:
            self.tries.failed((name, address))
            # nothing is counted about a name that no account has: there can be any number of those
            if name in self.accounts.all() and (times := self.guesses.wrong(name)):
                accounts.note(self.running, self.clock(), "wrong-passwords", name=name, times=times)
            refuse(wrong)
        self.guesses.right(name)
        return account

    def proved_again(self, given, asker):
        """Did they enter their password with this request? A browser that someone left signed in must not be enough to
        get full control of the routers for good."""
        if given.get("password") is None:
            return False
        self.prove(asker["name"], given["password"], asker["address"], "not-your-password")
        return True

    # ---- looking

    def state(self, given, asker):
        mine, partner = (read_json(self.running / f"{n}.json", {}) for n in ("status", "partner"))
        site, now, waiting = self.changes.site(), self.clock(), self.changes.pending()
        self.told = self.job if not self.job.get("running") else None
        refused = handover.refusals(mine, partner, now) if site.pair else [Refusal("no-other-router")]
        keys = (
            "role",
            "failed",
            "internet",
            "route",
            "prefixes",
            "tried",
            "connections",
            "copied",
            "leases",
            "at",
            "behind",
            "blocked",
            "forced",
            "program",
            "container",
            "stale",
            "alerts",
        )
        known = maintenance.read(self.changes.kept, self.running)
        routers = {self.router: mine, settings.other(self.router): partner} if site.pair else {self.router: mine}
        return {
            "router": self.router,
            "account": {k: asker[k] for k in ("name", "role", "once", "second")},
            "active": role(self.changes.root) == ACTIVE,  # the reports are up to a second old
            "gateway": gateway(site, asker["address"]),
            "routers": {
                n: {k: r.get(k) for k in keys}
                | {
                    "sending": in_words(r.get("sending")),
                    "answers": bool(r) and now - r["at"] <= handover.FRESH_SECONDS,
                }
                for n, r in sorted(routers.items())
            },
            "maintenance": {k: known[k] for k in ("router", "at", "by")} if site.pair and known["router"] else None,
            "handover": [explain(r, handover.text(r, self.router)) for r in refused],
            "waiting": waiting
            and {
                "id": waiting["id"],
                "number": waiting["entry"]["number"],
                "label": waiting["entry"]["label"],
                "by": waiting["entry"]["by"],
                "seconds": max(0, round(waiting["until"] - now)),
                "trying": waiting.get("trying", False),
            },
            "job": self.job,
            "version": self.changes.opened(),
            "newest": max(self.changes.history.ids(), default=None),
            "events": timeline.mark(self.changes.kept / "events"),
            "http": site.http,
            "apart": [
                {k: getattr(e, k) for k in ("id", "number", "at", "by", "label")} | {"kind": e.shown_as}
                for e in self.changes.apart()
            ],
        }

    def settings(self, given, asker):
        files = self.changes.private()
        return {
            "settings": settings.read(self.changes.text()),
            "defaults": settings.DEFAULTS,
            "version": self.changes.opened(),
            "has": {
                "certificate": CUSTOM[0] in files,
                "email-login": EMAIL_LOGIN in files,
                "dns-login": self.has_dns_login(),
            },
            "certificate": self.certificate_in_use(),
            "host_key": self.host_key(),
            "blocklist": self.blocklist(),
            "attackers": self.attackers(),
            "backup": self.backup_state(),
            "public_name": self.name_state(),
            "wireguard": self.vpn_state(),
            "lets_encrypt": self.renewal_state(),
            "logs_certificate": self.logs_certificate(),
        }

    def blocklist(self):
        """loaded: does the DNS server have it?"""
        known = Blocklist(self.changes).state()
        return {"loaded": bool(known.get("id")), **{k: known[k] for k in ("names", "at", "problem") if k in known}}

    def attackers(self):
        """The lists of known attackers, and which device tried to reach one of them within the last day."""
        site, root = self.changes.site(), self.changes.root
        here = attackers.in_use(site, attackers.about(root, attackers.STATE))
        lists = {name: {k: known[k] for k in ("count", "at", "notice")} for name, known in here.items()}
        known = read_json(self.changes.kept / "devices.json", {})
        devices = []
        for r in attackers.reached(self.changes.run):
            allowed = [t for t in r["to"] if any(ipaddress.ip_address(t["address"]) in n for n in site.attackers.allow)]
            to = [t for t in r["to"] if t not in allowed]
            if to or not allowed:
                name = (known.get(r["mac"]) or {}).get("name")
                devices.append({**r, "name": name, "to": to[:MOST_SHOWN], "more": len(to[MOST_SHOWN:])})
        problems = attackers.problems(site, attackers.tries(root), role(root) == ACTIVE)
        return {"lists": lists, "problems": problems, "reached": devices}

    def look_up(self, given, asker):
        """Is this name blocked, and by what? found: what the DNS server says. A name that is on no list may be blocked
        all the same, because it leads to one that is. private: see `hidden`."""
        name = str(given.get("name") or "").strip().lower().rstrip(".")
        if not settings.BLOCKABLE.fullmatch(name):
            raise settings.SettingsError([settings.Problem("name", "bad-hostname", name)])
        end = time.monotonic() + LOOK_UP_SECONDS
        found, why = {0: True, 3: False}.get(health.code(name)), Blocklist(self.changes).why(name)
        # Unbound may also call an answer without its private address forged, if the domain is signed (DNSSEC)
        ours = why["by"] in ("record", "block", "list")  # then nobody outside is asked
        private = None if ours or found is False else hidden(self.changes.site(), name, found, end)
        return {"asked": name, "found": found, "private": private, **why}

    def tailscale(self, given, asker):
        """How far each router is, and the link to sign it in. Only for an admin: who opens the link decides whose
        account the router joins."""
        site = self.changes.site()
        if not site.tailscale.enabled:
            return {}
        found = {self.router: tailscale.state(site, self.changes.root, self.changes.run)}
        if site.pair:
            try:
                found[settings.other(self.router)] = self.changes.partner("tailscale")
            except Unreachable:
                found[settings.other(self.router)] = {"step": "silent"}
        return dict(sorted(found.items()))

    def certificate_in_use(self):
        site = self.changes.site()
        file = self.changes.folder / (acme.PEM if site.page_name else f"tls/{site.certificate}.crt")
        try:
            return {k: v for k, v in certificate.describe(file.read_text()).items() if k in ("names", "until")}
        except (OSError, certificate.BadCertificate):
            return None

    def host_key(self):
        """What ssh shows when it asks someone whether this is the right host."""
        try:
            return public_keys.fingerprint((self.changes.folder / HOST_KEY[1]).read_text())
        except (OSError, ValueError):
            return None

    def traffic(self, given, asker):
        kept = read_json(self.running / "metrics.json", {})
        return {"fine": kept.get("fine", []), "coarse": kept.get("coarse", [])}

    def devices(self, given, asker):
        """Every device with an address from the DHCP server, every reservation, and every blocked device. Those that
        have no lease and yet use the network are `unleased`. Then those that were here before, with `gone`."""
        site = self.changes.site()
        try:
            answer = health.kea("lease4-get-all")
        except (OSError, ValueError):
            answer = {}
        if answer.get("result") not in (0, 3):  # 3: no leases (Kea manual, "lease4-get-all")
            refuse("dhcp-silent")
        leases, now = answer.get("arguments", {}).get("leases", []), self.clock()
        found = devices(site, leases, now)
        named = {(d["mac"], d["address"]): name for name, d in names.holders(site, leases, now).items()}
        for d in found:
            name = (d["wanted"] and d["reserved"]) or named.get((d["mac"], d["address"]))
            d["dns"] = name and f"{name}.{site.domain}"
        blocks = Blocked(self.changes).in_force()
        known = {d["mac"] for d in found}
        kept = read_json(self.changes.kept / "devices.json", {})
        before = {mac: k for mac, k in kept.items() if mac not in known and isinstance(k, dict)}
        newest = sorted(before, key=lambda mac: before[mac].get("last") or 0, reverse=True)[: timeline.MOST_LISTED]
        nothing = {"client_id": "", "until": None, "reserved": None, "wanted": None, "note": "", "dns": None}
        for mac in dict.fromkeys([*(mac for mac in blocks if mac not in known), *newest]):
            about = before.get(mac, {})
            place = {part: about.get(part) or None for part in ("address", "network")}
            found.append(
                {"mac": mac, "name": about.get("name") or "", "seen": about.get("last"), "gone": True} | place | nothing
            )
        addresses = seen.Seen(self.changes.kept, self.running).read()
        rows = {d["mac"]: d for d in found}
        for mac, networks in addresses.items():
            about = rows.get(mac) or {}
            renewed = (kept.get(mac) or {}).get("last") or about.get("seen")
            place = None if about.get("until") else seen.here(site, networks, now, renewed)
            if place:
                d = rows.setdefault(mac, {"mac": mac, "name": "", "address": None, **nothing})
                found += [] if d in found else [d]
                old = d["address"] if d.get("network") == place["network"] else None
                d |= {**place, "address": place["address"] or old, "unleased": True}
                d.pop("gone", None)
        for d in found:
            d["ipv6"] = seen.ipv6(addresses.get(d["mac"]))
            entry = blocks.get(d["mac"])
            d["blocked"] = entry and {"until": entry["until"], "by": entry["by"]}
        return found

    def block(self, given, asker, allowed=False):
        """given: `mac`, and `minutes` if it is only for a while. Counts at once. Returns what `Blocked.change` says."""
        done = block(self.changes, given.get("mac"), asker["name"], given.get("minutes"), allowed)
        return done | {"active": role(self.changes.root) == ACTIVE}

    def allow(self, given, asker):
        return self.block({"mac": given.get("mac")}, asker, allowed=True)

    def wake(self, given, asker):
        """Nobody answers such a packet, so it is only known that it was sent."""
        mac, _ = blocked.wanted(given.get("mac"))
        try:
            network = next((d["network"] for d in self.devices({}, asker) if d["mac"] == mac), None)
        except Refused:  # the DHCP server does not answer
            network = None
        sent = wake.wake(self.changes.site(), mac, network)
        if not sent:
            refuse("failed")
        return {"networks": sent}

    def history(self, given, asker):
        entries = self.changes.history.entries()
        return [
            {k: getattr(e, k) for k in ("id", "number", "at", "by", "label", "of")} | {"kind": e.shown_as}
            for e in reversed(entries)
        ]

    def timeline(self, given, asker):
        events = timeline.everything(self.changes.kept / "events", self.changes.history.entries())
        if asker["role"] != ADMIN:  # as with the list of accounts
            events = [e for e in events if timeline.GROUP.get(e["kind"]) not in timeline.ADMINS_ONLY]
        return timeline.choose(events, given)

    def show(self, given, asker):
        return lines(self.changes.differences(given["number"]))

    def test_alert(self, given, asker):
        """The router that shows the page sends it, with the settings in use."""
        site = self.changes.site()
        if not site.alerts:
            refuse("no-alerts")
        if not self.testing.acquire(blocking=False):
            refuse("test-running")
        try:
            refused = alerts.test(site, self.router, self.changes.folder)
        except alerts.Trouble as trouble:
            said = f" It said: {trouble.said}" if trouble.said else ""
            refusal = Refusal(trouble.code, trouble.said)
            return {"refused": explain(refusal, alerts.WORDS[trouble.code] + said)["text"]}
        finally:
            self.testing.release()
        return {"to": [a for a in site.alerts.to if a not in refused], "missing": refused}

    # ---- the certificate from Let's Encrypt

    def renewal_state(self):
        site = self.changes.site()
        if not site.page_name:
            return {}
        found, state = acme.about(self.changes.folder, site.page_name), acme.Acme(self.changes).state(site)
        active = role(self.changes.root) == ACTIVE
        problem = acme.problem(state, found, self.clock(), active) or (state.get("problem") if active else None)
        words = acme.WORDS.get(problem)
        return {"there": found is not None, "problem": problem, "text": words and words.format("")}

    def renew_now(self, given, asker):
        """Try again at once, for somebody who has repaired something. It goes on in the background."""
        self.here()
        site = self.changes.site()
        if not site.page_name:
            refuse("no-page-name")
        if self.changes.pending():
            refuse("waiting")
        state = acme.Acme(self.changes).state(site)
        # Let's Encrypt allows only a few attempts in an hour
        if 0 <= self.clock() - max(state.get("tried", 0), state.get("at", 0)) < RENEW_SECONDS:
            refuse("renew-wait")
        live.start("renew-certificate", seconds=2 * acme.ISSUE_SECONDS)

    # ---- WireGuard

    def vpn_state(self):
        """When each device was last connected, by its public key. Only the active router knows."""
        site = self.changes.site()
        if not site.vpn:
            return {}
        if role(self.changes.root) != ACTIVE:
            return {}
        run = self.changes.run
        return {"there": wireguard.there(self.changes.root), "seen": wireguard.seen(run, self.clock)}

    def vpn_device(self, given, asker):
        """The keys and the configuration for a new device. Nothing is saved: the page adds the public key to the
        settings, and shows the rest once. given: `everything`: should all its traffic go through the tunnel?"""
        self.here()
        if not asker["https"]:
            refuse("https-for-vpn")
        site = self.changes.site()
        if not site.vpn:
            refuse("no-vpn")
        if self.changes.pending():
            refuse("waiting")
        where = wireguard.endpoint(site, self.changes.run)
        if not where:
            refuse("no-endpoint")
        if wireguard.free_host(site.vpn) is None:
            refuse("vpn-full")
        ours = (self.changes.folder / wireguard.KEY).read_text().strip()
        public, host, text = wireguard.new_device(site, ours, given.get("everything") is True, where, self.changes.run)
        lasting = bool(site.public_name.name)  # or the address may change, and nobody tells the device
        return {"public_key": public, "host": host, "text": text, "picture": codes.picture(text), "lasting": lasting}

    # ---- the public name

    def has_dns_login(self):
        """Is a token saved that belongs to these settings?"""
        site, file = self.changes.site(), self.changes.folder / public_name.SECRET
        return bool(site.dns_provider and file.is_file() and public_name.unpack(file.read_text(), site.dns_provider))

    def name_state(self):
        site = self.changes.site()
        if not site.public_name.update:
            return {}
        state = public_name.PublicName(self.changes).state(site)
        problem = (public_name.addresses(site, self.changes.run)[1] if role(self.changes.root) == ACTIVE else None) or (
            state.get("problem")
        )
        known = {part: state.get(part) for part in ("since", "addresses")} | {"problem": problem}
        words = public_name.WORDS.get(problem)
        there = state.get("taken") or {}
        return known | {"text": words and words.format(" and ".join(there.values())), "taken": there}

    def name_now(self, given, asker):
        """Try again at once, for somebody who has repaired something at the provider"""
        self.here()
        if not self.changes.site().public_name.update:
            refuse("no-name-yet")
        if self.changes.pending():  # the provider hears only of what is there to stay
            refuse("waiting")
        if not self.testing.acquire(blocking=False):
            refuse("test-running")
        try:
            name, site = public_name.PublicName(self.changes), self.changes.site()
            state, wanted = name.state(site), public_name.addresses(site, self.changes.run)[0]
            told = not state.get("problem") and not public_name.differs(state.get("addresses") or {}, wanted)
            # providers block a name whose address is sent again and again
            if not (told and 0 <= self.clock() - state.get("at", 0) < SAME_AGAIN_SECONDS):
                there = given.get("replace")
                name.send(replace=there if isinstance(there, dict) else None)
        finally:
            self.testing.release()
        return self.name_state()

    # ---- the copy on another machine

    def logs_certificate(self):
        """The fingerprint of the one that somebody compared"""
        site = self.changes.site()
        return certificate.fingerprint(site.logs.certificate) if site.logs and site.logs.certificate else None

    def backup_state(self):
        """What became of the last attempt, and how many copies are missing."""
        backup = self.changes.site().backup
        if not backup:
            return {}
        off = offsite.Offsite(self.changes)
        state = off.state(backup)
        words = offsite.WORDS.get(state.get("problem"))
        known = {k: state.get(k) for k in ("at", "file", "problem", "said")}
        return known | {
            "text": words,
            "missing": len(off.missing(backup)),
            "host": public_keys.fingerprint(backup.host_key),
        }

    def backup_key(self, given, asker):
        """The line for the other machine. The key is made now if it is not there. On the active router, because each
        one would make its own."""
        self.here()
        self.changes.shared_key(change.BACKUP_KEY)
        return {"line": offsite.authorized((self.changes.folder / f"{offsite.KEY}.pub").read_text())}

    def backup_host(self, given, asker):
        """The key that the other machine shows, for somebody to compare. given: `host` and `port`, checked as
        settings"""
        raw = {"backup": {"host": given.get("host"), "port": given.get("port") or settings.DEFAULTS["backup.port"]}}
        settings.check({**settings.read(self.changes.text()), **raw})
        if not raw["backup"]["host"]:
            raise settings.SettingsError([settings.Problem("backup.host", "missing")])
        found = offsite.scan(raw["backup"]["host"], raw["backup"]["port"], self.changes.run)
        if not found:
            refuse("no-host")
        return {"key": found, "fingerprint": public_keys.fingerprint(found)}

    # ---- the syslog server

    def logs_host(self, given, asker):
        """The certificate that the server shows, for somebody to compare. given: `server` and `port`, checked as
        settings"""
        raw = {"logs": {"server": given.get("server"), "port": given.get("port") or settings.DEFAULTS["logs.port"]}}
        settings.check({**settings.read(self.changes.text()), **raw})
        if not raw["logs"]["server"]:
            raise settings.SettingsError([settings.Problem("logs.server", "missing")])
        try:
            found, trusted = logs.shown(raw["logs"]["server"], raw["logs"]["port"], LOOK_SECONDS)
        except logs.Trouble as trouble:
            refuse(f"logs-{trouble.code}")
        about = certificate.describe(found)
        known = {k: about[k] for k in ("names", "until", "subject", "issuer")}
        return {"certificate": found, "trusted": trusted, "fingerprint": certificate.fingerprint(found), **known}

    def backup_now(self, given, asker):
        self.here()
        if not self.changes.site().backup:
            refuse("no-backup")
        if not self.testing.acquire(blocking=False):
            refuse("test-running")
        try:
            offsite.Offsite(self.changes).send(again=True, seconds=NOW_SECONDS)
        finally:
            self.testing.release()
        return self.backup_state()

    def people(self, given, asker):
        everyone = sorted(self.accounts.all().items())
        return [
            {"name": n, "role": a["role"], "once": a["once"], "second": bool(a.get("second") or a.get("needs"))}
            for n, a in everyone
        ]

    def backup(self, given, asker):
        return f"# Routemox backup, {time.strftime('%Y-%m-%d %H:%M %Z')}\n{self.changes.text()}"

    # ---- changing settings. These start in the background, because the router may be unreachable for a moment

    def start(self, kind):
        """What Changes calls with the work once it accepted a change."""
        if self.job.get("running"):
            refuse("busy")

        def begin(work, entry=None):
            job = self.job = {"kind": kind, "running": True, "number": entry and entry.number, "refused": []}

            def run():
                try:
                    work()
                except Refused as error:
                    job["refused"] = [explain(r) for r in error.refusals]
                except Exception as error:  # noqa: BLE001 - the page must not wait for ever
                    print(f"{kind}: {type(error).__name__} {error}", flush=True)
                    job["refused"] = [explain(Refusal("failed"))]
                finally:
                    job["running"] = False

            threading.Thread(target=run, daemon=True).start()

        return begin

    def more(self, given, asker, kind):
        """What all ways to change the settings have in common. given: with `preview`, nothing is changed."""
        if given.get("preview") is True:
            return {"base": given.get("version"), "preview": True}, asker["name"]
        return {
            "label": tidy(str(given.get("label") or "")),
            "base": given.get("version"),
            "anyway": given.get("anyway") is True,
            "ssh_too": self.proved_again(given, asker),
            "start": self.start(kind),
        }, asker["name"]

    def change(self, given, asker):
        more, by = self.more(given, asker, "change")
        files = {}
        if given.get("certificate") or given.get("key"):
            if not asker["https"]:
                refuse("https-only")
            certificate.check(given["certificate"], given["key"], self.clock())
            files = {name: encode(given[part]) for name, part in zip(CUSTOM, ("certificate", "key"), strict=True)}
        if login := given.get("email_login"):
            if not asker["https"]:
                refuse("https-for-login")
            files[EMAIL_LOGIN] = encode(email_login(given["settings"], login))
        if secret := given.get("dns_secret"):
            if not asker["https"]:
                refuse("https-for-token")
            files[public_name.SECRET] = encode(dns_login(given["settings"], secret))
        return told(self.changes.propose(given["settings"], by, files=files, **more))

    def undo(self, given, asker):
        more, by = self.more(given, asker, "undo")
        return told(self.changes.undo(given["number"], by, **more))

    def decide(self, given, asker):
        """The settings that count stay. given: `ids`, the changes that somebody was asked about"""
        ids = given.get("ids")
        if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
            refuse("failed")
        self.changes.decide(ids)

    def back(self, given, asker):
        more, by = self.more(given, asker, "back")
        return told(self.changes.back_to(given["number"], by, **more))

    def restore(self, given, asker):
        more, by = self.more(given, asker, "restore")
        return told(self.changes.restore(given["text"], by, **more))

    def meant(self, given):
        """The change that waits, if it is the one the person saw."""
        if self.job.get("running"):
            refuse("busy")
        waiting = self.changes.waiting()["id"]
        if given.get("id") != waiting:
            refuse("changed-meanwhile")
        return waiting

    def confirm(self, given, asker):
        id = given.get("id")
        if not self.changes.pending() and id in self.changes.history.ids():  # asked twice, and it is kept already
            return {"number": self.changes.history.get(id).number, "told": None}
        number, told = self.changes.confirm(self.meant(given))
        self.job = {}
        return {"number": number, "told": told}

    def cancel(self, given, asker):
        waiting = self.meant(given)

        def work():
            failed = self.changes.cancel(waiting)
            if failed:
                refuse("not-undone", ", ".join(failed))

        self.start("cancel")(work)

    def hand_over(self, given, asker):
        """given: `to`, the router that is to become active. The gateway's address leads to the active one, so the same
        request sent twice reaches first one router and then the other, which would hand back."""
        if given.get("to") == self.router:
            refuse("moved-meanwhile")

        def work():
            result, refused = live.hand_over(
                self.router,
                self.changes.site(),
                given.get("anyway") is True,
                asker["name"],
                force=given.get("force") is True,
            )
            if result != "MOVED":
                raise Refused(*(refused or [Refusal("not-ready")]))

        self.start("hand-over")(work)

    def maintenance(self, given, asker):
        """given: the router that goes into maintenance, and whether this one was active on the page; or, as `end`, the
        one whose maintenance is to end"""
        which, ending, active = (given.get(k) for k in ("router", "end", "active"))
        right = all(r in (None, *settings.ROUTERS) for r in (which, ending)) and active in (None, True, False)
        if not right or bool(which) == bool(ending):
            refuse("failed")
        anyway = given.get("anyway") is True

        def work():
            result, refused = live.maintain(
                self.router, self.changes.site(), which, anyway, asker["name"], ending, active
            )
            if result != "SET":
                raise Refused(*(refused or [Refusal("not-ready")]))

        self.start("maintenance")(work)

    def restart(self, given, asker):
        """After an update, for a router without another one that could take over. One of a pair does it by itself while
        it stands by."""
        partner = read_json(self.running / "partner.json", {})
        if self.changes.site().pair and partner and self.clock() - partner["at"] <= handover.FRESH_SECONDS:
            refuse("in-a-pair")
        if self.changes.pending():
            refuse("unconfirmed")
        if self.changes.changing():
            refuse("busy")
        if not stale.settled(self.clock()):
            refuse("updating")
        if not read_json(self.running / "status.json", {}).get("stale"):
            refuse("restarted")  # or nothing needed it

        def work():
            time.sleep(ANSWER_SECONDS)
            if live.restart():
                time.sleep(GONE_SECONDS)  # it should not get to the end of this
            refuse("failed")

        self.start("restart")(work)

    # ---- accounts

    def change_people(self, change):
        self.changes.share(accounts.FILE, self.accounts.edit(change))

    def note(self, kind, asker=None, **about):
        """For the timeline. asker: who did it on the page, or None for the command line"""
        accounts.note(self.running, self.clock(), kind, by=asker["name"] if asker else "command line", **about)

    def may_change_people(self):
        """Only on the active router. One that stands by may have been off while someone was removed, and a change there
        would make its old list the newest."""
        return role(self.changes.root) == ACTIVE or not self.changes.site().pair

    def here(self):
        """Refuse what may only be done on the active router."""
        if not self.may_change_people():
            refuse("not-active")

    def own_password(self, given, asker):
        self.here()
        name, new = asker["name"], given["new"]
        account = self.prove(name, given["old"], asker["address"], "not-your-password")
        if not isinstance(new, str) or not 1 <= len(new) <= accounts.LONGEST:
            refuse("bad-password")
        fresh = accounts.hashed(new)

        def change(everyone):
            if everyone.get(name) != account:  # removed, or given another password, in the meantime
                refuse("sign-in")
            everyone[name] = {**account, "once": False, **fresh}

        self.change_people(change)
        self.note("own-password", asker, name=name)

    def sign_out(self, given, asker):
        """End every session of this account. False if that is not possible here: then only the browser forgets its own,
        and the page says so."""
        if not self.may_change_people():
            return False

        def change(everyone):
            if asker["name"] in everyone:
                account = everyone[asker["name"]]
                account["signed_out"] = account.get("signed_out", 0) + 1

        self.change_people(change)
        return True

    def give_password(self, name, wanted=None, new=None, asker=None, given=None):
        """A one-time password, which is shown once. wanted: the role, or None for the one it has. new: whether the
        account must be new, or must be there already; None if either will do. asker, given: who asked for it on the
        page, and then their password has to come along. Or whoever is at this browser makes an account, and then has a
        password of their own."""
        if not isinstance(name, str) or not accounts.NAME.fullmatch(name) or wanted not in (ADMIN, VIEWER, None):
            refuse("bad-name")

        def role_in(everyone):
            if new is True and name in everyone:
                refuse("repeated-name")
            if name not in everyone and not (wanted and new is not False):
                refuse("no-such-account")
            role = wanted or everyone[name]["role"]
            if role != ADMIN and accounts.last_admin(everyone, name):
                refuse("last-admin")
            return role

        role_in(self.accounts.all())  # what cannot work is said first
        if asker and not self.proved_again(given, asker):
            refuse("password-first")
        password = accounts.one_time_password()
        fresh = accounts.hashed(password)

        def change(everyone):
            made.append(name not in everyone)
            everyone[name] = {**everyone.get(name, {}), "role": role_in(everyone), "once": True, **fresh}

        made = []
        self.change_people(change)
        self.note("account-new" if made[-1] else "account-password", asker, name=name)
        self.guard.forget(name)  # somebody knew the old one, and may have tried codes with it
        return password

    def add_person(self, given, asker):
        self.here()
        return self.give_password(given["name"], given["role"], new=True, asker=asker, given=given)

    def new_password(self, given, asker):
        self.here()
        if given["name"] == asker["name"]:  # it would end this session before the password could be read
            refuse("own-account")
        return self.give_password(given["name"], new=False, asker=asker, given=given)

    def remove_person(self, given, asker):
        self.here()

        def change(everyone):
            if given["name"] not in everyone:
                refuse("no-such-account")
            if accounts.last_admin(everyone, given["name"]):
                refuse("last-admin")
            del everyone[given["name"]]

        self.change_people(change)
        self.note("account-gone", asker, name=given["name"])

    def attempts(self, given, asker):
        """What the firewalls of both routers blocked in the last day, as far as they remember it"""
        found = {self.router: firewall_log.read(self.changes.root)}
        if self.changes.site().pair:
            try:
                found[settings.other(self.router)] = self.changes.partner("attempts")
            except Unreachable:  # or an older version, which has none
                found[settings.other(self.router)] = {}
        now, known = self.clock(), read_json(self.changes.kept / "devices.json", {})
        reserved = {r.mac: r.name for r in self.changes.site().reservations if r.mac}
        every = [{"router": router, **one} for router, r in found.items() for one in r.get("attempts") or ()]
        for one in every:
            about = known.get(one["mac"])
            one["name"] = reserved.get(one["mac"]) or (about.get("name") if isinstance(about, dict) else None) or ""
            one["text"] = firewall_log.REASONS.get(one["reason"]) or one["reason"]
        return {
            "routers": {router: abs(now - r.get("at", 0)) <= WRITING_SECONDS for router, r in sorted(found.items())},
            "attempts": sorted(every, key=lambda one: one["last"] or 0, reverse=True)[: firewall_log.MOST_SHOWN],
            "internet": sum(r.get("internet", 0) for r in found.values()),
            "since": {router: r.get("since") for router, r in sorted(found.items())},
        }

    # ---- keys for monitoring systems

    def monitoring_keys(self, given, asker):
        """Who made each key, and when it was used last. Each router knows only what it answered itself."""
        used = [self.changes.keys_used()]
        if self.changes.site().pair:
            with contextlib.suppress(Unreachable, KeyError):  # or an older version, which has none
                used.append(self.changes.partner("keys-used")["used"])
        return [
            {
                "name": name,
                **{part: k.get(part) for part in ("reads", "by", "at")},
                "used": max((u[k["hash"]] for u in used if k["hash"] in u), default=None),
            }
            for name, k in sorted(keys.read(self.changes.folder / keys.FILE).items())
        ]

    def change_keys(self, change):
        def make():
            known = keys.read(self.changes.folder / keys.FILE)
            change(known)
            return json.dumps(known).encode()

        self.changes.share(keys.FILE, make)

    def key_new(self, given, asker):
        """Returns the key, which is shown once. given: `name`, and `devices` and `connections` if it may read those"""
        self.here()
        if not asker["https"]:
            refuse("https-for-keys")
        name = given.get("name")
        name = tidy(name) if isinstance(name, str) else ""
        if not 1 <= len(name) <= keys.LONGEST_NAME:
            refuse("bad-key-name")
        more = [part for part in (keys.DEVICES, keys.CONNECTIONS) if given.get(part) is True]
        key, reads = keys.new_key(), [keys.STATUS, *more]

        def change(known):
            if name in known:
                refuse("repeated-key")
            if len(known) >= keys.MOST:
                refuse("too-many-keys")
            known[name] = {"hash": keys.hashed(key), "reads": reads, "by": asker["name"], "at": int(self.clock())}

        change(keys.read(self.changes.folder / keys.FILE))  # what cannot work is said before the password is asked for
        if not self.proved_again(given, asker):
            refuse("password-first")
        self.change_keys(change)
        self.note("key-new", asker, name=name)
        return key

    def key_remove(self, given, asker):
        self.here()

        def change(known):
            if known.pop(given.get("name"), None) is None:
                refuse("no-such-key")

        self.change_keys(change)
        self.note("key-gone", asker, name=given["name"])

    # ---- the second factor

    def both_know(self):
        """Would the other router ask for a code too? Then it has this version."""
        mine, partner = (read_json(self.running / f"{n}.json", {}) for n in ("status", "partner"))
        if not self.changes.site().pair:
            return
        fresh = partner and self.clock() - partner["at"] <= handover.FRESH_SECONDS
        if not fresh or partner.get("program") != mine.get("program"):
            refuse("older-router")

    def second_new(self, given, asker):
        """A secret for the app. Nothing is saved: the page sends it back with the first code."""
        self.may_set_up(given, asker)
        if asker["second"]:
            refuse("has-code")
        secret = codes.new_secret()
        link = codes.link(secret, asker["name"], self.changes.site().domain)
        return {"secret": secret, "link": link, "picture": codes.picture(link)}

    def may_set_up(self, given, asker):
        self.here()
        if not asker["https"]:
            refuse("https-for-codes")
        self.both_know()
        if not self.proved_again(given, asker):
            refuse("password-first")

    def second_on(self, given, asker):
        """Returns the recovery codes, which are shown once. Every other session of this account ends."""
        self.may_set_up(given, asker)
        secret = given.get("secret")
        if not codes.is_secret(secret):
            refuse("failed")
        if codes.step_of(secret, given.get("code"), self.clock()) is None:
            refuse("wrong-code-now", time.strftime("%X %Z", time.localtime(self.clock())))
        recovery = codes.new_recovery_codes()

        def change(everyone):
            if everyone[asker["name"]].get("second"):
                refuse("has-code")
            everyone[asker["name"]]["second"] = {"secret": secret, "recovery": list(map(codes.recovery_hash, recovery))}

        self.change_people(change)
        self.note("second-on", asker, name=asker["name"])
        self.guard.check(asker["name"], secret, given["code"])  # it is used now
        return recovery

    def with_code(self, given, asker):
        """For a change of one's own second factor: the password and a code"""
        self.here()
        if not asker["second"]:
            refuse("no-code")
        if not self.proved_again(given, asker):
            refuse("password-first")
        self.second(asker["name"], self.accounts.all()[asker["name"]], given.get("code"))

    def second_off(self, given, asker):
        self.with_code(given, asker)
        self.change_people(lambda everyone: everyone[asker["name"]].pop("second", None))
        self.note("second-off", asker, name=asker["name"])

    def second_codes(self, given, asker):
        """New recovery codes. The old ones end."""
        if not asker["https"]:
            refuse("https-for-codes")
        self.with_code(given, asker)
        recovery = codes.new_recovery_codes()

        def change(everyone):
            everyone[asker["name"]]["second"]["recovery"] = list(map(codes.recovery_hash, recovery))

        self.change_people(change)
        self.note("recovery-new", asker, name=asker["name"])
        return recovery

    def take_second(self, name, asker=None):
        """For somebody who lost the app and the recovery codes. It ends their sessions."""

        def change(everyone):
            if name not in everyone:
                refuse("no-such-account")
            taken = [everyone[name].pop(what, None) for what in ("second", "needs")]
            if not any(taken):
                refuse("no-code")

        self.change_people(change)
        self.note("second-off", asker, name=name)
        self.guard.forget(name)

    def remove_second(self, given, asker):
        self.here()
        if given["name"] == asker["name"]:  # this takes a code
            refuse("own-account")
        if not self.proved_again(given, asker):
            refuse("password-first")
        if asker["second"]:  # who has one shows it before taking it from somebody
            self.second(asker["name"], self.accounts.all()[asker["name"]], given.get("code"))
        self.take_second(given["name"], asker)


# These end every session of the one who asks, so the browser gets a new one.
NEW_SESSION = {"own-password", "second-on", "second-off"}
ACTIONS = {
    "state": (VIEWER, Control.state),
    "settings": (VIEWER, Control.settings),
    "look-up": (VIEWER, Control.look_up),
    "traffic": (VIEWER, Control.traffic),
    "devices": (VIEWER, Control.devices),
    "history": (VIEWER, Control.history),
    "timeline": (VIEWER, Control.timeline),
    "show": (VIEWER, Control.show),
    "own-password": (VIEWER, Control.own_password),
    "sign-out": (VIEWER, Control.sign_out),
    "second-new": (VIEWER, Control.second_new),
    "second-on": (VIEWER, Control.second_on),
    "second-off": (VIEWER, Control.second_off),
    "second-codes": (VIEWER, Control.second_codes),
    "block": (ADMIN, Control.block),
    "allow": (ADMIN, Control.allow),
    "wake": (ADMIN, Control.wake),
    "test-alert": (ADMIN, Control.test_alert),
    "tailscale": (ADMIN, Control.tailscale),
    "people": (ADMIN, Control.people),
    "attempts": (VIEWER, Control.attempts),
    "keys": (ADMIN, Control.monitoring_keys),
    "key-new": (ADMIN, Control.key_new),
    "key-remove": (ADMIN, Control.key_remove),
    "backup": (ADMIN, Control.backup),
    "renew-now": (ADMIN, Control.renew_now),
    "vpn-device": (ADMIN, Control.vpn_device),
    "name-now": (ADMIN, Control.name_now),
    "backup-key": (ADMIN, Control.backup_key),
    "backup-host": (ADMIN, Control.backup_host),
    "backup-now": (ADMIN, Control.backup_now),
    "logs-host": (ADMIN, Control.logs_host),
    "change": (ADMIN, Control.change),
    "undo": (ADMIN, Control.undo),
    "back": (ADMIN, Control.back),
    "decide": (ADMIN, Control.decide),
    "restore": (ADMIN, Control.restore),
    "confirm": (ADMIN, Control.confirm),
    "cancel": (ADMIN, Control.cancel),
    "hand-over": (ADMIN, Control.hand_over),
    "restart": (ADMIN, Control.restart),
    "maintenance": (ADMIN, Control.maintenance),
    "add-person": (ADMIN, Control.add_person),
    "new-password": (ADMIN, Control.new_password),
    "remove-person": (ADMIN, Control.remove_person),
    "remove-second": (ADMIN, Control.remove_second),
}
CHANGING = {"change", "undo", "back", "restore", "confirm", "cancel", "hand-over", "maintenance"}


def lines(found):
    """Differences between two settings, for the page"""
    shown = [(where, *(None if v is MISSING else v for v in values)) for where, *values in found]
    return [{"where": list(where), "before": before, "after": after} for where, before, after in shown]


def in_words(sending):
    """How a router's logs are getting to the syslog server. It can have another version, which knows other problems."""
    if not isinstance(sending, dict):
        return None
    return {**sending, "text": logs.WORDS.get(sending.get("problem")) or sending.get("problem")}


def told(proposed):
    """The number of the change that is being tried, or the preview of one"""
    if not isinstance(proposed, dict):
        return proposed.number
    effects = [{"code": code, "about": about} for code, about in proposed["effects"]]
    refused = [explain(r) for r in proposed["refused"]]
    return {"changes": lines(proposed["changes"]), "effects": effects, "refused": refused}


def block(changes, mac, by, minutes=None, allowed=False):
    mac, minutes = blocked.wanted(mac, minutes)
    try:
        return Blocked(changes).change(mac, by, minutes, allowed)
    except blocked.Full:
        refuse("too-many-blocked")


def place(address):
    """Who counts as one device when passwords are guessed. In IPv6 one has as many addresses as it likes."""
    try:
        ip = ipaddress.ip_address(address or "")
    except ValueError:
        return None
    return str(ip) if ip.version == 4 else str(ipaddress.ip_network((int(ip) >> 64 << 64, 64)))


def gateway(site, address):
    """The active router's address, in the network this device is in if that one may open the page."""
    may = [n for n in site.networks.values() if n.web_page]
    asked = ipaddress.ip_network(address) if address else None
    home = (n for n in may if asked and asked.version == 4 and asked.subnet_of(n.subnet))
    return str(next(home, may[0]).gateway)


def explain(refusal, text=None):
    text = text or WORDS[refusal.code].format(refusal.detail)
    about = {"code": refusal.code, "detail": refusal.detail, "text": text, "final": refusal.final}
    return about | ({"forceable": True} if refusal.forceable else {})


def encode(text):
    return base64.b64encode(text.encode()).decode()


def dns_login(raw, secret):
    access = settings.check(raw).dns_provider
    if not isinstance(secret, str) or not (secret.isascii() and secret.isprintable()) or not 1 <= len(secret) <= 500:
        refuse("bad-token")
    if not access:
        raise settings.SettingsError([settings.Problem("dns_provider.service", "missing")])
    return public_name.pack(access, secret)


def email_login(raw, login):
    """Postfix's password file: one line for the provider (postconf(5), smtp_sasl_password_maps)."""
    host, port = settings.check(raw).email_provider
    user, password = login.get("user"), login.get("password")
    for word in (user, password):
        if not isinstance(word, str) or not word or not (word.isascii() and word.isprintable()) or len(word) > 500:
            refuse("bad-login")
    if ":" in user or " " in user:
        refuse("bad-login")
    return f"[{host}]:{port} {user}:{password}\n"


# ---- the socket


class Handler(socketserver.StreamRequestHandler):
    timeout = 60

    def handle(self):
        line = self.rfile.readline(LONGEST + 1)
        if len(line) > LONGEST:
            while line and not line.endswith(b"\n"):  # read it all, or the other end never gets to the answer
                line = self.rfile.readline(LONGEST)
            answer = {"refused": [explain(Refusal("too-large"))]}
        elif line:
            answer = self.server.control.answer(json.loads(line))
        else:
            return
        self.wfile.write(json.dumps(answer).encode() + b"\n")


class Server(socketserver.ThreadingUnixStreamServer):
    """Answers on a socket that is open already. `serve_forever` returns once nobody used it for a while."""

    daemon_threads = True

    def __init__(self, control, opened, quiet=None):
        super().__init__(opened.getsockname(), Handler, bind_and_activate=False)
        self.socket.close()
        self.socket, self.control, self.quiet = opened, control, quiet or ondemand.Quiet()
        self.open, self.count = 0, threading.Lock()

    def process_request(self, request, client_address):
        with self.count:
            self.open += 1
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self.count:
                self.open -= 1

    def service_actions(self):
        """Called between two requests, by the thread that takes them. So no request is taken and then left."""
        if self.open or self.control.working():
            self.quiet.busy()
        if self.quiet.over():
            raise Over

    def serve_forever(self, poll_interval=0.5):
        with contextlib.suppress(Over):
            super().serve_forever(poll_interval)


class Over(Exception):
    """Nobody uses the page."""


if __name__ == "__main__":
    Server(Control(read_json(health.FACTS, {})["router"]), ondemand.given_socket()).serve_forever(poll_interval=5)
