"""A certificate from Let's Encrypt for the web page, for a name of somebody's own. See "Let's Encrypt" in
docs/reference/remote-access.md.

Debian's `uacme` speaks with Let's Encrypt. It asks this program, through a small script, to put a text into the DNS
records of the name: that proves that the name is ours, and the page stays closed to the internet."""

import json
import random
import shutil
import tempfile
import time
from pathlib import Path

from routemox import certificate, lookup, providers, public_name, settings
from routemox.machine import COMMAND, forget_times, read_json, write, write_private

PEM = "tls/lets-encrypt.pem"  # below /etc/routemox: the certificate and its key in one file, so they always fit
ACCOUNT = "acme/account"
AUTOMATIC = (PEM, ACCOUNT)  # the router makes and renews them by itself
STATE, TEXTS, HOOK = "certificate.json", "acme-texts.json", "acme-hook"
NEW = "certificate-new.pem"  # one that was issued and is not in use yet
WHY = "acme-why.json"  # what the hook could not do
# What uacme says if Let's Encrypt does not know the account anymore, or has closed it (`account_retrieve` in the source
# of uacme 1.8.1). A later version may say it in another way.
NO_ACCOUNT = ("no account associated", "invalid account status")
NOT_SAVED_SECONDS, TIDY_TRIES = 60, 3
# After a failure. Let's Encrypt allows 5 failed proofs of a name in an hour, and 5 certificates for it in a week
# (letsencrypt.org/docs/rate-limits, read in December 2026).
TRY_AGAIN_SECONDS = (1800, 3600, 6 * 3600, 86400)
TELL_AFTER = 2
DAY = 86400
ISSUE_SECONDS = 900
VISIBLE_SECONDS, LOOK_SECONDS = 240, 5  # how long a text may take until every server of the domain has it
SILENT_SECONDS = 60  # after that, a server that does not answer is left out
LEAST_ROOM = 20_000_000  # bytes on the disk. A certificate that cannot be saved would still count for the limit
ENDED, STILL_GOOD = 0, 1  # what uacme returns; 2 is an error (uacme(1), "Exit status")

WORDS = {
    **providers.WORDS,
    "no-secret": public_name.WORDS["no-secret"],
    "disk-full": "The router's disk is almost full, so no certificate was asked for.",
    "no-account": "Let's Encrypt could not be reached, or did not accept a new account.",
    "not-issued": "Let's Encrypt did not issue a certificate. The router's log says why.",
    "not-usable": "What Let's Encrypt gave cannot be used. The router's log says why.",
    "wrong-clock": "The certificate is only valid later. Is the clock of the Proxmox host behind?",
    "not-saved": "The certificate is there, but the router was busy. It is used in a minute.",
    "busy": "The router was busy, so no certificate was asked for yet. It tries again in a minute.",
    "not-visible": "The proof did not appear at the DNS servers of the domain in time.",
    "ends-soon": "The certificate could not be renewed and ends soon, or has ended.",
}


class Trouble(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def parts(pem):
    """(the certificates, the key) in this file"""
    at = pem.rfind("-----BEGIN CERTIFICATE-----")
    end = pem.find("-----END CERTIFICATE-----", at) + len("-----END CERTIFICATE-----\n")
    return pem[:end], pem[end:]


def seed(root, run, name=None):
    """Until there is one from Let's Encrypt, the built-in one, or nginx would not start."""
    tls, file = root / "etc/routemox/tls", root / "etc/routemox" / PEM
    if not (file.is_file() and file.stat().st_size):
        forget_times(root, PEM)
        write_private(file, (tls / "built-in.crt").read_bytes() + (tls / "built-in.key").read_bytes())


def about(folder, name):
    """The description of the certificate, or None if there is none from Let's Encrypt for this name yet"""
    try:
        found = certificate.describe((folder / PEM).read_text())
    except (OSError, certificate.BadCertificate):
        return None
    return found if name in found["names"] and found["issuer"] != found["subject"] else None


class Acme:
    """The keyword arguments are replaced in tests."""

    def __init__(self, changes, *, run=None, clock=None, fetch=providers.fetch, look=lookup.ask, sleep=time.sleep):
        self.changes, self.run, self.clock = changes, run or changes.run, clock or changes.clock
        self.fetch, self.look, self.sleep = fetch, look, sleep

    def state(self, site):
        known = read_json(self.changes.kept / STATE, {})
        same = isinstance(known, dict) and known.get("name") == site.page_name
        return known if same else {"name": site.page_name, "tries": 0}

    def provider(self, site):
        try:
            secret = public_name.unpack((self.changes.folder / public_name.SECRET).read_text(), site.dns_provider)
        except OSError:
            secret = None
        if not secret:
            raise Trouble("no-secret")
        return providers.PROVIDERS[site.dns_provider.service](site.dns_provider, secret, self.fetch)

    # ---- getting one

    def renew(self):
        """Ask for a certificate, or for a newer one if it is time. Returns the state afterward."""
        site = self.changes.site()
        state, now = self.state(site), self.clock()
        # written down first, so that a program that is cut off does not begin again at once
        failed = {**state, "tries": state["tries"] + 1, "tried": now}
        self.write(failed | {"problem": "not-issued"})
        for old in self.changes.running.glob("acme-*"):  # from one that was cut off
            shutil.rmtree(old, ignore_errors=True)
        try:
            if not self.adopt(site):
                if shutil.disk_usage(self.changes.folder).free < LEAST_ROOM:
                    raise Trouble("disk-full")
                self.tidy(site)
                if not state.get("tested") and not about(self.changes.folder, site.page_name):
                    self.issue(site, test=True)  # it has no limits that matter, and finds every mistake of the settings
                    failed["tested"] = True
                if self.issue(site, test=False) and not self.adopt(site):
                    raise Trouble("not-usable")
            state = {"name": site.page_name, "tested": True, "tries": 0, "at": now}
            state["next"] = now + DAY * random.uniform(0.5, 1)  # noqa: S311 - so that not everybody asks at once
        except (Trouble, providers.Failed) as error:
            print(f"certificate: {error.code}", flush=True)
            state = failed | {"problem": error.code}
        self.write(state)
        return state

    def write(self, state):
        write(self.changes.kept / STATE, json.dumps(state).encode())

    def adopt(self, site):
        """Use a certificate that was issued, on both routers. Returns whether there was one that can be used. One that
        cannot be used now stays for the next attempt: each new one counts for the limit of the week."""
        from routemox.change import Refused  # it knows this module too

        new = self.changes.kept / NEW
        try:
            pem = new.read_text()
            found = certificate.check(*parts(pem), self.clock())
            if site.page_name not in found["names"]:
                raise certificate.BadCertificate("another-name")
        except OSError:
            return False
        except certificate.BadCertificate as error:
            print(f"certificate: {error.code}", flush=True)
            if error.code == "not-valid-yet":
                raise Trouble("wrong-clock") from None
            new.unlink()
            return False
        try:
            self.changes.share(PEM, pem.encode())
        except (Refused, OSError):  # somebody changes the settings just now, or the disk is full
            raise Trouble("not-saved") from None
        new.unlink()
        return True

    def issue(self, site, test):
        """With the test server, everything is thrown away. Otherwise, the new certificate is saved at once. Returns
        whether there is a new one."""
        name, old = site.page_name, about(self.changes.folder, site.page_name)
        hook, why = self.changes.kept / HOOK, self.changes.kept / WHY
        # a proof may begin with a dash
        write_private(hook, f'#!/bin/sh\nexec {COMMAND} acme-hook -- "$@"\n'.encode())
        hook.chmod(0o700)
        why.unlink(missing_ok=True)
        # in memory, and made anew each time: what counts is what both routers have
        with tempfile.TemporaryDirectory(prefix="acme-", dir=self.changes.running) as folder:
            here = Path(folder)
            account, certified = here / "private/key.pem", here / name / "cert.pem"
            key = here / "private" / name / "key.pem"
            base = ("uacme", "-c", folder, *(("-s",) if test else ()))
            known = None if test else self.account()
            if known:
                write_private(account, known)
            elif self.call(*base, "-y", "-t", "EC", "new") != ENDED:
                raise Trouble("no-account")
            days = 30
            if not test and old:
                chain, private = parts((self.changes.folder / PEM).read_text())
                write_private(certified, chain.encode())
                write_private(key, private.encode())
                # Only if Let's Encrypt does not say when to renew. A third of its life is left then (letsencrypt.org,
                # "Integration Guide"). A number of days would be wrong soon: the lives get shorter
                days = max(1, int((old["until"] - old["since"]) / DAY / 3))
            if not test and not known:
                self.save_account(account.read_bytes())
            done = self.call(*base, "-h", str(hook), "-d", str(days), "-t", "EC", "issue", name)
            if done == STILL_GOOD and old and not test:
                return False
            if done != ENDED:
                raise Trouble(read_json(why, {}).get("problem") or "not-issued")
            chain, private = certified.read_text(), key.read_text()
            if not test:
                write_private(self.changes.kept / NEW, (chain.rstrip() + "\n" + private).encode())
                return True
            try:  # what is wrong with this one is wrong with a real one too
                certificate.check(chain, private, self.clock())
            except certificate.BadCertificate as error:
                print(f"certificate: {error.code}", flush=True)
                raise Trouble("wrong-clock" if error.code == "not-valid-yet" else "not-usable") from None
            return False

    def account(self):
        """The key of the account at Let's Encrypt, or None"""
        file = self.changes.folder / ACCOUNT
        return (file.read_bytes() or None) if file.is_file() else None

    def save_account(self, key):
        from routemox.change import Refused

        try:
            self.changes.share(ACCOUNT, key)
        except (Refused, OSError):  # nothing has been issued yet, so nothing is lost
            raise Trouble("busy") from None

    def call(self, *command):
        done = self.run(*command, seconds=ISSUE_SECONDS)
        if done.returncode not in (ENDED, STILL_GOOD):
            print(done.stderr.strip()[-2000:], flush=True)  # it names no secret: the token is not known to uacme
            if any(words in done.stderr for words in NO_ACCOUNT) and self.account():
                self.save_account(b"")  # the next attempt makes a new one
        return done.returncode

    # ---- the proof

    def hook(self, method, kind, name, value):
        """What uacme calls. Returns whether the proof is ready. If not, uacme does not call again for this one, so
        nothing of it may stay (uacme(1), "begin")."""
        site = self.changes.site()
        at = f"_acme-challenge.{name}"
        if kind != "dns-01" or name != site.page_name:
            return False
        try:
            provider = self.provider(site)
            if method != "begin":
                self.take_away(provider, at, value)
                return True
            # written down first: if this is cut off, the next attempt takes it away
            self.note([*self.noted(), {"at": at, "value": value, "of": public_name.bound(site.dns_provider)}])
            provider.set_text(at, value)
            if self.visible(site, at, value):
                return True
            self.take_away(provider, at, value)
            raise Trouble("not-visible")
        except (Trouble, providers.Failed) as error:
            # what this program prints is lost: uacme calls it
            write(self.changes.kept / WHY, json.dumps({"problem": error.code}).encode())
            return False

    def take_away(self, provider, at, value):
        provider.remove_text(at, value)
        self.note([t for t in self.noted() if (t["at"], t["value"]) != (at, value)])

    def visible(self, site, at, value):
        """Let's Encrypt asks as soon as this ends, and a proof that fails counts for its limit. So every server of the
        domain must have the text. One that does not answer at all is left out after a while."""
        # Which servers those are, the router's own DNS server may not say: it can be the one for this domain at home
        through = [a for s in site.dns_upstream for a in settings.DNS_SERVICES[s].addresses if ":" not in a]
        began = self.clock()
        while True:
            servers = lookup.servers(at, self.look, through)
            found = [self.look(at, lookup.TXT, server) for server in servers]
            answers = [f for f in found if f is not None]
            passed = self.clock() - began
            complete = len(answers) == len(servers) or passed >= SILENT_SECONDS
            if answers and complete and all(value in f for f in answers):
                return True
            if passed >= VISIBLE_SECONDS:
                return False
            self.sleep(LOOK_SECONDS)

    def noted(self):
        found = read_json(self.changes.kept / TEXTS, [])
        kinds = {"at": str, "value": str, "of": str}
        return [
            t
            for t in (found if isinstance(found, list) else [])
            if isinstance(t, dict) and all(isinstance(t.get(part), kind) for part, kind in kinds.items())
        ]

    def note(self, texts):
        write(self.changes.kept / TEXTS, json.dumps(texts).encode())

    def tidy(self, site):
        """Take away what an attempt that was cut off has left. If that does not work, it stops nothing: the text only
        proves something that is over. With another provider now, nobody can take it away."""
        provider, ours = self.provider(site), public_name.bound(site.dns_provider)
        for one in self.noted():
            if one["of"] == ours:
                try:
                    self.take_away(provider, one["at"], one["value"])
                    continue
                except providers.Failed as error:
                    print(f"certificate: an old proof stays: {error.code}", flush=True)
            tries = one.get("tries", 0) + 1 if one["of"] == ours else TIDY_TRIES
            rest = [t for t in self.noted() if t != one]
            self.note(rest if tries >= TIDY_TRIES else [*rest, {**one, "tries": tries}])


def usable(data, now):
    """Is this a certificate with its key? For one that the other router sends."""
    try:
        certificate.check(*parts(data.decode()), now)
        return True
    except (certificate.BadCertificate, ValueError):
        return False


def due(state, now):
    if state.get("problem") in ("not-saved", "busy"):
        return not 0 <= now - state.get("tried", 0) < NOT_SAVED_SECONDS
    if state.get("problem"):
        wait = TRY_AGAIN_SECONDS[min(state.get("tries", 1), len(TRY_AGAIN_SECONDS)) - 1]
        return not 0 <= now - state.get("tried", 0) < wait
    return now >= state.get("next", 0) or state.get("next", 0) - now > DAY  # or the clock went back


def problem(state, found, now, active=True):
    """What somebody should know, or None. found: see `about`. active: only that router tries, so what went wrong here
    earlier may be over long ago."""
    if found and found["until"] - now < (found["until"] - found["since"]) / 6:
        return "ends-soon"
    if not active:
        return None
    lasting = state.get("tries", 0) >= TELL_AFTER or state.get("problem") in providers.FINAL
    return state.get("problem") if lasting else None
