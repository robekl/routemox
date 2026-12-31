"""Tailscale on this router: installing it, signing in, and offering the service. See "Tailscale" in
docs/reference/remote-access.md.

`Tailscale.bring_up` runs as a service of its own (generate/tailscale.py). `state` tells the web page how far it is.
"""

import json
import subprocess
import time
from pathlib import Path

from routemox.download import Useless, fetch_bytes
from routemox.generate.tailscale import (
    APT_SOURCE,
    DAEMON_SERVICE,
    KEYRING,
    PACKAGES,
    SERVED,
    SERVICE,
    SOURCE,
    SOURCES,
    TAG,
    TROUBLE,
)
from routemox.machine import read_json, remove, run, write

LARGEST_KEYRING = 100_000
INSTALL_SECONDS = 900
LOOK_SECONDS = 5  # between looks while someone signs in
AGAIN_SECONDS = 60  # after something failed
LINK_SECONDS = 10  # to get a link for signing in
REFUSED = "tag-refused"  # by the account, at the last sign-in


def install(*command):
    """Its output goes to the log. This program may end meanwhile, and then the installation still goes on."""
    return subprocess.run(command, check=False, timeout=INSTALL_SECONDS, stdin=subprocess.DEVNULL)  # noqa: S603


class Trouble(Exception):
    """A code that says what did not work. It is tried again."""


class Tailscale:
    """The keyword arguments are replaced in tests."""

    def __init__(self, site, router, *, root=Path("/"), run=run, install=install, fetch=fetch_bytes, sleep=time.sleep):
        self.site, self.router, self.root = site, router, root
        self.run, self.install_with, self.fetch, self.sleep = run, install, fetch, sleep
        self.refused = False  # the last sign-in, because of the tag

    def bring_up(self):
        """Returns once this router offers the service. Everything here may be done again at any time."""
        note, said = self.root / TROUBLE.lstrip("/"), None
        while True:
            try:
                wait = self.step()
                code = REFUSED if self.refused else None
            except Trouble as trouble:
                wait, code = AGAIN_SECONDS, str(trouble)
            if code != said:
                print(f"tailscale: {code or 'goes on'}", flush=True)
                said = code
            if code:
                self.tell(code)
            elif note.exists():
                remove(note)
            if wait is None:
                return
            self.sleep(wait)

    def tell(self, code):
        """The web page shows it."""
        write(self.root / TROUBLE.lstrip("/"), json.dumps({"problem": code}).encode())

    def step(self):
        """Do what is missing. Returns how long to wait before looking again, or None when nothing is missing."""
        self.source()
        if not installed(self.run):
            self.install()
        if self.run("systemctl", "start", DAEMON_SERVICE).returncode:
            raise Trouble("not-started")
        now = status(self.run)
        if now.get("BackendState") == "NeedsLogin":
            # The account refused the tag, for example because its policy did not have it yet. The same link would go on
            # refusing (measured in December 2026). The daemon keeps the error until it starts again, also with a new
            # link (1.106.6; health.go, SetAuthRoutineInError). Only its text says so, but it has the name of our tag.
            if any(TAG in str(said) for said in now.get("Health") or ()):
                self.refused = True
                if self.run("systemctl", "restart", DAEMON_SERVICE).returncode:
                    raise Trouble("not-started")
                self.tell(REFUSED)  # now, so that the page never shows the new link without the reason
                now = {}
            # Each call makes a new link, and the daemon forgets the old one (measured, 1.106.6).
            if not now.get("AuthURL"):
                self.run(*self.up(LINK_SECONDS))  # it always "fails", because nobody has signed in yet
                now = status(self.run)  # someone may have signed in already
                if now.get("BackendState") == "NeedsLogin" and not now.get("AuthURL"):
                    raise Trouble("no-link")
            return LOOK_SECONDS
        self.refused = False
        if now.get("BackendState") not in ("Running", "Stopped"):  # it is starting, or an admin has to approve it
            return LOOK_SECONDS
        for command in (
            self.up(LINK_SECONDS),  # changes nothing if all is as it should be
            # or both routers may update themselves at once; Debian's updates include it
            ("tailscale", "set", "--auto-update=false"),
            # replaces everything that this router offered before
            ("tailscale", "serve", "set-config", "--all", str(self.root / SERVED.lstrip("/"))),
        ):
            done = self.run(*command)
            if done.returncode:
                print(done.stderr.strip()[-300:], flush=True)
                raise Trouble("refused")
        return None

    def up(self, seconds):
        """--reset: whatever is not named here is off, such as routes to the networks."""
        return (
            *("tailscale", "up", "--reset", f"--advertise-tags={TAG}", "--accept-dns=false", "--netfilter-mode=off"),
            *(f"--hostname={self.site.tailscale.name}-{self.router}", f"--timeout={seconds}s"),
        )

    def source(self):
        """First the key, then the source that needs it. With a wrong key, every "apt-get update" would fail: `install`
        removes both then."""
        key, source = (self.root / file.lstrip("/") for file in (KEYRING, SOURCES))
        if not key.is_file() or not key.stat().st_size:
            try:
                write(key, self.fetch(f"{SOURCE}/trixie.noarmor.gpg", LARGEST_KEYRING))
            except Useless as error:
                raise Trouble("no-answer") from error
        if not source.is_file() or source.read_text() != APT_SOURCE:
            write(source, APT_SOURCE.encode())

    def install(self):
        # the settings that Routemox wrote for it stay (dpkg(1), --force-confold)
        options = ("-qy", "-o", "DPkg::Lock::Timeout=300", "-o", "Dpkg::Options::=--force-confold")
        only = (
            "-o",
            f"Dir::Etc::SourceList={SOURCES}",
            "-o",
            "Dir::Etc::SourceParts=-",
            "-o",
            "APT::Get::List-Cleanup=0",
        )
        for command in (
            ("dpkg", "--configure", "-a"),  # after an installation that was cut off
            ("apt-get", *options, *only, "update"),
            ("apt-get", *options, "--no-install-recommends", "install", *PACKAGES),
        ):
            try:
                code = self.install_with("env", "DEBIAN_FRONTEND=noninteractive", *command).returncode
            except subprocess.TimeoutExpired as error:
                raise Trouble("not-installed") from error
            if code:
                if "update" in command:
                    for file in (SOURCES, KEYRING):
                        (self.root / file.lstrip("/")).unlink(missing_ok=True)
                raise Trouble("not-installed")
        self.run("systemctl", "disable", DAEMON_SERVICE)  # from now on, only this program starts it


def installed(run=run):
    """Completely. After an installation that was cut off, the program may be there already."""
    asked = run("dpkg-query", "--show", "--showformat=${db:Status-Status} ", *PACKAGES)
    return asked.returncode == 0 and set(asked.stdout.split()) == {"installed"}


def status(run=run):
    """What the daemon says, or {}."""
    try:
        found = json.loads(run("tailscale", "status", "--json").stdout)
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def state(site, root=Path("/"), run=run):
    """{"step": install, start, sign-in, approve, service or ready; and what goes with it}"""
    if not site.tailscale.enabled:
        return {"step": "off"}
    trouble = read_json(root / TROUBLE.lstrip("/"), {})
    if not installed(run):
        return {"step": "install", **trouble}
    now = status(run)
    said = now.get("BackendState")
    if said == "NeedsLogin":
        if not now.get("AuthURL"):
            again(run)
        return {"step": "sign-in", "link": now.get("AuthURL") or None, **trouble}
    if trouble.get("problem") == REFUSED:  # this time it worked
        trouble = {}
    if said == "NeedsMachineAuth":
        return {"step": "approve"}
    if said != "Running":
        if not now:
            again(run)  # it may have crashed too often for systemd to start it again
        return {"step": "start", **trouble}
    about = now.get("Self") or {}
    # Tailscale's servers say this once the service exists in the account and this router may offer it (measured).
    known = f"services/{site.tailscale.name}" in (about.get("CapMap") or {})
    name = f"{site.tailscale.name}.{now.get('MagicDNSSuffix')}"
    return {"step": "ready" if known else "service", "name": name, "online": bool(about.get("Online")), **trouble}


def again(run):
    """The service has done its work and ended, but something is missing again. For example, someone removed the router
    from the account."""
    now = run("systemctl", "show", "--property=SubState", "--value", SERVICE).stdout.strip()
    if now in ("exited", "failed", "dead"):
        run("systemctl", "restart", "--no-block", SERVICE)
