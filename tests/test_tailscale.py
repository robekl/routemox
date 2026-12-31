"""Tailscale: what it is given, and that a router gets there whatever happens in between."""

import configparser
import json
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import load

from routemox import __main__, apply, generate, settings, setup, tailscale
from routemox.download import Useless
from routemox.generate.tailscale import (
    APT_SOURCE,
    DAEMON_SERVICE,
    KEYRING,
    PACKAGES,
    SERVED,
    SERVICE,
    SOURCES,
    TAG,
    TROUBLE,
)
from routemox.machine import write

KEY = bytes(range(256))
LINKS = ("https://login.tailscale.com/a/1", "https://login.tailscale.com/a/2")


class Machine:
    """A router's programs, as far as Tailscale needs them. `run` and `install` are the ways to call them."""

    def __init__(self, root, site):
        self.root, self.site, self.ran, self.slept = root, site, [], []
        self.running, self.login, self.link, self.links = False, "NeedsLogin", "", list(LINKS)
        self.service, self.fails, self.offered, self.wanted = "running", {}, None, None
        self.reachable, self.signs_in_after = True, 2
        self.has_tag, self.health = True, []  # has_tag: the policy of the account knows the tag
        self.packages = dict.fromkeys(PACKAGES, "not-installed")
        (root / SERVED.lstrip("/")).parent.mkdir(parents=True)
        (root / "run/routemox").mkdir(parents=True)
        (root / SERVED.lstrip("/")).write_text(generate.files(site, "a")[SERVED])

    def there(self, path):
        return (self.root / path.lstrip("/")).exists()

    def broken(self, *command):
        """fails: {a word of the command: how often it goes wrong}"""
        for word, left in self.fails.items():
            if word in command and left:
                self.fails[word] -= 1
                return True
        return False

    def fetch(self, url, largest):
        assert url.startswith("https://pkgs.tailscale.com/")
        if not self.reachable:
            raise Useless("no-answer")
        return KEY

    def install(self, *command):
        self.ran.append(command)
        if self.broken(*command):
            return SimpleNamespace(returncode=1)
        if "--configure" in command:
            self.packages = {k: "installed" if v == "unpacked" else v for k, v in self.packages.items()}
        if "install" in command:
            assert "unpacked" not in self.packages.values()  # apt refuses to go on then
            assert self.there(SOURCES)
            self.packages |= dict.fromkeys(set(command) & set(PACKAGES), "installed")
        return SimpleNamespace(returncode=0)

    def run(self, *command, **_):
        self.ran.append(command)
        said = ""
        if self.broken(*command):
            return SimpleNamespace(returncode=1, stdout="", stderr="no")
        if command[:2] == ("systemctl", "show"):
            said = f"{self.service}\n"
        elif command[:2] == ("systemctl", "start"):
            assert self.packages["tailscale"] == "installed"
            self.running = True
        elif command[:2] == ("systemctl", "restart") and command[-1] == DAEMON_SERVICE:
            self.link, self.health = "", []
        elif command[0] == "dpkg-query":
            said = "".join(f"{self.packages[name]} " for name in command[-len(PACKAGES) :])
        elif command[:3] == ("tailscale", "status", "--json"):
            if self.running:
                said = json.dumps(self.status())
        elif command[:2] == ("tailscale", "up"):
            self.wanted = command[2:]
            if self.login == "NeedsLogin":
                self.link = self.links.pop(0) if self.reachable else ""
                return SimpleNamespace(returncode=1, stdout="", stderr="")
            self.login = "Running"
        elif command[:3] == ("tailscale", "serve", "set-config"):
            if self.login != "Running":
                return SimpleNamespace(returncode=1, stdout="", stderr="signed out")
            self.offered = json.loads(Path(command[-1]).read_text())["services"]
        return SimpleNamespace(returncode=0, stdout=said, stderr="")

    def status(self):
        about = {"Online": True, "CapMap": {f"services/{name[4:]}": [] for name in self.offered or ()}}
        more = {"AuthURL": self.link, "Health": self.health, "MagicDNSSuffix": "x.ts.net", "Self": about}
        return {"BackendState": self.login, **more}

    def sleep(self, seconds):
        """Someone signs in while the router waits."""
        self.slept.append(seconds)
        assert len(self.slept) < 50
        if self.link and self.login == "NeedsLogin":
            self.signs_in_after -= 1
            if not self.signs_in_after and not self.has_tag:  # the link stays, and refuses from now on
                self.health = [f"The last login error was: requested tags [{TAG}] are invalid or not permitted"]
            elif self.signs_in_after <= 0 and not self.health:
                self.login, self.link = "Running", ""

    def bring_up(self):
        ways = {"run": self.run, "install": self.install, "fetch": self.fetch, "sleep": self.sleep}
        tailscale.Tailscale(self.site, "a", root=self.root, **ways).bring_up()

    def state(self):
        return tailscale.state(self.site, self.root, self.run)

    def count(self, *words):
        return sum(set(words) <= set(command) for command in self.ran)


@pytest.fixture
def machine(tmp_path, raw):
    raw["tailscale"] = {"enabled": True, "name": "house"}
    return Machine(tmp_path, load(raw))


def ready(machine):
    return machine.offered and set(machine.offered) == {"svc:house"} and machine.state()["step"] == "ready"


def test_a_new_router_ends_up_offering_the_service(machine):
    machine.bring_up()
    assert ready(machine)
    assert len(machine.links) == 1  # a second link would make the first one worthless
    assert f"--advertise-tags={TAG}" in machine.wanted and "--reset" in machine.wanted
    assert not machine.wanted[0].startswith("tskey") and machine.count("login") == 0  # it would sign the router out


def test_a_refused_tag_gives_a_new_link_and_is_said_until_someone_signed_in(machine):
    machine.has_tag, seen, real = False, [], machine.run

    def look():
        state = machine.state()
        seen.append((state.get("link"), state.get("problem")))

    def run(*command, **more):
        done = real(*command, **more)
        if command[:2] == ("tailscale", "up"):  # it goes on for some seconds, and the page looks meanwhile
            look()
        return done

    def sleep(seconds):
        look()
        if machine.count("restart", DAEMON_SERVICE) and not machine.has_tag:  # the owner corrects the policy
            machine.has_tag, machine.signs_in_after = True, 3
        Machine.sleep(machine, seconds)
        if machine.login == "Running":
            look()

    machine.run, machine.sleep = run, sleep
    machine.bring_up()
    assert list(dict.fromkeys(seen)) == [(LINKS[0], None), (LINKS[1], tailscale.REFUSED), (None, None)]
    assert machine.count("restart", DAEMON_SERVICE) == 1  # each new link makes the one before worthless
    assert ready(machine) and not machine.there(TROUBLE)


def test_the_second_time_changes_nothing(machine):
    machine.bring_up()
    machine.ran.clear()
    machine.slept.clear()
    machine.bring_up()
    assert ready(machine) and not machine.slept
    assert machine.count("install") == machine.count("update") == 0


@pytest.mark.parametrize("word", ["--configure", "update", "install", "start", "up", "set", "set-config"])
@pytest.mark.parametrize("times", [1, 3])
def test_whatever_fails_is_tried_again(machine, word, times):
    machine.fails = {word: times}
    machine.bring_up()
    assert ready(machine)
    assert not machine.there(TROUBLE)


def test_without_internet_it_waits_and_says_so(machine):
    machine.reachable = False
    seen = []

    def sleep(seconds):
        seen.append((seconds, machine.state()))
        assert len(seen) > 2 or not machine.there(SOURCES)  # without its key, it would stop every other update
        machine.reachable = len(seen) == 2
        Machine.sleep(machine, seconds)

    machine.sleep = sleep
    machine.bring_up()
    assert seen[:2] == [(tailscale.AGAIN_SECONDS, {"step": "install", "problem": "no-answer"})] * 2
    assert machine.count("apt-get") == 2 and ready(machine)


@pytest.fixture
def files_of(site):
    return generate.files(site, "a")


def test_only_its_own_source_is_asked(machine):
    machine.bring_up()
    asked = next(c for c in machine.ran if "update" in c)
    assert f"Dir::Etc::SourceList={SOURCES}" in asked and "Dir::Etc::SourceParts=-" in asked
    assert next(c for c in machine.ran if "install" in c)[-len(PACKAGES) :] == PACKAGES


def test_it_waits_for_an_approval(machine):
    machine.signs_in_after = 1
    seen = []

    def sleep(seconds):
        Machine.sleep(machine, seconds)
        if machine.login == "Running" and len(seen) < 3:
            machine.login = "NeedsMachineAuth"
            seen.append((machine.state()["step"], machine.offered))
        elif seen:
            machine.login = "Running"

    machine.sleep = sleep
    machine.bring_up()
    assert ("approve", None) in seen and ready(machine)


def test_one_that_somebody_turned_off_by_hand_comes_back(machine):
    machine.bring_up()
    machine.login = "Stopped"
    assert machine.state()["step"] == "start"
    machine.bring_up()
    assert ready(machine)


@pytest.mark.parametrize("state", ["unpacked", "half-configured", "not-installed"])
def test_an_installation_that_was_cut_off_is_finished(machine, state):
    """The program itself is there as soon as the package is unpacked."""
    machine.packages["tailscale"] = "unpacked" if state == "half-configured" else state
    assert machine.state()["step"] == "install"
    machine.bring_up()
    assert ready(machine) and set(machine.packages.values()) == {"installed"}


def test_a_wrong_key_does_not_stay(machine):
    """Such as a page of the server that says it is being repaired. Every update of Debian would fail with it."""
    keys, seen = [b"<html>", KEY], []
    machine.fetch = lambda *_: keys.pop(0)
    real = machine.install

    def install(*command):
        if "update" in command and (machine.root / KEYRING.lstrip("/")).read_bytes() != KEY:
            return SimpleNamespace(returncode=100)
        return real(*command)

    def sleep(seconds):
        seen.append((machine.there(SOURCES), machine.there(KEYRING)))
        Machine.sleep(machine, seconds)

    machine.install, machine.sleep = install, sleep
    machine.bring_up()
    assert seen[0] == (False, False) and ready(machine)


def test_signing_in_at_once_is_no_fault(machine):
    """The page has the link while the program still waits for it."""
    real = machine.run

    def run(*command, **more):
        done = real(*command, **more)
        if command[:2] == ("tailscale", "up") and machine.link:
            machine.login, machine.link = "Running", ""
        return done

    machine.run = run
    machine.bring_up()
    assert ready(machine) and tailscale.AGAIN_SECONDS not in machine.slept


def test_only_this_program_starts_the_daemon(machine):
    """An older version of Routemox does not have the condition that keeps it off."""
    machine.bring_up()
    assert ("systemctl", "disable", DAEMON_SERVICE) in machine.ran


def test_an_installation_without_an_end_is_tried_again(machine):
    real, late = machine.install, [1]

    def install(*command):
        if "install" in command and late:
            late.pop()
            raise subprocess.TimeoutExpired(command, 1)
        return real(*command)

    machine.install = install
    machine.bring_up()
    assert ready(machine) and tailscale.AGAIN_SECONDS in machine.slept


def test_the_settings_of_routemox_stay_when_it_is_installed(machine):
    machine.bring_up()
    install = next(c for c in machine.ran if "install" in c)
    assert "Dpkg::Options::=--force-confold" in install and "DEBIAN_FRONTEND=noninteractive" in install


def test_what_a_router_never_does(machine):
    """Its DNS is its own, there is no firewall rule to make, and it updates itself at night, never both at once."""
    machine.bring_up()
    assert {"--accept-dns=false", "--netfilter-mode=off", "--hostname=house-a"} <= set(machine.wanted)
    assert any(word.startswith("--timeout=") for word in machine.wanted)  # it would wait for ever
    assert ("tailscale", "set", "--auto-update=false") in machine.ran
    assert not any(word.startswith(("--ssh", "--advertise-routes", "--advertise-exit")) for word in machine.wanted)


def test_no_link_is_said(machine):
    machine.packages = dict.fromkeys(PACKAGES, "installed")
    (machine.root / KEYRING.lstrip("/")).parent.mkdir(parents=True)
    (machine.root / KEYRING.lstrip("/")).write_bytes(KEY)
    machine.reachable, seen = False, []

    def sleep(seconds):
        seen.append((seconds, machine.state()))
        machine.reachable = True
        Machine.sleep(machine, seconds)

    machine.sleep = sleep
    machine.bring_up()
    assert seen[0] == (tailscale.AGAIN_SECONDS, {"step": "sign-in", "link": None, "problem": "no-link"})
    assert ready(machine)


# ---- turning it off


def test_turned_off_the_daemon_stops_whatever_happens(tmp_path, raw):
    """Someone may be installing it at that moment, or it may hang. The change is not undone for that."""
    ran = []

    def run(*command, **_):
        ran.append((command, (tmp_path / SERVED.lstrip("/")).exists()))
        failed = "enable" not in command and command[-1] in (SERVICE, DAEMON_SERVICE)
        return SimpleNamespace(returncode=int(failed), stdout="", stderr="")

    on = {**raw, "tailscale": {"enabled": True}}
    applier = apply.Applier("a", tmp_path, run)
    texts = [settings.write(r) for r in (raw, on)]
    assert applier.apply(texts[0], texts[1]) == []
    for file in (SOURCES, TROUBLE):
        (tmp_path / file.lstrip("/")).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / file.lstrip("/")).write_text("{}")
    ran.clear()
    assert applier.apply(texts[1], texts[0]) == []
    stops = [(command, there) for command, there in ran if command[:2] == ("systemctl", "stop")]
    assert [command[-1] for command, _ in stops] == [SERVICE, DAEMON_SERVICE]  # first the one that starts the other
    # Only then can nothing start it again: its condition is gone. And nobody waits for it.
    assert all(not there and "--no-block" in command for command, there in stops)
    assert ("systemctl", "disable", SERVICE) in [command for command, _ in ran]
    assert not any((tmp_path / file.lstrip("/")).exists() for file in (SOURCES, TROUBLE))


# ---- what the page is told


def test_the_link_is_shown_until_someone_signs_in(machine):
    seen = []

    def sleep(seconds):
        seen.append(machine.state())
        Machine.sleep(machine, seconds)

    machine.sleep = sleep
    machine.bring_up()
    assert [s["step"] for s in seen] == ["sign-in"] * 2 and {s["link"] for s in seen} == {LINKS[0]}
    assert machine.state() == {"step": "ready", "name": "house.x.ts.net", "online": True}


@pytest.mark.parametrize(("service", "again"), [("exited", 1), ("failed", 1), ("running", 0), ("start", 0)])
def test_a_router_removed_from_the_account_gets_a_new_link(machine, service, again):
    """Its service has ended long ago. While it runs, it is getting one already."""
    machine.bring_up()
    machine.login, machine.service = "NeedsLogin", service
    assert machine.state() == {"step": "sign-in", "link": None}
    assert machine.count("systemctl", "restart", "--no-block", SERVICE) == again


def test_an_account_without_the_service_is_told_apart(machine):
    machine.bring_up()
    machine.offered = {"svc:another": {}}
    assert machine.state()["step"] == "service"


@pytest.mark.parametrize(("service", "again"), [("exited", 1), ("running", 0)])
def test_a_daemon_that_does_not_answer_is_started_again(machine, service, again):
    """systemd gives up after some crashes in a row."""
    machine.bring_up()
    machine.running, machine.service = False, service
    assert machine.state()["step"] == "start"
    assert machine.count("systemctl", "restart", "--no-block", SERVICE) == again


def test_nothing_is_asked_while_it_is_off(machine, site):
    assert tailscale.state(site, machine.root, machine.run) == {"step": "off"}
    assert machine.ran == []


def test_a_program_that_is_not_there_says_nothing():
    def run(*_):
        raise FileNotFoundError

    assert tailscale.status(run) == {}


# ---- the files


def unit(text):
    parser = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
    parser.optionxform = str
    parser.read_string(text)
    return parser


def test_both_routers_always_offer_the_gateway(raw):
    """So nothing has to happen when the other one becomes active."""
    raw["tailscale"] = {"enabled": True}
    for ssh in (True, False):  # Tailscale leaves out a router that does not offer every port of the service
        assert raw["networks"]["home"]["web_page"]
        raw["ssh"]["enabled"] = ssh
        one, two = (generate.files(load(raw), r)[SERVED] for r in "ab")
        assert one == two
        [(name, service)] = json.loads(one)["services"].items()
        assert name == "svc:routemox"
        assert service["endpoints"] == {"tcp:22": "tcp://10.10.10.1:22", "tcp:443": "tcp://10.10.10.1:443"}


def test_the_daemon_stays_off_until_it_is_turned_on(raw):
    """The package starts it as soon as it is installed."""
    dropin = "/etc/systemd/system/tailscaled.service.d/routemox.conf"
    off = generate.files(load(raw), "a")
    raw["tailscale"] = {"enabled": True}
    on = generate.files(load(raw), "a")
    for files, there in ((off, False), (on, True)):
        needed = unit(files[dropin])["Unit"]["ConditionPathExists"]
        assert (needed in files) is there
        assert ("/etc/apt/preferences.d/routemox-tailscale" in files) is there
        assert SOURCES not in files  # it comes with its key
    service = unit(on[dropin])["Service"]
    assert (service["DynamicUser"], service["CapabilityBoundingSet"], service["ExecStopPost"]) == ("yes", "", "")
    options = dict(line.split("=", 1) for line in on["/etc/default/tailscaled"].splitlines() if "=" in line)
    assert "--tun=userspace-networking" in options["FLAGS"]  # a container has no device for a tunnel
    assert options["TS_NO_LOGS_NO_SUPPORT"] == "true"
    assert options["PORT"].strip('"').isdigit()  # the package's unit needs it


def test_the_service_that_sets_it_up_ends_and_counts_as_running(raw):
    files = generate.files(load(raw), "a")
    whole = unit(files[f"/etc/systemd/system/{SERVICE}"])
    service = whole["Service"]
    # The file goes first when it is turned off. Otherwise an open page could start this once more after that.
    assert whole["Unit"]["ConditionPathExists"] == SERVED
    assert service["Type"] == "exec"  # nothing waits until somebody has signed in
    assert (service["RemainAfterExit"], service["Restart"]) == ("yes", "on-failure")
    assert service["KillMode"] == "process"  # an installation goes on
    assert "ExecStop" not in service  # the daemon goes on when this one starts again
    program, command = service["ExecStart"].split()
    assert program == __main__.live.COMMAND and command in __main__.COMMANDS


def test_the_command_of_the_service_does_the_work(tmp_path, raw, monkeypatch):
    raw["tailscale"] = {"enabled": True}
    (tmp_path / "site.yaml").write_text(settings.write(raw))
    done = []
    monkeypatch.setattr(__main__, "SITE", tmp_path / "site.yaml")
    monkeypatch.setattr(__main__, "this_router", lambda: "b")
    monkeypatch.setattr(
        tailscale.Tailscale, "bring_up", lambda self: done.append((self.router, self.site.tailscale.enabled))
    )
    assert __main__.main(["tailscale"]) == 0
    assert done == [("b", True)]


def test_its_updates_come_with_debians(files_of):
    text = files_of["/etc/apt/apt.conf.d/90routemox"]
    patterns = re.findall(r'Origins-Pattern:: "origin=([^,]+),codename=([^"]+)"', text)
    assert ("Tailscale", "${distro_codename}") in patterns  # as its source calls itself (InRelease, December 2026)


def test_nothing_else_comes_from_its_source(raw):
    raw["tailscale"] = {"enabled": True}
    text = generate.files(load(raw), "a")["/etc/apt/preferences.d/routemox-tailscale"]
    rules = [
        dict(line.split(": ", 1) for line in part.splitlines() if not line.startswith("#"))
        for part in text.split("\n\n")
    ]
    assert {r["Package"]: int(r["Pin-Priority"]) > 0 for r in rules} == {"*": False, " ".join(PACKAGES): True}
    assert len({r["Pin"] for r in rules}) == 1
    source = dict(line.split(": ", 1) for line in APT_SOURCE.splitlines() if not line.startswith("#"))
    assert source["Signed-By"] == KEYRING and source["URIs"].startswith("https://")


def test_setting_up_a_router_without_it_removes_its_source(tmp_path, raw):
    file = tmp_path / SOURCES.lstrip("/")
    for enabled in (True, False):
        (tmp_path / setup.SITE).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / setup.SITE).write_text(settings.write({**raw, "tailscale": {"enabled": enabled}}))
        write(file, b"x")
        setup.setup("a", tmp_path, lambda *_: None)
        assert file.exists() is enabled


def test_it_is_turned_off_when_nobody_knows_what_was_on(tmp_path, raw):
    """The old settings cannot be read, for example after an update."""
    ran = []

    def run(*command, **_):
        ran.append(command)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    write(tmp_path / SOURCES.lstrip("/"), b"x")
    apply.Applier("a", tmp_path, run).apply("damaged: [", settings.write(raw), carry_on=True)
    assert any(c[:2] == ("systemctl", "stop") and c[-1] == DAEMON_SERVICE for c in ran)
    assert not (tmp_path / SOURCES.lstrip("/")).exists()


def test_a_router_works_without_it(raw, monkeypatch):
    """It must not count as a fault, or a change would be undone and the other router take over."""
    raw["tailscale"] = {"enabled": True}
    site, asked = load(raw), []
    assert SERVICE in setup.services(site)[0]

    def run(command, **_):
        asked.append(command[-1])
        return SimpleNamespace(returncode=1)

    monkeypatch.setattr(setup.subprocess, "run", run)
    down = setup.not_running(site)
    assert SERVICE not in down and SERVICE not in asked and "unbound.service" in down
