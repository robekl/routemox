"""./install update: what happens to the routers, whatever goes wrong. No test here reaches a host."""

import copy
import json
import re
import shlex
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import SITE

from routemox import live, settings
from routemox.installer import __main__ as install
from routemox.installer import facts, plan, update
from routemox.installer.update import Router

NOW = 1_800_000_000
OK = {"role": "BACKUP", "failed": [], "internet": False, "unconfirmed": False}


OLDER = update.Version("13.1", "older")
WAYS = [update.mine(), OLDER]  # an update, and going back: they work alike


def other(to):
    return OLDER if to.here else replace(update.mine(), here=False)


def routers(count=2, active="a", new=(), internet=True, to=WAYS[0]):
    """new: those that have the version `to` already"""

    def one(letter):
        role = "MASTER" if letter == active else "BACKUP"
        status = {**OK, "role": role, "internet": internet and letter == active}
        now, kept = (to, other(to)) if letter in new else (other(to), to)
        about = {"router": letter, "version": now.number, "build": now.build, "routers": count, "status": status}
        about["previous"] = replace(kept, here=False)
        return Router("one", 100 + ord(letter), f"routemox-{letter}", **about)

    return [one(letter) for letter in "ab"[:count]]


class Cut(Exception):
    pass


class World:
    """Routers that do what the steps say. A step can fail, or the whole script can be cut off, before or after a step.
    bad: what the new version cannot do. "new" is the version `to`, which is the older one when going back."""

    def __init__(self, found, fails=None, cut=None, after=False, bad=(), to=None):
        self.to = to or update.mine()
        self.found = {r.container: r.router for r in found}
        self.active = next(r.router for r in found if r.active)
        self.runs = {r.router: "new" if r.has(self.to) else "old" for r in found}
        self.placed = dict(self.runs)
        self.trial = set()
        self.fails, self.cut, self.after, self.bad = fails, cut, after, bad
        self.count, self.log, self.commands, self.moves, self.refused = 0, [], [], 0, False

    def carry(self, steps):
        return all(self.one(s) for s in steps)

    def one(self, s):
        self.count += 1
        if self.count == self.cut and not self.after:
            raise Cut
        self.log.append(s.title)
        self.commands.append(" ".join(s.command))
        done = False if self.count == self.fails else self.step(s)
        self.refused = self.refused or (not done and "--anyway" in " ".join(s.command))
        assert len(self.trial) <= 1, self.log
        if self.count == self.cut:
            raise Cut
        return done

    def step(self, s):
        words = " ".join(s.command)
        router = next(letter for number, letter in self.found.items() if re.search(rf"\b{number}\b", words))
        new = self.runs[router] == "new"
        alone = len(self.found) == 1
        if "pct reboot" in words:
            if router == self.active and not alone:
                assert self.refused, self.log  # only one that does not give up the role
                self.active = "b" if router == "a" else "a"
            self.runs[router] = self.placed[router]
        elif " use " in words:
            assert router not in self.trial
            self.trial.add(router)
            self.placed[router] = "new"
        elif words.endswith("back; fi"):
            if router in self.trial:
                self.placed[router] = "old"
        elif "update.sh finish" in words:
            assert self.runs[router] == self.placed[router], self.log
            assert (self.to.folder in words) is new, self.log
            self.trial.discard(router)
        elif " services" in words:
            return not ("start" in self.bad and new)
        elif " handover" in words:
            assert router == self.active
            self.active = "b" if router == "a" else "a"
            self.moves += 1
        elif "wait internet" in words:
            assert router == self.active
            return not ("internet" in self.bad and new)
        elif "wait standby" in words:
            assert router == self.active
            return not ("standby" in self.bad and "new" in (self.runs[x] for x in self.found.values() if x != router))
        return True

    def guard(self):
        """Ten minutes later: every router on trial goes back and restarts. The other one takes over."""
        for router in self.trial:
            self.placed[router] = self.runs[router] = "old"
            if router == self.active and len(self.found) == 2:
                self.active = "b" if router == "a" else "a"
        self.trial = set()

    def now(self, found):
        """What the script would find on its next run."""
        return [
            replace(
                r,
                build=(self.to if self.placed[r.router] == "new" else other(self.to)).build,
                trial=r.router in self.trial,
                status={**r.status, "role": "MASTER" if r.router == self.active else "BACKUP"},
            )
            for r in found
        ]


@pytest.mark.parametrize("works", [True, False])
@pytest.mark.parametrize(("startup", "asked"), [("", 1), ("order=7", 0), ("up=30", 0)])
def test_an_update_sets_the_start_order_unless_somebody_chose_one(tmp_path, startup, asked, works):
    text = f"hostname: routemox-a\n{f'startup: {startup}' if startup else ''}\n[before]\nstartup: order=3\n"
    r = replace(routers()[0], startup=facts.guest(text)["startup"])
    (tmp_path / "pct").write_text(f'#!/bin/sh\necho "$*" >>"{tmp_path}/asked"\nexit {int(not works)}\n')
    (tmp_path / "pct").chmod(0o755)
    steps = [s.command for s in update.renew(r, WAYS[0]) if "--startup" in " ".join(s.command)]
    assert len(steps) == asked
    for command in steps:
        path = {"PATH": f"{tmp_path}:/usr/bin:/bin"}
        done = subprocess.run(command, env=path, check=True, capture_output=True, text=True)  # noqa: S603 - our own
        assert (tmp_path / "asked").read_text().split() == ["set", str(r.container), "--startup", "order=1"]
        assert done.stdout.startswith(plan.NOTE) is not works


def stored(text):
    """As Proxmox keeps the notes of a container (PVE::LXC::Config::write_pct_config)"""
    return "".join(f"#{line.replace('%', '%25').replace(':', '%3A')}\n" for line in text.splitlines())


def new_notes(r):
    """What the next update makes of them, or None"""
    words = [s.command[-1] for s in update.renew(r, WAYS[0]) if "--description" in s.command[-1]]
    return shlex.split(words[0])[4] if words else None


def test_the_notes_in_proxmox_follow_the_address_and_are_left_alone_if_somebody_changed_them():
    r = replace(routers()[0], site=SITE, startup="order=1")
    now = new_notes(r)
    assert f"https://{settings.check(SITE).way_in.gateway}" in now
    for text, after in {
        now: None,
        plan.notes("a", "https://192.168.77.1"): now,  # the network has changed since
        plan.notes("a", "http://192.168.77.1"): now,
        f"{now}\nMine": None,
        "Call Kim: 100%": None,
    }.items():
        there = facts.guest(f"{stored(text)}hostname: routemox-a\n[before]\n#older\n")["notes"]
        assert (there, new_notes(replace(r, notes=there))) == (text, after)
    assert new_notes(replace(r, site={"networks": "odd"})) is None


def test_the_notes_name_the_page_where_it_really_is():
    site = copy.deepcopy(SITE)
    first, second = list(site["networks"])[:2]
    site["networks"][first].pop("web_page", None)
    site["networks"][second]["web_page"] = True
    site["web_page"] = {"https": {"enabled": False}, "http": {"enabled": True}}
    checked = settings.check(site)
    assert plan.page(checked) == f"http://{checked.networks[second].gateway}"


@pytest.mark.parametrize(("dry_run", "startup", "ran"), [(False, "", 2), (True, "", 0), (False, "order=2", 0)])
def test_the_same_version_again_still_puts_right_what_the_host_has(monkeypatch, dry_run, startup, ran):
    found, done = [replace(r, startup=startup) for r in routers(new="ab")], []
    monkeypatch.setattr(install, "look", lambda *_: found)
    monkeypatch.setattr(install, "carry_out", lambda steps, hosts: done.extend(steps) or True)
    args = install.argparse.Namespace(dry_run=dry_run)
    assert install.renew(args, None, None) == 0
    assert len(done) == ran


CASES = [{}, {"active": "b"}, {"count": 1}, {"new": "b"}, {"new": "a"}, {"new": "a", "active": "b"}]


@pytest.mark.parametrize("to", WAYS)
@pytest.mark.parametrize("case", CASES)
def test_an_update_moves_the_role_once_at_most(case, to):
    found = routers(**case, to=to)
    world = World(found, to=to)
    assert update.carry_out(found, world.carry, world.to) == "done"
    assert set(world.runs.values()) == {"new"}
    assert not world.trial
    assert world.moves <= 1


def steps_of(found, **how):
    world = World(found, **how)
    update.carry_out(found, world.carry, world.to)
    return range(1, world.count + 1)


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize("bad", [(), ("start",), ("internet",), ("standby",)])
@pytest.mark.parametrize("to", WAYS)
def test_whatever_fails_the_routers_work_and_the_answer_is_true(case, bad, to):
    found = routers(**case, to=to)
    for number in steps_of(found, bad=bad, to=to):
        world = World(found, fails=number, bad=bad, to=to)
        result = update.carry_out(found, world.carry, world.to)
        if result == "stuck":  # going back failed: the guard does it
            assert world.trial, world.log
            world.guard()
        assert not world.trial, world.log
        assert world.runs == world.placed, world.log
        versions = set(world.runs.values())
        if result == "stuck":
            assert "old" in versions
        else:
            assert versions == {"done": {"new"}, "failed": {"old"}, "half": {"old", "new"}}[result], world.log


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize("bad", [(), ("start",), ("internet",), ("standby",)])
@pytest.mark.parametrize("after", [False, True])
@pytest.mark.parametrize("to", WAYS)
def test_an_update_that_is_cut_off_anywhere_puts_itself_right(case, bad, after, to):
    found = routers(**case, to=to)
    for number in steps_of(found, bad=bad, to=to):
        world = World(found, cut=number, after=after, bad=bad, to=to)
        with pytest.raises(Cut):
            update.carry_out(found, world.carry, world.to)
        if world.trial:  # until then nothing is touched
            assert {p.code for p in update.problems(world.now(found))} == {"on-trial"}
        world.guard()
        again = world.now(found)
        assert not [p for p in update.problems(again) if p.stops], world.log
        assert all(r.has(to) or world.placed[r.router] == "old" for r in again)
        if not bad and not all(r.has(to) for r in again):
            second = World(again, to=to)
            assert update.carry_out(again, second.carry, second.to) == "done", world.log


@pytest.mark.parametrize("bad", ["start", "internet"])
@pytest.mark.parametrize("case", [{}, {"active": "b"}, {"count": 1}])
def test_a_bad_version_is_never_kept(case, bad):
    found = routers(**case)
    world = World(found, bad={bad})
    assert update.carry_out(found, world.carry, world.to) == "failed"
    assert set(world.runs.values()) == {"old"}
    assert world.active == next(r.router for r in found if r.active)


def test_a_router_that_is_no_good_as_a_standby_gets_its_old_version_back():
    found = routers()
    world = World(found, bad={"standby"})
    assert update.carry_out(found, world.carry, world.to) == "half"
    assert world.runs == {"a": "old", "b": "new"}


def test_a_role_that_cannot_be_handed_back_does_not_keep_the_old_version_away():
    found = routers()
    log = World(found, bad={"internet"})
    update.carry_out(found, log.carry, log.to)
    number = 1 + next(i for i, words in enumerate(log.commands) if "handover --anyway" in words)
    world = World(found, bad={"internet"}, fails=number)
    assert update.carry_out(found, world.carry, world.to) == "failed"
    assert set(world.runs.values()) == {"old"}
    assert world.active == "a"


def test_going_back_that_fails_is_said():
    found = routers()
    log = World(found, bad={"start"})
    update.carry_out(found, log.carry, log.to)
    number = 1 + next(i for i, words in enumerate(log.commands) if words.endswith("back; fi"))
    assert update.carry_out(found, World(found, bad={"start"}, fails=number).carry, update.mine()) == "stuck"


def test_without_internet_before_nobody_waits_for_it_after():
    found = routers(internet=False)
    world = World(found, bad={"internet"})
    assert update.carry_out(found, world.carry, world.to) == "done"


@pytest.mark.parametrize(
    "change, code, stops",
    [
        ({}, None, None),
        ({"router": None}, "one-silent", True),
        ({"router": "a"}, "same-router", True),
        ({"version": "99.1"}, "newer-there", True),
        ({"trial": True}, "on-trial", True),
        ({"status": {**OK, "unconfirmed": True}}, "unconfirmed", True),
        ({"status": {**OK, "held": True}}, "in-maintenance", True),
        ({"status": {**OK, "held": False}}, None, None),
        ({"status": {**OK, "failed": ["dns"]}}, "failing", False),
        ({"status": {**OK, "role": "MASTER"}}, "not-one-active", True),
    ],
)
def test_when_an_update_may_not_start(change, code, stops):
    a, b = routers()
    found = update.problems([a, replace(b, **change)])
    assert [(p.code, p.stops) for p in found] == ([(code, stops)] if code else [])


def test_both_routers_are_needed():
    assert [p.code for p in update.problems(routers()[:1])] == ["other-needed"]
    assert update.problems(routers(count=1)) == []


def silent(r):
    return Router(r.host, r.container, r.name)


@pytest.mark.parametrize(
    "found, codes",
    [
        (routers()[:1], []),  # its host is off, or it is gone
        ([routers()[0], silent(routers()[1])], []),  # its container is off
        (routers(active="b")[1:], []),
        (routers(), []),  # both run after all: a normal update
        ([replace(routers()[0], hears=True)], ["other-runs"]),
        (routers()[1:], ["not-one-active"]),  # only the one that stands by was found
        ([replace(routers()[0], trial=True)], ["on-trial"]),
        ([silent(r) for r in routers()], ["not-running"] * 2),
    ],
)
def test_one_of_a_pair_may_change_alone_while_the_other_one_is_off(found, codes):
    assert [p.code for p in update.problems(found, alone=True)] == codes


@pytest.mark.parametrize("to", WAYS)
@pytest.mark.parametrize("bad", [(), ("start",), ("internet",)])
@pytest.mark.parametrize("letter", "ab")
def test_a_router_that_changes_alone_works_whatever_fails_and_the_other_one_follows(letter, bad, to):
    both = routers(active=letter, to=to)
    found = [r for r in both if r.active]
    for number in (None, *steps_of(found, bad=bad, to=to)):
        world = World(found, fails=number, bad=bad, to=to)
        result = update.carry_out(found, world.carry, world.to)
        if result == "stuck":
            world.guard()
        assert not world.trial and world.runs == world.placed, world.log
        assert set(world.runs.values()) == ({"new"} if result == "done" else {"old"}), world.log
        assert number or bad or result == "done"
        # the other one is back, with the version it had. It stands by
        again = world.now(found) + [r for r in both if not r.active]
        assert not [p for p in update.problems(again) if p.stops]
        rest = World(again, to=to)
        assert update.carry_out(again, rest.carry, rest.to) == "done"
        assert set(rest.runs.values()) == {"new"}


@pytest.mark.parametrize(
    "mine, line, answer",
    [
        ({"at": 100.0}, '{"partner": {"at": 99.0}}', True),
        ({"at": 100.0}, '{"partner": {"at": 50.0}}', False),
        ({"at": 100.0}, '{"partner": null}', False),
        ({}, '{"partner": {"at": 50.0}}', False),
        ({"at": 100.0}, "", False),
    ],
)
def test_whether_a_router_hears_the_other_one(mine, line, answer):
    assert update.hears(mine, line) is answer


def test_no_internet_is_only_pointed_out():
    assert [(p.code, p.stops) for p in update.problems(routers(internet=False))] == [("no-internet", False)]


# ---- asking a container


GUEST = {"id": 101, "name": "routemox-b"}


def say(router="b", build="abc", old="", routers=2, version="13.3", previous=("", ""), defaults='{"domain": "x"}'):
    """A container that runs the real questions, with made-up programs and files."""
    lines = [
        {"router": router},
        version,
        build,
        old,
        *previous,
        "0123abc 4",
        {"routers": routers},
        {"status": OK},
        {"partner": None},
        *([defaults] if defaults else []),
    ]
    text = "".join((x if isinstance(x, str) else json.dumps(x)) + "\n" for x in lines)
    return type("Hosts", (), {"output": lambda self, host, command: text})()


def test_what_a_container_says_about_itself():
    r = update.look(say(), "one", GUEST)
    assert (r.router, r.version, r.build, r.routers, r.trial) == ("b", "13.3", "abc", 2, False)
    assert (r.site, r.defaults, r.previous) == ({"routers": 2}, {"domain": "x"}, None)
    assert (r.link, r.changes, r.connected) == ("0123abc", 4, True)
    down = {"net1": "name=inside,bridge=vmbr0,link_down=1"}
    assert not update.look(say(), "one", {**GUEST, "cards": down}).connected
    r = update.look(say(build="", old="trial", previous=("13.2", "def"), defaults=None), "one", GUEST)
    assert (r.build, r.trial, r.defaults) == ("", True, {})  # a version before 13.1 does not know its defaults
    assert (r.previous.number, r.previous.build, r.previous.here) == ("13.2", "def", False)


def test_an_update_goes_by_the_order_of_releases(monkeypatch):
    """13.10 comes after 13.9, although its text sorts before it."""
    a, b = routers()
    for mine, theirs, refused in (("13.10", "13.9", False), ("13.9", "13.10", True), ("14.1", "13.10", False)):
        monkeypatch.setattr(update, "here", lambda mine=mine: mine)
        found = update.problems([replace(a, version=theirs), replace(b, version=theirs)])
        assert [p.code for p in found] == ["newer-there"] * 2 * refused


@pytest.mark.parametrize("damaged", ["nothing", "", "13", "\x0c\x1c"])
def test_a_router_with_a_damaged_release_number_can_be_updated(damaged):
    b = update.look(say(version=damaged), "one", GUEST)
    assert (b.router, b.version) == ("b", "")
    assert (
        update.problems([replace(b, router="a", name="a", status={**OK, "role": "MASTER", "internet": True}), b]) == []
    )


def test_settings_that_do_not_say_how_many_routers_mean_a_pair():
    for odd in ("c", "a\x1b[2J", 5, None):  # it is printed on the host's terminal
        assert update.look(say(router=odd), "one", GUEST).router is None
    alone = update.look(say(routers=None), "one", GUEST)
    assert [p.code for p in update.problems([alone])] == ["other-needed"]


def test_a_container_that_does_not_answer():
    class Silent:
        def output(self, host, command):
            raise subprocess.CalledProcessError(1, command)

    assert [p.code for p in update.problems([update.look(Silent(), "one", GUEST)])] == ["not-running"]


@pytest.mark.parametrize("build, old", [(False, False), (True, True)])
def test_the_questions_give_one_line_each(tmp_path, build, old):
    """The real shell lines, on files like those in a container."""
    command, program = tmp_path / "routemox", tmp_path / "program"
    command.write_text(
        '#!/bin/sh\ncase $1 in settings) echo "{}";; status) echo \'{"status": {}}\'; echo x;; '
        + ('defaults) echo \'{"domain": "x"}\';; esac\n' if build else "*) echo unknown >&2; exit 2;; esac\n")
    )
    command.chmod(0o755)
    program.mkdir()
    (tmp_path / "live.json").write_text('{"router": "a"}\n')
    (program / "VERSION").write_text("13.2\n")
    if build:
        (program / "BUILD").write_text("abc\n")
    if old:
        (tmp_path / "program-old").symlink_to("x")
        (tmp_path / "program-previous").mkdir()
        (tmp_path / "program-previous/VERSION").write_text("13.1\n")
        (tmp_path / "program-previous/BUILD").write_text("def\n")
    real = {"/etc/routemox/live.json": tmp_path / "live.json", update.PROGRAM: program, update.COMMAND: command}
    real |= {f"/{update.KEY}": tmp_path / "key", f"/{update.HISTORY}": tmp_path / "history"}
    if build:
        (tmp_path / "key.pub").write_text("ssh-ed25519 AAAA routemox\n")
        (tmp_path / "history").mkdir()
        for name in ("000001-a.json", "000002-b.json"):
            (tmp_path / "history" / name).write_text("{}")
    script = update.LOOK
    for name, path in real.items():
        script = script.replace(name, str(path))
    run = lambda *_: subprocess.run(("sh", "-c", script), capture_output=True, text=True, check=True).stdout  # noqa
    r = update.look(type("Hosts", (), {"output": run})(), "one", GUEST)
    assert (r.router, r.version, r.build, r.trial) == ("a", "13.2", "abc" if build else "", old)
    assert r.defaults == ({"domain": "x"} if build else {})
    assert (len(r.link), r.changes) == ((64, 2) if build else (0, 0))
    assert r.previous == (update.Version("13.1", "def") if old else None)


def test_the_script_uses_its_own_version_wherever_it_is_started(tmp_path):
    """Someone may have two copies, and stand in one while starting the other."""
    (tmp_path / "routemox").mkdir()
    (tmp_path / "routemox/__init__.py").write_text("raise SystemExit(77)\n")
    done = subprocess.run((str(plan.SOURCE / "install"), "--help"), cwd=tmp_path, capture_output=True, check=False)  # noqa: S603
    assert done.returncode == 0


# ---- the command


class Hosts:
    here = "one"

    def __init__(self):
        cards = {"net0": "name=wan,bridge=vmbr1", "net1": "name=inside,bridge=vmbr0"}
        guest = {"kind": "container", "node": "one", "tags": ["routemox"], "cards": cards}
        both = [{**guest, "id": 100 + ord(x), "name": f"routemox-{x}"} for x in "ab"]
        self.facts = {"one": {"node": "one", "guests": both, "cluster": {}}}
        self.steps = []

    def add(self, name):
        return name

    def run(self, step, log):
        self.steps.append(step)
        return True

    def stop(self):
        return []


@pytest.mark.parametrize(
    "words, yes, runs, code", [((), True, True, 0), ((), False, False, 1), (("--dry-run",), True, False, 0)]
)
def test_nothing_is_done_without_a_yes(monkeypatch, words, yes, runs, code):
    hosts = Hosts()
    monkeypatch.setattr(install, "Hosts", lambda **_: hosts)
    monkeypatch.setattr(install, "Questions", lambda _: type("Q", (), {"yes": lambda self, _: yes})())
    found = {r.container: r for r in routers()}
    monkeypatch.setattr(update, "look", lambda hosts, host, guest: found[guest["id"]])
    assert install.main(["update", *words]) == code
    assert bool(hosts.steps) is runs


@pytest.mark.parametrize(
    "words, off, codes, steps",
    [
        ((), "container", ["one-silent"], False),
        (("--alone",), "container", [], True),
        ((), "host", ["host-silent", "other-needed"], False),
        (("--alone",), "host", ["host-silent"], True),
        (("--alone",), "quorum", ["no-quorum"], False),
    ],
)
def test_updating_while_a_router_is_off(monkeypatch, capsys, words, off, codes, steps):
    hosts, told = Hosts(), []
    a, b = routers()
    if off == "host":
        hosts.facts["one"]["guests"][1]["node"] = "two"

        def add(name):
            if name == "two":
                raise subprocess.CalledProcessError(255, "ssh")

        hosts.add = add
    if off == "quorum":
        hosts.facts["one"]["quorum"] = False
    found = {a.container: a, b.container: silent(b)}
    monkeypatch.setattr(install, "Hosts", lambda **_: hosts)
    monkeypatch.setattr(install, "tell", told.append)
    monkeypatch.setattr(update, "look", lambda hosts, host, guest: found[guest["id"]])
    assert install.main(["update", "--yes", *words]) == (0 if steps else 1)
    assert [p.code for p in told] == codes
    assert [p.stops for p in told if p.code == "host-silent"] == [not words] * (off == "host")
    assert bool(hosts.steps) is steps
    # as a word of its own: a checksum in a command may have the same digits
    assert not [s for s in hosts.steps if re.search(rf"\b{b.container}\b", " ".join(s.command))]
    assert ("./install update" in capsys.readouterr().out) is steps  # what to do about the other one


# ---- going back to the version before


def kept(a, b=None, active="a"):
    """Routers with these versions: (in use, kept). A version is its number, and a letter to tell builds apart."""

    def version(text):
        return text and update.Version(text.rstrip("xyz"), text)

    return [
        replace(r, version=version(now).number, build=now, previous=version(before))
        for r, (now, before) in zip(routers(2 if b else 1, active if b else "a"), [a, b] if b else [a], strict=True)
    ]


@pytest.mark.parametrize(
    "found, to",
    [
        (kept(("13.2", "13.1")), "13.1"),
        (kept(("13.2", None)), None),  # never updated
        (kept(("13.2", "13.1"), ("13.2", "13.1")), "13.1"),
        (kept(("13.2", "13.1"), ("13.2", None)), None),
        (kept(("13.10", "13.9"), ("13.9", "13.8")), "13.9"),  # the update stopped halfway
        (kept(("13.2", "13.1"), ("13.1", "13.2"), "b"), "13.1"),  # going back stopped halfway
        (kept(("13.2", "13.1"), ("13.1", "13.2"), "a"), "13.2"),  # the way forward did
        (kept(("13.1", "13.2"), ("13.1", "13.2")), "13.2"),  # both went back: the way forward is open too
        (kept(("13.3", "13.2"), ("13.1", "13.0")), None),
    ],
)
def test_the_version_to_go_back_to(found, to):
    version = update.before(found)
    assert (version and version.build) == to


@pytest.mark.parametrize("to", WAYS)
@pytest.mark.parametrize("active", ["a", "b"])
def test_going_back_again_after_it_stopped_halfway_goes_on(to, active):
    """Whichever version it was going to, and wherever it stopped."""
    found = routers(active=active, to=to)
    assert update.before(found).build == to.build
    seen = 0
    for number in steps_of(found, to=to):
        world = World(found, fails=number, to=to)
        if update.carry_out(found, world.carry, to) == "half":
            again = [replace(r, previous=other(to) if r.has(to) else to) for r in world.now(found)]
            assert update.before(again).build == to.build, world.log
            seen += 1
    assert seen


def test_only_an_update_minds_a_newer_version_on_the_router():
    found = [replace(r, version="99.1") for r in routers()]
    assert [p.code for p in update.problems(found)] == ["newer-there"] * 2
    assert update.problems(found, back=True) == []


@pytest.mark.parametrize(
    "site, changed",
    [
        ({}, {"domain.like": (1, 2), "new.one": (None, True), "gone": (1, None)}),
        ({"domain": {"like": 1}, "gone": 2}, {"new.one": (None, True)}),  # someone chose the old one
        (
            {"networks": {"a": {"open": 1}, "b": {}}},
            {"domain.like": (1, 2), "networks.*.open": (1, 2), "new.one": (None, True)},
        ),
        ({"networks": {"a": {"open": 1}}, "new": {"one": False}}, {"domain.like": (1, 2)}),
        ({"doors": [{"open": 1}, {}], "domain": {"like": 3}}, {"doors[].open": (1, 2), "new.one": (None, True)}),
        ({"doors": [{"open": 1}], "domain": {"like": 3}}, {"new.one": (None, True)}),
    ],
)
def test_an_update_says_which_defaults_change_for_these_settings(site, changed):
    old = {"domain.like": 1, "networks.*.open": 1, "doors[].open": 1, "same": 5, "gone": 1, "networks.*.size": 24}
    new = {"domain.like": 2, "networks.*.open": 2, "doors[].open": 2, "same": 5, "new.one": True, "networks.*.size": 23}
    changed = {"gone": (1, None), **changed} if "gone" not in site else changed
    assert {at: (before, after) for at, before, after in update.new_defaults(site, old, new)} == changed
    assert update.new_defaults(site, {}, new) == update.new_defaults(site, old, {}) == []  # one that cannot say


READS, CANNOT = "0\n", "REFUSED\n1\n"


class Answers(Hosts):
    """now, then: what the version before says about today's settings, and about those from when it was replaced."""

    def __init__(self, now=READS, then=READS, site=None):
        super().__init__()
        self.now, self.then, self.site = now, then, site or {"domain": "old.example"}

    def output(self, host, command):
        if "check" in " ".join(command):
            return self.now if command[-1] == update.SITE else self.then
        return json.dumps(self.site) if command[-2] == "settings" else '{"dns.upstream": ["cloudflare"]}'


def go(monkeypatch, hosts, found, *words, yes=True):
    monkeypatch.setattr(install, "Hosts", lambda **_: hosts)
    monkeypatch.setattr(install, "Questions", lambda _: type("Q", (), {"yes": lambda self, _: yes})())
    found = {r.container: r for r in found}
    monkeypatch.setattr(update, "look", lambda hosts, host, guest: found[guest["id"]])
    return install.main(["back", *words]), [" ".join(s.command) for s in hosts.steps]


def test_going_back_keeps_todays_settings_if_it_can(monkeypatch):
    code, steps = go(monkeypatch, Answers(), routers(to=OLDER))
    assert code == 0
    assert not [s for s in steps if " restore " in s]
    assert len([s for s in steps if f"use {OLDER.folder}" in s]) == 2
    assert not [s for s in steps if "tar " in s]  # it is there already


def test_going_back_uses_the_old_settings_if_it_must(monkeypatch):
    code, steps = go(monkeypatch, Answers(CANNOT), routers(to=OLDER, active="b"))
    assert code == 0
    assert re.search(r" restore .* && \S+ confirm\b", steps[0])  # or they would be undone halfway
    assert (
        f"restore {OLDER.folder}/site.yaml" in steps[0]
    )  # before anything else, and only once: the routers share them
    assert "198" in steps[0]  # on the active one
    assert not [s for s in steps[1:] if " restore " in s]


@pytest.mark.parametrize("alone", [True, False])
def test_the_older_settings_need_no_other_router_when_one_goes_back_alone(monkeypatch, alone):
    """Without `--anyway`, a silent other router is a reason to refuse them."""
    found = routers(to=OLDER)
    if alone:
        found[1] = silent(found[1])
    code, steps = go(monkeypatch, Answers(CANNOT), found, *(["--alone"] if alone else []))
    assert code == 0
    assert (" --anyway " in steps[0]) is alone and " restore " in steps[0]


def test_no_router_is_touched_when_the_old_settings_do_not_work(monkeypatch):
    class Refuses(Answers):
        def run(self, step, log):
            super().run(step, log)
            return False

    code, steps = go(monkeypatch, Refuses(CANNOT), routers(to=OLDER))
    assert (code, len(steps)) == (1, 1)


@pytest.mark.parametrize(
    "now, then", [(CANNOT, CANNOT), ("1\n", READS), ("", READS), (CANNOT, "1\n"), ("127\n", READS)]
)
def test_only_a_clear_no_replaces_the_settings(monkeypatch, now, then):
    """A program that crashed, or a connection that broke, says nothing about the settings."""
    assert go(monkeypatch, Answers(now, then), routers(to=OLDER)) == (1, [])


def test_a_newer_version_on_the_routers_is_no_reason_not_to_go_back(monkeypatch):
    found = [replace(r, version="99.1") for r in routers(to=OLDER)]
    assert go(monkeypatch, Answers(), found)[0] == 0


def told(monkeypatch, name):
    """What the script tells with this function."""
    found = []
    monkeypatch.setattr(install, name, lambda *words: found.append(words))
    return found


def test_defaults_that_change_are_listed_both_ways(monkeypatch):
    said, newer = told(monkeypatch, "print_defaults"), {"dns.upstream": ["quad9"], "blocking": True}
    with_defaults = [replace(r, defaults=newer) for r in routers(to=OLDER)]
    changed = [("dns.upstream", ["quad9"], ["cloudflare"]), ("blocking", True, None)]
    go(monkeypatch, Answers(), with_defaults)
    assert said.pop() == (changed,)
    chosen = {"dns": {"upstream": ["quad9"]}}  # the newer version does not store it, because it is its default
    go(monkeypatch, Answers(CANNOT, site=chosen), with_defaults)
    assert said.pop() == (changed,)
    go(monkeypatch, Answers(CANNOT, site={"dns": {"upstream": ["google"]}}), with_defaults)
    assert said.pop() == (changed[1:],)
    old = {
        r.container: replace(r, defaults={**update.DEFAULTS, "domain": "x", "dns.upstream": ["x"]}) for r in routers()
    }
    monkeypatch.setattr(update, "look", lambda hosts, host, guest: old[guest["id"]])
    assert install.main(["update"]) == 0
    assert said.pop() == ([("dns.upstream", ["x"], update.DEFAULTS["dns.upstream"])],)  # a domain is always stored


@pytest.mark.parametrize("now", [READS, CANNOT])
@pytest.mark.parametrize("ends", [False, KeyboardInterrupt])
def test_older_settings_that_stay_are_mentioned(monkeypatch, now, ends):
    said = told(monkeypatch, "tell_older_settings")

    class Fails(Answers):
        def run(self, step, log):
            if " restore " in " ".join(step.command):
                return True
            if ends:
                raise ends
            return False

    code, _ = go(monkeypatch, Fails(now), routers(to=OLDER))
    assert (code, len(said)) == (1, int(now == CANNOT))


def test_settings_that_may_have_been_replaced_are_mentioned(monkeypatch):
    sure, unsure = told(monkeypatch, "tell_older_settings"), told(monkeypatch, "tell_unknown_settings")

    class Stops(Answers):
        def run(self, step, log):
            raise KeyboardInterrupt

    for now, times in ((READS, 0), (CANNOT, 1)):
        assert go(monkeypatch, Stops(now), routers(to=OLDER))[0] == 1
        assert (len(sure), len(unsure)) == (0, times)


def test_what_is_listed_is_what_the_older_version_then_uses(monkeypatch):
    """The newer version leaves out a choice that is its own default, so it is no change of the settings."""
    lists = told(monkeypatch, "differences")
    monkeypatch.setattr(install, "differences", lambda *both: lists.append(both) or [])
    found = [replace(r, defaults={"dns.upstream": ["quad9"]}, site={}) for r in routers(to=OLDER)]
    go(monkeypatch, Answers(CANNOT, site={"dns": {"upstream": ["quad9"]}, "domain": "x"}), found)
    assert lists == [({}, {"domain": "x"})]


def test_a_version_that_cannot_name_its_defaults_can_still_be_used(monkeypatch):
    said = told(monkeypatch, "tell_unknown_defaults")

    class Silent(Answers):
        def output(self, host, command):
            if command[-1] == "defaults":
                raise subprocess.CalledProcessError(2, command)
            return super().output(host, command)

    assert (go(monkeypatch, Silent(), routers(to=OLDER))[0], len(said)) == (0, 1)
    assert (go(monkeypatch, Answers(), routers(to=OLDER))[0], len(said)) == (0, 1)


def test_a_choice_of_two_versions_is_known():
    assert [v.build for v in update.common(kept(("13.2", "13.1"), ("13.2", "13.1")))] == ["13.1"]
    assert {v.build for v in update.common(kept(("13.2", "13.1"), ("13.1", "13.2")))} == {"13.1", "13.2"}


@pytest.mark.parametrize(
    "found, words, yes, code",
    [
        (routers(to=OLDER), (), False, 1),
        (routers(to=OLDER), ("--dry-run",), True, 0),
        ([replace(r, previous=None) for r in routers(to=OLDER)], (), True, 1),
        ([replace(r, status={**r.status, "unconfirmed": True}) for r in routers(to=OLDER)], (), True, 1),
    ],
    ids=["no", "dry run", "nothing kept", "a change waits"],
)
@pytest.mark.parametrize("now", [READS, CANNOT])
def test_going_back_changes_nothing_without_a_yes_or_a_version(monkeypatch, found, words, yes, code, now):
    assert go(monkeypatch, Answers(now), found, *words, yes=yes) == (code, [])


@pytest.mark.parametrize("text, answer", [("domain: a.example\n", False), (None, None), ("good", True)])
def test_a_version_says_whether_it_understands_settings(tmp_path, monkeypatch, text, answer):
    """The real question to the real program."""
    monkeypatch.setattr(plan, "PROGRAM", str(tmp_path / "routemox"))
    site, version = tmp_path / "site.yaml", update.mine()
    Path(version.folder).symlink_to(plan.SOURCE)
    if text:
        site.write_text((Path(__file__).parent / "data/site.yaml").read_text() if text == "good" else text)
    words = [w.replace("python3", sys.executable) for w in update.reads(version, str(site))]
    said = subprocess.run(words, capture_output=True, text=True, check=True).stdout  # noqa: S603
    assert update.understood(said) is answer


# ---- waiting


@pytest.mark.parametrize(
    "what, mine, partner, good",
    [
        ("internet", {"internet": True}, {}, True),
        ("internet", {"internet": False}, {}, False),
        ("internet", {"internet": True, "at": NOW - 60}, {}, False),  # an old report
        ("standby", {"role": "MASTER"}, {"at": NOW}, True),
        ("standby", {"role": "MASTER"}, {"at": NOW, "leases": "syncing"}, False),
        ("standby", {"role": "MASTER"}, {"at": NOW - 60}, False),
    ],
)
def test_waiting(monkeypatch, tmp_path, what, mine, partner, good):
    both = {"at": NOW, "leases": "hot-standby", "copied": 5, "connections": 5, "settings": "x"}
    monkeypatch.setattr(live, "RUN", tmp_path)
    monkeypatch.setattr(live, "WAIT_SECONDS", dict.fromkeys(live.CONDITIONS, 0))
    monkeypatch.setattr(live.time, "time", lambda: NOW)
    live.write_json(tmp_path / "status.json", {**both, **OK, "router": "a", **mine})
    live.write_json(tmp_path / "partner.json", {**both, **OK, **partner})
    assert live.wait(what) is good
