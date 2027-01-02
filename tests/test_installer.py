"""The install script, up to the list of commands it would run. No test here runs a command."""

import argparse
import copy
import io
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import tarfile
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest
import yaml
from conftest import SITE

from lab import names
from routemox import machine, settings
from routemox.installer import __main__ as installer
from routemox.installer import facts as host_facts
from routemox.installer import plan
from routemox.installer.__main__ import carry_out, connect_command, gather
from routemox.installer.ask import Questions, existing
from routemox.installer.plan import Plug
from routemox.installer.run import Hosts

GB_FREE = 100
LAB = {"host": "lab-1", "other": "lab-2", "bridge": "vmbr0", "storage": "fast"}


def host(node, guests=(), **changes):
    return {
        "node": node,
        "machine": f"id-{node}",
        "root": True,
        "proxmox": 9,
        "memory_mb": 8000,
        "bridges": {
            "vmbr0": {"vlan_aware": True, "ports": {"nic0": True}, "addresses": ["192.0.2.9"]},
            "vmbr1": {"vlan_aware": False, "ports": {"nic1": True}, "addresses": []},
        },
        "addresses": {"vmbr0": ["192.0.2.9"], "vmbr1": []},
        "way_out": {"gateway": "192.168.1.1", "network": "192.168.1.0/24", "vlan": None},
        "vlan_cards": {},
        "storages": {"fast": {"active": True, "free_gb": GB_FREE}, "small": {"active": True, "free_gb": 1}},
        "templates": {"here": [], "offered": ["debian-13-standard_13.6-1_amd64.tar.zst"], "places": ["local"]},
        "missing_modules": [],
        "guests": list(guests),
        "cluster": {"one": "192.0.2.1", "two": "192.0.2.2"},
        **changes,
    }


class FakeHosts:
    def __init__(self, **facts):
        self.here = "one"
        self.facts = {"one": host("one"), **facts}

    def add(self, name):
        if name not in ("one", "two"):
            raise ValueError
        self.facts.setdefault(name, host(name))
        return name

    def stop(self):
        return []

    def output(self, name, command):
        if "deb.debian.org" in command[-1]:
            return "named\nyes\n"
        raise AssertionError(command)


def answered(*replies, hosts=None):
    """Answers from someone who types these replies and then accepts every suggestion."""
    hosts = hosts or FakeHosts()
    left = iter(replies)
    questions = Questions(hosts, read=lambda _: next(left, ""), say=lambda _: None)
    return questions.new(), hosts.facts


class Typed(Questions):
    """Two routers on one host, and these replies to the questions about one network card. Else every suggestion."""

    def __init__(self, hosts, **replies):
        self.asked, self.card = [], "setup"
        self.replies = {"setup": iter("2"), **{card: iter(typed) for card, typed in replies.items()}}
        super().__init__(hosts, read=lambda _: next(self.replies.get(self.card, iter(())), ""), say=lambda _: None)

    def plug(self, card, *more, **options):
        self.asked.append(card)
        self.card = card
        return super().plug(card, *more, **options)


def found(answers, facts):
    return {(p.where, p.code) for p in plan.problems(answers, facts) if p.stops}


# replies before the suggestions start: the setup, and the second host where there is one
SETUPS = {
    1: ("1",),
    2: ("2",),
    3: ("3", "two"),
    4: ("4", "two", *[""] * 7, "900", *[""] * 8, "900"),
}


@pytest.fixture(params=SETUPS)
def every_setup(request):
    return answered(*SETUPS[request.param])


def commands(answers, facts, host_name=None):
    return [s.command for s in plan.steps(answers, facts) if host_name in (None, s.host)]


def test_the_suggested_answers_work_in_every_setup(every_setup):
    answers, facts = every_setup
    assert found(answers, facts) == set()
    routers, hosts, _ = plan.SETUPS[answers.setup]
    assert len(answers.places) == routers
    assert len({p.host for p in answers.places}) == hosts
    assert len({p.container for p in answers.places}) == routers


def at_starts(steps):
    """{(host, container): what is added to its file}"""
    file = re.compile(r"cat >>/etc/pve/lxc/(\d+)\.conf")
    return {(s.host, m[1]): s.stdin.decode() for s in steps if (m := file.fullmatch(s.command[-1]))}


def test_a_host_does_its_part_at_every_start_of_a_router(every_setup, tmp_path):
    """Run as LXC runs them: with a shell, and with the container's number and its future root folder."""
    answers, facts = every_setup
    found = at_starts(plan.steps(answers, facts))
    assert set(found) == {(p.host, str(p.container)) for p in answers.places}
    for name in ("modprobe", "sysctl"):
        (tmp_path / name).write_text(f'#!/bin/sh\necho "{name} $*" >>"$ASKED"\nexit 1\n')  # also when it fails
        (tmp_path / name).chmod(0o755)
    for (host, number), text in found.items():
        root, asked = tmp_path / f"root{number}", tmp_path / f"asked{number}"
        (root / "dev").mkdir(parents=True)
        lines = dict(line.split(": ", 1) for line in text.splitlines())
        assert set(lines) == {"lxc.hook.pre-start", "lxc.hook.autodev"}
        known = {"LXC_NAME": number, "LXC_ROOTFS_MOUNT": str(root), "ASKED": str(asked)}
        for command in lines.values():  # anything but 0 would keep the container from starting
            known["PATH"] = f"{tmp_path}:/bin:/usr/bin"
            subprocess.run(("/bin/sh", "-c", command), check=True, env=known)  # noqa: S603
        assert machine.container(root / str(machine.NUMBER)[1:]) == int(number)
        modules, *more = asked.read_text().splitlines()
        assert set(modules.split()[2:]) == {*plan.MODULES, *plan.OPTIONAL_MODULES}
        outside = [p.wan.bridge for p in answers.places if p.host == host and p.wan.vlan is None][:1]
        assert more == [f"sysctl -qw net/ipv6/conf/{name}/disable_ipv6=1" for name in outside]


def test_the_name_of_a_card_is_never_a_command(tmp_path):
    line = plan.at_start(f"a$(touch {tmp_path}/ran)").decode().splitlines()[0].split(": ", 1)[1]
    subprocess.run(("/bin/sh", "-c", line), check=True, capture_output=True, env={"PATH": "/bin:/usr/bin"})  # noqa: S603
    assert list(tmp_path.iterdir()) == []


def test_what_a_host_does_is_there_before_the_first_start(every_setup):
    answers, facts = every_setup
    steps = plan.steps(answers, facts)
    for p in answers.places:
        mine, file = [s.command for s in steps if s.host == p.host], f"/etc/pve/lxc/{p.container}.conf"
        assert mine.index(("sh", "-c", f"cat >>{file}")) < mine.index(("pct", "start", str(p.container)))


def cards(command):
    return {
        c["name"]: c for c in (plan.card(command[i + 1]) for i, word in enumerate(command) if word.startswith("--net"))
    }


def test_a_router_starts_first_and_stops_last_on_its_host(every_setup):
    made = [c for c in commands(*every_setup) if c[:2] == ("pct", "create")]
    assert made and all(c[c.index("--startup") + 1] == "order=1" for c in made)


def test_proxmox_shows_which_router_a_container_is(every_setup):
    made = [c for c in commands(*every_setup) if c[:2] == ("pct", "create")]
    told = [c[c.index("--description") + 1] for c in made]
    assert len(set(told)) == len(made) and all(map(plan.our_notes, told))


def test_new_routers_start_disconnected(every_setup):
    made = [c for c in commands(*every_setup) if c[:2] == ("pct", "create")]
    assert len(made) == len(every_setup[0].places)
    for command in made:
        for name in ("wan", "inside"):
            assert cards(command)[name]["link_down"] == "1"


def test_no_command_connects_them(every_setup):
    for command in commands(*every_setup):
        if command[:2] == ("pct", "set"):
            assert "--net0" not in command and "--net1" not in command


def test_both_routers_show_the_modem_the_same_mac(every_setup):
    answers, facts = every_setup
    macs = {cards(c)["wan"]["hwaddr"] for c in commands(answers, facts) if c[:2] == ("pct", "create")}
    assert macs == {plan.internet_mac(answers.site).upper()}


def test_the_download_card_is_gone_before_the_router_runs(every_setup):
    answers, facts = every_setup
    for p in answers.places:
        mine = [c for c in commands(answers, facts, p.host) if str(p.container) in c]
        order = [mine.index(c) for c in mine if c[1] == "start" or "--delete" in c]
        kinds = [mine[i][1] for i in order]
        assert kinds == ["start", "set", "start"]
        gone = mine[order[1]]
        assert gone[gone.index("--delete") + 1] == plan.CARDS[plan.DOWNLOADS]
        # the rest of what a router needs from Proxmox goes with it
        assert gone[gone.index("--nameserver") + 1] == "127.0.0.1"
        assert gone[gone.index("--searchdomain") + 1] == settings.check(answers.site).domain


def guest_so_far(p, steps):
    """The container of this router as Proxmox would list it after these steps, or None."""
    cards = None
    for words in (s.command for s in steps if s.host == p.host and str(p.container) in s.command):
        if words[:2] == ("pct", "create"):
            cards = {k[2:]: v for k, v in zip(words, words[1:], strict=False) if re.fullmatch(r"--net\d", k)}
        elif "--delete" in words:
            del cards[words[words.index("--delete") + 1]]
    about = {"id": p.container, "kind": "container", "node": p.host, "name": f"routemox-{p.router}"}
    return cards and {**about, "tags": [plan.TAG], "cards": cards}


def test_a_router_that_was_cut_off_anywhere_is_recognized_until_only_a_start_is_missing(every_setup):
    answers, facts = every_setup
    for p in answers.places:
        mine = [s for s in plan.steps(answers, facts) if s.lane == p.router]
        states = []
        for cut in range(len(mine) + 1):
            guest = guest_so_far(p, mine[:cut])
            states.append(guest and [x.code for x in plan.unfinished([guest])])
            if states[-1] == []:
                left = [s.command[1] for s in mine[cut:]]
                assert left in (["start", "exec"], ["exec"], [])
        assert states[0] is None and states[1] == states[-4] == ["unfinished"] and states[-3:] == [[], [], []]


@pytest.mark.parametrize("command", ["install", "connect", "update", "back"])
def test_nothing_is_done_with_an_unfinished_router(monkeypatch, command):
    facts = installed()
    facts["one"]["guests"][0]["cards"]["net3"] = "name=setup,bridge=vmbr0,ip=dhcp"
    told = []
    monkeypatch.setattr(installer, "tell", told.append)
    monkeypatch.setattr(installer, "Hosts", lambda **_: FakeHosts(**facts))  # it can neither ask nor run anything
    try:
        assert installer.main([command]) == 1
    except SystemExit as stopped:
        assert stopped.code
    assert [p.code for p in told] == ["unfinished"]


def test_what_was_made_is_said_after_ctrl_c_too(monkeypatch):
    """How to remove it. Step 4 makes the container."""

    class Cut(FakeHosts):
        def run(self, step, log):
            self.left -= 1
            if not self.left:
                raise KeyboardInterrupt
            return True

    said, removal = [], plan.removal
    monkeypatch.setattr(plan, "removal", lambda *a: said.append(removal(*a)) or said[-1])
    for left in (1, 4, 5, 9):
        hosts = Cut()
        hosts.left = left
        questions = Questions(hosts, read=lambda _: "", say=lambda _: None)
        with pytest.raises(KeyboardInterrupt):
            installer.install(argparse.Namespace(answers=None, devices=None, dry_run=False, yes=True), hosts, questions)
    file = ("one", "rm -f /etc/sysctl.d/60-routemox-vmbr1.conf")
    whole = ("one", "pct destroy 100 --force")
    locked = ("one", "pct unlock 100; pct destroy 100 --force")  # Proxmox was making it, and leaves it locked
    assert said == [[file], [locked, file], [whole, file], [whole, file]]


def test_the_files_on_the_hosts_are_named_only_if_no_router_was_there_before(every_setup):
    answers, facts = every_setup
    made = {
        (s.host, s.command[-1].split(">")[1]) for s in plan.steps(answers, facts) if "/etc/sysctl.d" in s.command[-1]
    }
    assert set(plan.files_made(answers, facts)) == made
    assert bool(made) is (answers.setup != 4)  # there, the host has no card of its own on the modem's VLAN
    first = answers.places[0].host  # there, they belong to the router that was there before as well
    later = plan.files_made(replace(answers, existing=("a",)), facts)
    assert set(later) == {(host, file) for host, file in made if host != first}


def looks(letters, routers=2, links=None, connected=(), changes=None, active=None):
    """As `update.look`. letters: {container: which router it is}. links: {container: its key}. changes: {container: how
    many its history has}. active: the container that is"""

    def look(hosts, name, guest):
        there = routers if isinstance(routers, int) else routers[guest["id"]]
        about = {"link": links[guest["id"]], "connected": guest["id"] in connected} if links else {}
        about |= {"changes": changes[guest["id"]]} if changes else {}
        about |= {"status": {"role": "MASTER" if guest["id"] == active else "BACKUP"}} if active else {}
        return installer.update.Router(
            name, guest["id"], guest["name"], router=letters[guest["id"]], routers=there, **about
        )

    return look


def add_second(folder):
    """The step that makes router a one of a pair, and a Proxmox to run it on."""
    first, _ = answered("1")
    hosts = answering({"router": "a"}, first.site)
    hosts.facts["one"]["guests"].pop()
    answers = gather(argparse.Namespace(answers=None), hosts, Questions(hosts, read=lambda _: "", say=lambda _: None))
    link, settle, _ = plan.change(answers, answers.places[0])
    assert link.command[:3] == ("pct", "set", "100") and "--net2" in link.command  # does nothing to a single router
    return settle, Proxmox(folder, hosts.facts["one"]["guests"][0])


@pytest.mark.parametrize(
    "trouble, good, calls",
    [
        ({}, True, ["exec", "reboot", "status"]),
        ({"refuses": ""}, False, ["exec"]),  # the settings have changed meanwhile, for example
        ({"bad": "", "after": "stopped"}, True, ["exec", "reboot", "status", "start"]),
        ({"bad": ""}, False, ["exec", "reboot", "status"]),
    ],
)
def test_router_a_is_never_left_off_when_router_b_is_added(tmp_path, trouble, good, calls):
    settle, pct = add_second(tmp_path)
    for name, text in trouble.items():
        (tmp_path / name).write_text(text)
    assert (pct.run(settle.command, stdin=settle.stdin) == 0) is good
    assert [c.split()[0] for c in pct.calls] == calls
    assert pct.on
    assert settle.whole  # Ctrl+C waits for it


def test_a_router_b_that_belongs_to_router_a_is_not_named_for_removal():
    first, _ = answered("1")
    hosts = answering({"router": "a"}, first.site)
    hosts.facts["one"]["guests"].pop()
    answers = gather(argparse.Namespace(answers=None), hosts, Questions(hosts, read=lambda _: "", say=lambda _: None))
    steps = plan.steps(answers, hosts.facts)
    last = next(i for i, s in enumerate(steps) if s.whole)
    before, after = (plan.removal(answers, hosts.facts, steps[: i + 1], steps[:i]) for i in (last, last + 1))
    assert before == [("one", f"pct destroy {answers.places[1].container} --force")]
    assert after == []


@pytest.mark.parametrize(
    "letters, routers, codes",
    [
        ({100: "a", 101: "b"}, {100: 1, 101: 2}, ["half-pair"]),
        ({100: "a", 101: "b"}, {100: 2, 101: 2}, []),
        ({100: "a", 101: "a"}, {100: 1, 101: 2}, []),  # a single router, and router a of a pair
        ({100: None, 101: "b"}, {100: 1, 101: 2}, []),
        ({100: "a"}, {100: 1}, []),
    ],
)
def test_a_second_router_that_the_first_one_does_not_know_is_noticed(letters, routers, codes):
    guests = [{"id": number, "name": f"r{number}"} for number in letters]
    found = installer.update.half_pair([looks(letters, routers)(None, "one", g) for g in guests])
    assert [p.code for p in found] == codes
    assert all(p.where == "r101" for p in found)  # never router a


@pytest.mark.parametrize(
    "links, connected, changes, told",
    [
        ("xy", {101}, (0, 5), [("r100", "half-pair")]),  # router a is being made again
        ("xy", {100}, (5, 0), [("r101", "half-pair")]),
        ("xx", {101}, (0, 5), []),  # it was finished, and is not connected yet
        ("xy", {}, (0, 5), [("r100", "half-pair")]),  # the existing router is in use meanwhile
        ("xy", {100, 101}, (5, 0), [("r101", "half-pair")]),
        ("xy", {100, 101}, (5, 5), [("routers", "other-key")]),  # nobody can say which one is new
        ("xy", {}, (0, 0), [("routers", "other-key")]),
        ("xx", {}, (0, 0), []),  # a new installation
        (("", "y"), {101}, (0, 5), []),  # it did not say
    ],
)
def test_a_router_made_again_that_the_other_one_does_not_know_is_noticed(links, connected, changes, told):
    """Its settings are for a pair, like those of the one that was there before. Only the key tells."""
    numbers = (100, 101)
    links, changes = (dict(zip(numbers, each, strict=True)) for each in (links, changes))
    look = looks({100: "a", 101: "b"}, links=links, connected=connected, changes=changes)
    found = installer.update.half_pair([look(None, "one", {"id": n, "name": f"r{n}"}) for n in numbers])
    assert [(p.where, p.code) for p in found] == told and all(p.stops for p in found)


@pytest.mark.parametrize("command", ["install", "connect", "update", "back"])
def test_nothing_is_done_with_half_a_pair(monkeypatch, command):
    facts, told = installed(), []
    facts["one"]["guests"][1] |= {"tags": ["routemox"]}
    monkeypatch.setattr(installer, "tell", told.append)
    monkeypatch.setattr(installer, "Hosts", lambda **_: FakeHosts(**facts))
    monkeypatch.setattr(installer.update, "look", looks({100: "a", 101: "b"}, {100: 1, 101: 2}))
    try:
        assert installer.main([command]) == 1
    except SystemExit as stopped:
        assert stopped.code
    assert [p.code for p in told] == ["half-pair"]


@pytest.mark.parametrize("people", ["", "yes\n"])
def test_a_first_router_without_an_account_gets_one_when_the_second_is_added(monkeypatch, capsys, people):
    """The first installation may have been cut off before it."""
    first, _ = answered("1")
    hosts = answering({"router": "a"}, first.site)
    hosts.facts["one"]["guests"].pop()
    asked, look = [], hosts.output

    def output(host_name, command):
        asked.append(command)
        return (
            "a-b-c" if "account" in command else people if "accounts.json" in command[-1] else look(host_name, command)
        )

    hosts.output = output
    monkeypatch.setattr(installer, "carry_out", lambda *_, **__: True)
    questions = Questions(hosts, read=lambda _: "", say=lambda _: None)
    assert (
        installer.install(argparse.Namespace(answers=None, devices=None, dry_run=False, yes=True), hosts, questions)
        == 0
    )
    made = [c for c in asked if "account" in c]
    # neither router is active before it is connected
    assert [c[-3:] for c in made] == ([] if people else [("account", "admin", "--anyway")])
    assert ("a-b-c" in capsys.readouterr().out) is not people.startswith("yes")


@pytest.mark.parametrize("words", [(), ("--dry-run",)])
@pytest.mark.parametrize("command", installer.COMMANDS)
def test_whoever_changes_something_does_it_alone(monkeypatch, command, words):
    asked = []

    def hosts(alone=False):
        asked.append(alone)
        raise installer.Busy("one", "somebody") if alone else EOFError

    monkeypatch.setattr(installer, "Hosts", hosts)
    assert installer.main([command, *words]) == 1
    # going back to the existing router is possible all the same
    assert asked == ([False] if words or command == "devices" else [True, False] if command == "disconnect" else [True])


def test_an_unfinished_router_is_named_with_answers_from_a_file_too():
    answers, facts = answered("1")
    facts["one"]["guests"] = [guest_so_far(answers.places[0], plan.steps(answers, facts)[:5])]
    assert {code for _, code in found(answers, facts)} == {"unfinished"}
    facts["one"]["guests"] = [guest_so_far(answers.places[0], plan.steps(answers, facts))]
    assert {code for _, code in found(answers, facts)} == {"container-exists"}


def test_each_host_downloads_the_template_once():
    answers, facts = answered("2")
    assert sum(c[0] == "pveam" for c in commands(answers, facts)) == 1
    facts["one"]["templates"]["here"] = ["local:vztmpl/debian-13-standard_13.1-2_amd64.tar.zst"]
    assert not any(c[0] == "pveam" for c in commands(answers, facts))


def test_the_newest_template_is_used():
    here = [f"local:vztmpl/debian-13-standard_13.{v}_amd64.tar.zst" for v in ("6-1", "10-1", "1-2")]
    assert "_13.10-1_" in plan.template(host("one", templates={"here": here, "offered": [], "places": []}))


def without(answers, router, **changes):
    places = tuple(plan.Place(**{**p.__dict__, **changes}) if p.router == router else p for p in answers.places)
    return plan.Answers(answers.setup, places, answers.site, answers.existing)


@pytest.mark.parametrize(
    "changes, code",
    [
        ({"wan": Plug("vmbr9")}, "no-such-bridge"),
        ({"wan": Plug("vmbr1", 5)}, "bridge-without-vlans"),
        ({"wan": Plug("vmbr0")}, "not-separate"),
        ({"wan": Plug("vmbr0")}, "host-on-internet"),
        ({"sync": Plug("vmbr1")}, "not-separate"),
        ({"sync": Plug("vmbr0")}, "not-separate"),
        ({"sync": Plug("vmbr1", 3999)}, "not-separate"),
        ({"sync": Plug("vmbr0", 1)}, "vlan-is-untagged"),
        ({"wan": Plug("vmbr0", 1)}, "vlan-is-untagged"),
        ({"sync": None}, "no-link-between-routers"),
        ({"inside": Plug("vmbr0", 20)}, "must-carry-all-vlans"),
        ({"storage": "small"}, "storage-full"),
        ({"storage": "none"}, "no-such-storage"),
        ({"container": 101}, "repeated"),
        ({"host": "two"}, "wrong-number"),
    ],
)
def test_a_wrong_answer_stops_the_installation(changes, code):
    answers, facts = answered("2")
    facts["two"] = host("two")
    assert code in {c for _, c in found(without(answers, "a", **changes), facts)}


@pytest.mark.parametrize(
    "changes, code",
    [
        ({"root": False}, "not-root"),
        ({"proxmox": 8}, "proxmox-too-old"),
        ({"missing_modules": ["ifb"]}, "missing-modules"),
        ({"templates": {"here": [], "offered": [], "places": []}}, "no-template"),
        (
            {"guests": [{"id": 100, "kind": "vm", "node": "two", "name": "x", "tags": [], "cards": {}}]},
            "container-exists",
        ),
    ],
)
def test_an_unsuitable_host_stops_the_installation(changes, code):
    answers, facts = answered("1")
    facts["one"].update(changes)
    assert code in {c for _, c in found(answers, facts)}


def test_an_inside_network_may_not_use_the_link_vlan():
    answers, facts = answered("2")
    link = answers.places[0].sync.vlan
    answers.site["networks"]["guest"] = {"vlan": link, "third_octet": 9}
    assert ("networks.guest.vlan", "reserved") in found(answers, facts)


def test_a_host_with_an_address_of_the_routers_stops_the_installation():
    for address in ("192.168.1.1", "192.168.1.2", "192.168.1.3"):
        answers, facts = answered("1")
        facts["one"]["addresses"]["vmbr0"] = [address, "2001:db8::9"]
        assert ("networks.home", "host-has-router-address") in found(answers, facts)
        # also another host of the cluster, which the script never looks at
        facts["one"].update(addresses={}, cluster={"far": address})
        assert ("networks.home", "host-has-router-address") in found(answers, facts)


def test_other_addresses_in_use_are_only_pointed_out():
    guest = {"id": 7, "kind": "container", "node": "one", "name": "old", "tags": []}
    guest["cards"] = {"net0": "name=eth0,bridge=vmbr0,ip=192.168.1.1/24", "net1": "name=eth1,bridge=vmbr0,ip=dhcp"}
    answers, facts = answered("1", hosts=FakeHosts(one=host("one", [guest])))
    facts["one"]["addresses"]["vmbr0"] = ["192.168.1.50"]
    noted = {p.code for p in plan.problems(answers, facts) if not p.stops}
    assert {"guest-has-router-address", "host-in-range"} <= noted and found(answers, facts) == set()


# ---- the host itself stays off the internet


def ipv6_off(steps):
    """{(host, card)} for which IPv6 is turned off at boot, and now."""
    boot = {
        (s.host, line.split("/")[3])
        for s in steps
        for line in (s.stdin or b"")[:200].decode("latin1").split("\n")
        if line.endswith("/disable_ipv6 = 1")
    }
    now = {(s.host, s.command[1].rsplit("/", 1)[1]) for s in steps if s.command[0] == plan.SYSCTL}
    return boot, now


def test_the_host_gets_no_ipv6_on_the_internet_side(every_setup):
    answers, facts = every_setup
    # in setup 4 the bridge is the host's own, and the modem's VLAN does not reach the host
    expected = {(p.host, p.wan.bridge) for p in answers.places if p.wan.vlan is None}
    assert bool(expected) == (answers.setup != 4)
    assert ipv6_off(plan.steps(answers, facts)) == (expected, expected)


def test_a_card_of_the_host_for_the_modem_vlan_counts_as_the_internet_side():
    answers, facts = answered(*SETUPS[4])
    facts["two"]["vlan_cards"] = {"vmbr0.900": "modem"}
    steps = plan.steps(answers, facts)
    assert ipv6_off(steps) == ({("two", "modem")}, {("two", "modem")})
    assert {host for (host, _), text in at_starts(steps).items() if "/modem/disable_ipv6=1" in text} == {"two"}
    facts["two"]["addresses"]["modem"] = ["198.51.100.7"]
    assert ("router b", "host-on-internet") in found(answers, facts)


def test_an_address_that_made_itself_does_not_stop_the_installation():
    cards = [
        {
            "ifname": "vmbr1",
            "addr_info": [
                {"family": "inet6", "local": "2001:db8::1", "scope": "global", "dynamic": True},
                {"family": "inet6", "local": "2001:db8::2", "scope": "global", "protocol": "kernel_ra"},
                {"family": "inet6", "local": "fe80::1", "scope": "link"},
            ],
        }
    ]
    assert host_facts.addresses(cards) == {"vmbr1": []}
    # from DHCP: IPv4 stays on, so this one has to stop it
    cards[0]["addr_info"].append({"family": "inet", "local": "198.51.100.7", "scope": "global", "dynamic": True})
    cards[0]["addr_info"].append({"family": "inet6", "local": "2001:db8::3", "scope": "global"})
    assert host_facts.addresses(cards) == {"vmbr1": ["198.51.100.7", "2001:db8::3"]}


def test_vlan_cards_are_found_by_any_name():
    text = "VLAN Dev name    | VLAN ID\nName-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD\nmodem          | 900  | vmbr0"
    assert host_facts.vlan_cards(text) == {"vmbr0.900": "modem"}
    assert host_facts.vlan_cards("") == {}


# ---- a second host


def test_a_host_known_by_another_name_is_not_added_again(monkeypatch):
    seen = {(): "x", ("two",): "y", ("192.0.2.1",): "x"}

    def look(self, prefix):
        # both hosts have the same name, as separate hosts often do
        return host("pve", machine=seen[prefix], cluster={})

    monkeypatch.setattr(Hosts, "look", look)
    monkeypatch.setattr("routemox.installer.run.ssh", lambda address, node=None: (address,))
    hosts = Hosts()
    assert hosts.add("192.0.2.1") == "pve" and list(hosts.facts) == ["pve"]
    assert hosts.add("two") == "two" and list(hosts.facts) == ["pve", "two"]


def test_the_first_host_is_not_taken_as_the_second():
    answers, _ = answered("3", "one", "two")
    assert [p.host for p in answers.places] == ["one", "two"]


def test_connecting_names_the_hosts_outside_the_cluster():
    answers, facts = answered(*SETUPS[3])
    hosts = FakeHosts(**facts)
    assert "two" not in connect_command(answers, hosts)
    hosts.facts["one"]["cluster"] = {}
    command = connect_command(answers, hosts)
    assert command[command.index("--host") + 1] == "two" and "one" not in command


# ---- adding a second router


@pytest.mark.parametrize(
    "router, routers, code, stops",
    [
        ("a", 1, None, None),
        ("a", 2, "pair-already", False),
        ("a", None, "pair-already", False),  # empty in the file: the default, a pair
        ("b", 2, "pair-already", False),
        (None, 1, "not-running", True),
    ],
)
def test_when_a_router_may_get_another_one(router, routers, code, stops):
    problem = plan.before_second(router, router and {"routers": routers})
    assert (problem and problem.code, problem and problem.stops) == (code, stops)


def test_answers_from_a_file_may_name_a_host_by_its_address(tmp_path):
    class Known(FakeHosts):
        def add(self, name):
            return super().add({"192.0.2.2": "two"}.get(name, name))

    raw = names.answers(3, LAB)
    for place, name in zip(raw["places"], ("one", "192.0.2.2"), strict=True):
        place["host"] = name
    (tmp_path / "answers.json").write_text(json.dumps(raw))
    hosts = Known()
    answers = gather(argparse.Namespace(answers=tmp_path / "answers.json"), hosts, None)
    assert [p.host for p in answers.places] == ["one", "two"] == list(hosts.facts)


def answering(facts, site, trial="", version="13.1", **status):
    """A host with one router, which answers `update.look`."""
    said = [facts, version, "0a", trial, "", "", "0123abc 3", site, {"status": status}, "MASTER", {}]

    class Answering(FakeHosts):
        def output(self, host_name, command):
            if "deb.debian.org" in command[-1]:
                return super().output(host_name, command)
            return "\n".join(line if isinstance(line, str) else json.dumps(line) for line in said)

    return Answering(**installed())


@pytest.mark.parametrize(
    "state", [{"trial": "trial"}, {"unconfirmed": True}, {"held": True}, {"version": "99.1"}], ids=lambda s: [*s][0]
)
def test_router_a_must_be_ready_for_an_update_before_a_second_one_is_added(state):
    first, _ = answered("1")
    hosts = answering({"router": "a"}, first.site, **state)
    hosts.facts["one"]["guests"].pop()
    with pytest.raises(SystemExit):
        gather(argparse.Namespace(answers=None), hosts, Questions(hosts, read=lambda _: "", say=lambda _: None))


@pytest.mark.parametrize("changed", [False, True])
def test_settings_that_changed_meanwhile_are_not_overwritten(tmp_path, monkeypatch, changed):
    first, _ = answered("1")
    hosts = answering({"router": "a"}, first.site)
    hosts.facts["one"]["guests"].pop()
    answers = gather(argparse.Namespace(answers=None), hosts, Questions(hosts, read=lambda _: "", say=lambda _: None))
    (tmp_path / "said").write_text(json.dumps({**first.site, **({"domain": "new.example"} if changed else {})}) + "\n")
    command, copied = tmp_path / "routemox", tmp_path / "copied"
    command.write_text(f'#!/bin/sh\necho "$@" >>{tmp_path}/asked\n[ "$1" != settings ] || cat {tmp_path}/said\n')
    command.chmod(0o755)
    (tmp_path / "tar").write_text(f"#!/bin/sh\ncat >{copied}\n")
    (tmp_path / "tar").chmod(0o755)
    monkeypatch.setattr(plan, "COMMAND", str(command))
    (step,) = (s for s in plan.change(answers, answers.places[0]) if s.stdin)
    script = shlex.split(step.command[-1].split(" || exit; ")[0])  # what runs inside the container
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}
    done = subprocess.run(script[4:], input=step.stdin, env=env, capture_output=True, check=False)  # noqa: S603
    assert (done.returncode != 0, not copied.exists()) == (changed, changed)
    if not changed:
        assert copied.read_bytes() == step.stdin
    assert answers.changed  # from one router to two
    assert (tmp_path / "asked").read_text().splitlines() == [
        "settings",
        *([] if changed else ["setup --router a --chosen"]),
    ]


def test_a_routemox_on_a_second_host_outside_the_cluster_stops_an_installation(monkeypatch):
    there = installed()["one"]["guests"][0] | {"node": "two", "id": 205}
    hosts = FakeHosts(one=host("one", cluster={}), two=host("two", [there], cluster={}))
    monkeypatch.setattr(installer, "carry_out", lambda *_: pytest.fail("it began"))
    replies = iter(["3", "two"])
    questions = Questions(hosts, read=lambda _: next(replies, ""), say=lambda _: None)
    with pytest.raises(SystemExit):
        installer.install(argparse.Namespace(answers=None, devices=None, dry_run=False, yes=True), hosts, questions)


@pytest.mark.parametrize("connected, code, steps", [(True, 1, 0), (False, 0, 1)])
@pytest.mark.parametrize("trouble, told", [("quorum", "no-quorum"), ("host", "host-silent")])
def test_only_going_back_to_the_old_router_is_possible_with_a_host_off(
    monkeypatch, connected, code, steps, trouble, told
):
    facts, said, done = installed(link_down=connected), [], []
    hosts = FakeHosts(**facts)
    if trouble == "quorum":
        facts["one"]["quorum"] = False
    else:
        guest = facts["one"]["guests"][0]
        facts["one"]["guests"].append({**guest, "id": 102, "node": "gone"})

        def add(name):
            if name == "gone":
                raise subprocess.CalledProcessError(255, "ssh")
            return name

        hosts.add = add
    monkeypatch.setattr(installer, "tell", said.append)
    monkeypatch.setattr(installer, "carry_out", lambda steps, hosts: done.extend(steps) or True)
    args = argparse.Namespace(container=[], host=[], dry_run=False, yes=True)
    assert installer.switch(args, hosts, None, connected) == code
    assert [(p.code, p.stops) for p in said] == [(told, connected)]
    assert len(done) == steps


@pytest.mark.parametrize(
    "members, answer",
    [
        ({"nodename": "one"}, True),  # not in a cluster
        ({"cluster": {"nodes": 2, "quorate": 1}}, True),
        ({"cluster": {"nodes": 2, "quorate": 0}}, False),
        (None, True),
    ],
)
def test_a_cluster_without_a_majority_is_noticed(tmp_path, monkeypatch, members, answer):
    monkeypatch.setattr(host_facts, "PVE", tmp_path)
    if members is not None:
        (tmp_path / ".members").write_text(json.dumps(members))
    assert host_facts.quorum() is answer


def test_no_router_is_made_without_a_majority():
    answers, facts = answered("1")
    facts["one"]["quorum"] = False
    assert found(answers, facts) == {("one", "no-quorum")}


@pytest.mark.parametrize("vlan, codes", [(3999, {"link-in-use"}), (3998, set())])
def test_two_pairs_never_share_a_sync_link(vlan, codes):
    answers, facts = answered("2")
    at = answers.places[0].sync
    assert at.vlan == 3999
    other = installed()["one"]["guests"][0] | {"id": 300}
    other["cards"]["net2"] = f"name=sync,bridge={at.bridge},tag={vlan}"
    facts["one"]["guests"] = [other]
    assert {code for _, code in found(answers, facts)} == codes


@pytest.mark.parametrize(
    "router, routers, reply, adds",
    [("a", 1, "", True), ("a", 2, "", False), ("a", 2, "y", True), ("b", 2, "", False), ("b", 2, "y", True)],
)
def test_what_the_container_says_decides(router, routers, reply, adds):
    first, _ = answered("1")
    site = {**first.site, "routers": routers}

    hosts = answering({"router": router}, site)
    hosts.facts["one"]["guests"].pop()
    replies = iter([reply] if routers == 2 else [])
    questions = Questions(hosts, read=lambda _: next(replies, ""), say=lambda _: None)
    if adds:
        answers = gather(argparse.Namespace(answers=None), hosts, questions)
        assert answers.existing == (router,)
        assert [p.router for p in answers.places] == ["a", "b"]
    else:
        with pytest.raises(SystemExit):
            gather(argparse.Namespace(answers=None), hosts, questions)


def test_only_a_container_that_was_made_may_be_removed():
    answers, facts = answered("2")
    steps = plan.steps(answers, facts)
    creates = [s for s in steps if s.command[:2] == ("pct", "create")]
    assert plan.created(answers, []) == []
    assert plan.created(answers, [s for s in steps if s not in creates]) == []
    assert plan.created(answers, creates[1:]) == [answers.places[1]]


def test_the_old_router_is_pointed_out_but_does_not_stop_anything():
    old = {"id": 7, "kind": "vm", "node": "one", "name": "old", "tags": [], "cards": {"net0": "virtio=AA,bridge=vmbr1"}}
    answers, facts = answered("1", hosts=FakeHosts(one=host("one", [old])))
    noted = {p.code for p in plan.problems(answers, facts) if not p.stops}
    assert "also-on-internet" in noted and found(answers, facts) == set()


@pytest.mark.parametrize("network", ["10.1.1.0/22", "10.1.0.0/25", "10.0.0.0/8", "nonsense"])
def test_a_network_that_does_not_fit_is_asked_again(network):
    answers, _ = answered("1", network, "10.1.4.0/22")
    home = settings.check(answers.site).networks["home"]
    assert str(home.subnet) == "10.1.4.0/22"


@pytest.mark.parametrize(
    ("typed", "kept"),
    [
        ("", None),
        ("10.1.4.2, 10.1.4.3", None),
        ("10.1.4.4, 10.1.4.5", ["10.1.4.4", "10.1.4.5"]),
        ("10.1.4.4 and 10.1.4.5", ["10.1.4.4", "10.1.4.5"]),
    ],
)
def test_the_routers_get_the_chosen_addresses(typed, kept):
    answers, _ = answered("1", "10.1.4.0/22", "", "", typed)
    assert answers.site["networks"]["home"].get("router_addresses") == kept


@pytest.mark.parametrize(
    "typed", ["10.1.4.4", "10.1.4.1, 10.1.4.4", "10.1.4.4, 10.1.4.4", "10.1.4.4, 10.1.4.10", "a, b"]
)
def test_addresses_the_routers_cannot_have_are_asked_again(typed):
    answers, _ = answered("1", "10.1.4.0/22", "", "", typed, "10.1.4.6, 10.1.4.7")
    assert answers.site["networks"]["home"]["router_addresses"] == ["10.1.4.6", "10.1.4.7"]


def test_a_host_with_the_usual_address_of_a_router_only_matters_if_the_router_gets_it():
    here = host("one", way_out={"gateway": "10.1.4.1", "network": "10.1.4.0/24", "vlan": None})
    here["addresses"] = {"vmbr0": ["10.1.4.2"]}
    for typed, stops in (("", True), ("10.1.4.4, 10.1.4.5", False)):
        answers, facts = answered("1", "", "", "", typed, hosts=FakeHosts(one=here))
        assert (("networks.home", "host-has-router-address") in found(answers, facts)) == stops


def test_the_chosen_range_is_used():
    answers, _ = answered("1", "10.1.4.0/22", "", "upper")
    assert str(settings.check(answers.site).networks["home"].pool[0]) == "10.1.5.1"


@pytest.mark.parametrize(
    ("way_out", "suggested"),
    [
        (("192.168.0.1", "192.168.0.0/24"), "192.168.0.0/24"),
        (("10.1.4.1", "10.1.4.0/22"), "10.1.4.0/22"),
        (("192.168.0.1", "192.168.0.0/26"), "192.168.1.0/24"),  # smaller than Routemox allows
        (("10.0.0.1", "10.0.0.0/8"), "192.168.1.0/24"),
        (("10.255.4.1", "10.255.4.0/24"), "192.168.1.0/24"),  # too near the link between the routers
        (("192.0.2.1", None), "192.168.1.0/24"),
        (("203.0.113.1", "203.0.113.0/24"), "192.168.1.0/24"),
        (None, "192.168.1.0/24"),
    ],
)
def test_the_first_network_is_the_one_the_host_is_in(way_out, suggested):
    now = way_out and {**dict(zip(("gateway", "network"), way_out, strict=True)), "vlan": None}
    questions = Questions(FakeHosts(one=host("one", way_out=now)), read=lambda _: "", say=lambda _: None)
    assert str(questions.first_network("a")[0]) == suggested


def test_a_host_with_another_gateway_is_pointed_out():
    answers, facts = answered("3", "two")

    def noted():
        found = plan.problems(answers, facts)
        return {(p.where, p.code) for p in found if p.code.startswith("other-") and not p.stops}

    assert noted() == set()
    for gateway, network, vlan, codes in (
        ("192.168.1.254", "192.168.1.0/24", None, {"other-gateway"}),
        ("192.168.1.1", "192.168.1.0/24", 20, {"other-vlan"}),
        ("192.0.2.1", "192.0.2.0/24", None, {"other-network"}),  # as in the lab
        ("192.0.2.1", None, None, {"other-network"}),
    ):
        facts["two"]["way_out"] = {"gateway": gateway, "network": network, "vlan": vlan}
        assert noted() == {("two", code) for code in codes}
    facts["two"]["way_out"] = None
    assert noted() == set()


def test_a_host_in_a_vlan_keeps_the_internet_with_the_suggested_answers():
    now = {"gateway": "192.168.20.1", "network": "192.168.20.0/24", "vlan": 20}
    answers, facts = answered("1", hosts=FakeHosts(one=host("one", way_out=now)))
    assert answers.site["networks"]["home"]["vlan"] == answers.places[0].downloads.vlan == 20
    assert not any(p.code.startswith("other-") for p in plan.problems(answers, facts))


def test_how_a_host_reaches_the_internet():
    cards = [
        {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
        {"ifname": "vmbr0", "address": "02:00:00:00:00:09", "addr_info": [
            {"family": "inet6", "local": "fe80::1", "prefixlen": 64},
            {"family": "inet", "local": "192.168.0.9", "prefixlen": 24},
        ]},
    ]  # fmt: skip
    cards.append({"ifname": "vmbr0.20", "addr_info": [{"family": "inet", "local": "192.168.20.9", "prefixlen": 24}]})
    vlans = {"vmbr0.20": "vmbr0.20"}
    home = {"gateway": "192.168.0.1", "dev": "vmbr0"}
    tagged = {"gateway": "192.168.20.1", "dev": "vmbr0.20"}
    far = {"gateway": "203.0.113.1", "dev": "vmbr0"}
    found = {"gateway": "192.168.0.1", "network": "192.168.0.0/24", "vlan": None, "card": "vmbr0"}
    found |= {"mac": "02:00:00:00:00:09", "own": ["192.168.0.9"]}
    assert host_facts.way_out([home, tagged], cards, vlans) == found
    assert host_facts.way_out([{"dst": "default", "nexthops": [home, tagged]}], cards, vlans) == found
    assert host_facts.way_out([tagged], cards, vlans) == {
        "gateway": "192.168.20.1", "network": "192.168.20.0/24", "vlan": 20, "card": "vmbr0.20",
        "mac": None, "own": ["192.168.20.9"],
    }  # fmt: skip
    assert host_facts.way_out([far], cards, vlans) == {
        "gateway": "203.0.113.1", "network": None, "vlan": None, "card": "vmbr0",
        "mac": "02:00:00:00:00:09", "own": [],
    }  # fmt: skip
    assert host_facts.way_out([], cards, vlans) is None
    assert host_facts.way_out([{"dst": "default", "dev": "ppp0"}], cards, vlans) is None


def test_a_fixed_internet_address_is_asked_again_until_it_can_work():
    left = iter(["203.0.113.5", "203.0.113.7/29", "203.0.113.5/29", "203.0.113.5", "198.51.100.1", "203.0.113.1"])
    questions = Questions(FakeHosts(), read=lambda _: next(left), say=lambda _: None)
    assert questions.fixed_address(ipaddress.IPv4Network("192.168.1.0/24")) == {
        "address": "203.0.113.5/29",
        "gateway": "203.0.113.1",
    }
    assert next(left, None) is None


@pytest.mark.parametrize(
    ("inside", "address", "gateway"),
    [("10.1.5.0/24", "192.168.178.20/24", "192.168.178.1"), ("192.168.1.0/24", "10.1.7.5/24", "10.1.7.1")],
)
def test_a_fixed_address_is_compared_with_the_networks_someone_chose(inside, address, gateway):
    """Behind another router, the address is a private one."""
    network = ipaddress.IPv4Network(inside)
    clash = f"{network[7]}/24"
    left = iter([clash, address, gateway])
    questions = Questions(FakeHosts(), read=lambda _: next(left), say=lambda _: None)
    assert questions.fixed_address(network) == {"address": address, "gateway": gateway}


def test_most_connections_have_no_fixed_address():
    answers, _ = answered("1")
    assert settings.check(answers.site).wan.address is None
    assert set(answers.site["connections"]["main"]) == {"mac"}


def one_there(letter):
    """(a host with one router in container 100, that container, its settings). Router b had a router a before."""
    first, facts = answered("1" if letter == "a" else "2")
    create = [c for c in commands(first, facts) if c[:2] == ("pct", "create")][-1]
    given = {k[2:]: create[create.index(k) + 1] for k in ("--net0", "--net1", "--net2") if k in create}
    guest = {
        "id": 100,
        "kind": "container",
        "node": "one",
        "name": f"routemox-{letter}",
        "tags": ["routemox"],
        "cards": given,
    }
    return FakeHosts(one=host("one", [guest])), guest, {**first.site, "domain": "example.net"}


@pytest.mark.parametrize("there, new", [("a", "b"), ("b", "a")])
def test_the_other_router_gets_the_settings_of_the_one_that_is_there(there, new):
    hosts, guest, site = one_there(there)
    answers = Questions(hosts, read=lambda _: "", say=lambda _: None).second("one", guest, site, there)
    assert found(answers, hosts.facts) == set()
    assert [p.router for p in answers.places] == ["a", "b"] and answers.existing == (there,)
    changed = {k for k in answers.site if answers.site[k] != site.get(k)}
    assert changed == ({"routers", "reserved_vlans"} if there == "a" else set())
    place = next(p for p in answers.places if p.router == new)
    made = [c for c in commands(answers, hosts.facts) if c[:2] == ("pct", "create")]
    assert [(c[2], c[c.index("--hostname") + 1]) for c in made] == [(str(place.container), f"routemox-{new}")]
    # the new router downloads through the other one, which restarts only after the new one is finished
    steps = plan.steps(answers, hosts.facts)
    assert {s.lane for s in steps} == {"", new}
    last_new = max(i for i, s in enumerate(steps) if s.lane == new)
    (settle,) = (i for i, s in enumerate(steps) if s.whole)
    assert settle > last_new and "pct reboot 100" in steps[settle].command[-1]
    # the one that is there: its connections to the modem and the inside networks are left alone
    touched = [c for c in commands(answers, hosts.facts) if c[:3] == ("pct", "set", "100")]
    assert touched and all("--net0" not in c and "--net1" not in c for c in touched)


def again(monkeypatch, *replies, site=None, **status):
    """Router b is there and says that it is one of a pair. The other one is made again with these replies."""
    hosts, guest, given = one_there("b")
    said = {**given, **(site or {})}
    router = installer.update.Router(
        "one", 100, "routemox-b", router="b", routers=2, site=said, status=status, seen="s"
    )
    monkeypatch.setattr(installer.update, "look", lambda *_: router)
    left = iter(["y", *replies])
    questions = Questions(hosts, read=lambda _: next(left, ""), say=lambda _: None)
    return gather(argparse.Namespace(answers=None), hosts, questions), hosts


def test_settings_that_are_only_carried_over_never_count_as_chosen(monkeypatch):
    """This router may be behind: then the ones that it has are older than the newest in its history."""
    answers, hosts = again(monkeypatch, behind=True)
    assert not answers.changed
    (settle,) = (s for s in plan.steps(answers, hosts.facts) if s.whole)
    assert "--chosen" not in settle.command[-1]


def test_a_router_that_is_behind_gives_nobody_changed_settings(monkeypatch):
    with pytest.raises(SystemExit):
        again(monkeypatch, "2", "", "3500", behind=True)
    answers, hosts = again(monkeypatch, "2", "", "3500")  # another VLAN for the link, which is reserved then
    assert answers.changed and 3500 in answers.site["reserved_vlans"]
    (settle,) = (s for s in plan.steps(answers, hosts.facts) if s.whole)
    assert "--chosen" in settle.command[-1]


@pytest.mark.parametrize("there", "ab")
def test_the_router_in_use_does_not_hear_the_new_one_before_devices_can(there):
    """Kea on router b stops answering devices once it hears router a's."""
    hosts, guest, site = one_there(there)
    answers = Questions(hosts, read=lambda _: "", say=lambda _: None).second("one", guest, site, there)
    steps = plan.steps(answers, hosts.facts)
    (create,) = (s.command for s in steps if s.command[:2] == ("pct", "create"))
    given = cards(create)
    assert {name: parts.get("link_down") for name, parts in given.items()} == {
        "wan": "1", "inside": "1", "sync": "1", "setup": None
    }  # fmt: skip
    assert not any("ping" in " ".join(s.command) for s in steps)  # it could not answer yet
    # until it is connected
    facts = hosts.facts
    number = int(create[2])
    made = {k[2:]: create[create.index(k) + 1] for k in ("--net0", "--net1", "--net2")}
    facts["one"]["guests"].append({**guest, "id": number, "cards": made})
    changed = [s.command[-1] for s in plan.switch(facts, True, [number]) if "pct set" in s.command[-1]]
    assert len(changed) == 1 and "--net2" in changed[0] and "link_down" not in changed[0]


def test_both_ends_of_the_sync_link_are_suggested_alike_and_a_difference_is_pointed_out():
    answers, facts = answered("3", "two", *[""] * 11, "3500")
    a, b = (p.sync for p in answers.places)
    assert a == b == Plug("vmbr0", 3500)
    other = without(answers, "b", sync=Plug("vmbr0", 3501))
    assert [(p.where, p.stops) for p in plan.problems(other, facts) if p.code == "other-link"] == [("router b", False)]
    assert not [p for p in plan.problems(answers, facts) if p.code == "other-link"]


def test_both_routers_get_the_modem_on_the_same_vlan():
    """With `-` as the suggestion for router b, it would have no internet access after a failover."""
    hosts = FakeHosts()
    hosts.facts["one"]["bridges"]["vmbr1"]["vlan_aware"] = True
    answers = Typed(hosts, wan=["vmbr1", "35"]).new()
    assert [p.wan for p in answers.places] == [Plug("vmbr1", 35)] * 2
    assert found(answers, hosts.facts) == set()
    other = without(answers, "b", wan=Plug("vmbr1"))
    assert ("router b", "other-modem") in found(other, hosts.facts)


def test_on_another_host_the_modem_may_have_no_vlan():
    answers, facts = answered("3", "two")
    other = without(answers, "b", wan=Plug("vmbr1", 35))
    facts["two"]["bridges"]["vmbr1"]["vlan_aware"] = True
    assert [(p.where, p.stops) for p in plan.problems(other, facts) if p.code == "other-modem"] == [("router b", False)]


def test_a_router_made_again_is_suggested_the_sync_link_of_the_one_that_is_there():
    hosts, guest, site = one_there("b")
    guest["cards"]["net2"] = "name=sync,bridge=vmbr0,tag=3500"
    answers = Questions(hosts, read=lambda _: "", say=lambda _: None).second("one", guest, site, "b")
    assert {p.sync for p in answers.places} == {Plug("vmbr0", 3500)}
    guest["cards"]["net2"] = "name=sync,bridge=vmbr1"  # a bridge of its own, without a VLAN
    answers = Questions(hosts, read=lambda _: "", say=lambda _: None).second("one", guest, site, "b")
    assert {p.sync for p in answers.places} == {Plug("vmbr1")}


def test_on_one_host_the_second_router_is_suggested_the_same_connections():
    answers, _ = answered("2", *[""] * 5, "vmbr0", "vmbr0", "vmbr0", "", "vmbr0", "3000")
    a, b = answers.places
    assert (b.wan.bridge, b.inside.bridge, b.sync.bridge) == (a.wan.bridge, a.inside.bridge, a.sync.bridge)


# ---- connecting


def installed(link_down=True):
    state = ",link_down=1" if link_down else ""
    cards = {
        "net0": f"name=wan,bridge=vmbr1,hwaddr=02:00:00:00:00:01{state}",
        "net1": f"name=inside,bridge=vmbr0{state}",
    }
    ours = {"id": 100, "kind": "container", "node": "one", "name": "routemox-a", "tags": ["routemox"], "cards": cards}
    other = {**ours, "id": 101, "tags": [], "name": "other"}
    return {"one": host("one", [ours, other])}


def test_only_a_first_connection_is_about_the_old_router():
    assert not plan.in_use_already(installed())
    assert plan.in_use_already(installed(link_down=False))


def test_a_pair_with_one_router_out_of_sight_is_pointed_out():
    facts = installed()
    assert plan.one_missing(facts) == []
    facts["one"]["guests"][0]["cards"]["net2"] = "name=sync,bridge=vmbr0,tag=3999"
    assert [p.code for p in plan.one_missing(facts)] == ["other-not-found"]
    assert plan.one_missing(facts, [100]) == []


class Proxmox:
    """A stand-in for `pct` with one container: whether it is on, and its cards. `cut` ends the step with force instead
    of its Nth call, as a power failure would."""

    def __init__(self, folder, guest):
        self.folder, self.guest = folder, copy.deepcopy(guest)
        (folder / "pct").write_text(
            f"""#!/bin/sh
n=$(($(cat {folder}/count) + 1)); echo $n >{folder}/count
if [ $n = "$(cat {folder}/cut)" ]; then kill -9 $PPID; exit 1; fi
echo $(printf '%s ' "$@" | tr '\\n' ' ') >>{folder}/calls
case $1 in
shutdown) echo stopped >{folder}/state;;
set) [ ! -e {folder}/bad ];;
start) echo running >{folder}/state;;
reboot) echo $(cat {folder}/after) >{folder}/state; [ ! -e {folder}/bad ];;
status) echo "status: $(cat {folder}/state)";;
exec) cat >/dev/null; [ ! -e {folder}/refuses ];;
esac
"""
        )
        (folder / "pct").chmod(0o755)
        for name, text in (("state", "running"), ("after", "running"), ("cut", "")):
            (folder / name).write_text(text)

    def run(self, command, cut=0, stdin=b""):
        (self.folder / "count").write_text("0")
        (self.folder / "cut").write_text(str(cut))
        (self.folder / "calls").write_text("")
        env = {**os.environ, "PATH": f"{self.folder}:{os.environ['PATH']}"}
        code = subprocess.run(command, input=stdin, env=env, capture_output=True, check=False).returncode  # noqa: S603
        self.calls = (self.folder / "calls").read_text().splitlines()
        for words in (c.split() for c in self.calls):
            if words[0] == "set":
                self.guest["cards"] |= {k[2:]: v for k, v in zip(words[2::2], words[3::2], strict=True)}
        return code

    @property
    def on(self):
        return (self.folder / "state").read_text().strip() == "running"


def test_connecting_touches_only_our_routers_and_then_restarts_them(tmp_path):
    (step,) = (s for s in plan.switch(installed(), connected=True) if "pct" in s.command[-1])
    pct = Proxmox(tmp_path, installed()["one"]["guests"][0])
    assert pct.run(step.command) == 0
    assert [c.split()[:2] for c in pct.calls] == [["shutdown", "100"], ["set", "100"], ["start", "100"]]
    assert pct.guest["cards"]["net0"] == "name=wan,bridge=vmbr1,hwaddr=02:00:00:00:00:01"
    assert not any("link_down" in card for card in pct.guest["cards"].values())


def test_a_router_that_cannot_be_connected_is_started_all_the_same(tmp_path):
    (step,) = (s for s in plan.switch(installed(), connected=True) if "pct" in s.command[-1])
    pct = Proxmox(tmp_path, installed()["one"]["guests"][0])
    (tmp_path / "bad").touch()
    assert pct.run(step.command) != 0
    assert pct.on


@pytest.mark.parametrize("cut", [1, 2, 3])
def test_a_power_failure_while_connecting_leaves_nothing_out(tmp_path, cut):
    """Either there is something left to do the next time, or only the start is missing."""
    facts = installed()
    (step,) = (s for s in plan.switch(facts, connected=True) if "pct" in s.command[-1])
    pct = Proxmox(tmp_path, facts["one"]["guests"][0])
    pct.run(step.command, cut)
    facts["one"]["guests"][0] = pct.guest
    assert bool(plan.switch(facts, connected=True)) is (cut < 3)
    assert pct.on is (cut == 1)
    assert step.whole  # and Ctrl+C waits for it


def test_connecting_turns_off_ipv6_for_the_host_first():
    steps = plan.switch(installed(), connected=True)
    assert ipv6_off(steps) == ({("one", "vmbr1")}, {("one", "vmbr1")})
    assert [s.whole for s in steps] == [False, False, True]
    assert ipv6_off(plan.switch(installed(link_down=False), connected=False)) == (set(), set())


def test_a_container_that_only_has_our_tag_is_left_alone():
    facts = installed()
    ours, other = facts["one"]["guests"]
    other.update(tags=["routemox"], cards={"net0": "name=eth0,bridge=vmbr0"})
    assert [g["id"] for _, g in plan.routers(facts)] == [ours["id"]]
    assert [g["id"] for g in existing(facts["one"])] == [ours["id"]]


def codes(facts, letters, only=()):
    problems = plan.before_connecting(facts, letters, only)
    return {p.code for p in problems if p.stops}, {p.code for p in problems if not p.stops}


def test_a_copy_of_a_router_is_not_connected_too():
    facts = installed()
    facts["one"]["guests"][1]["tags"] = ["routemox"]
    assert codes(facts, {100: "a", 101: "b"}) == (set(), set())
    assert codes(facts, {100: "a", 101: "a"}) == ({"same-router"}, set())
    assert codes(facts, {100: "a", 101: None}) == ({"not-running"}, set())
    assert codes(facts, {100: "a"}, [100]) == (set(), set())


def test_connecting_checks_the_host_and_the_other_router_again():
    facts = installed()
    assert codes(facts, {100: "a"}) == (set(), set())
    facts["one"]["addresses"]["vmbr1"] = ["198.51.100.7"]
    facts["one"]["guests"][0]["cards"]["net2"] = "name=sync,bridge=vmbr0,tag=3999"
    assert codes(facts, {100: "a"}) == ({"host-on-internet"}, {"other-not-found"})


def test_connecting_twice_does_nothing():
    assert plan.switch(installed(link_down=False), connected=True) == []


def test_disconnecting():
    (step,) = plan.switch(installed(link_down=False), connected=False)
    assert all(plan.card(step.command[i])["link_down"] == "1" for i in (4, 6))


def test_a_damaged_copy_of_routemox_stops_before_anything_else(monkeypatch):
    def damaged():
        raise ValueError

    monkeypatch.setattr(installer.update, "here", damaged)
    monkeypatch.setattr(installer, "Hosts", lambda **_: pytest.fail("it looked at the host"))
    assert installer.main(["update"]) == 1


def test_a_card_that_proxmox_filters_is_pointed_out_and_stops_nothing():
    facts = installed()
    assert plan.filtered(facts) == []
    for guest in facts["one"]["guests"]:
        guest["cards"] = {name: f"{text},firewall=1" for name, text in guest["cards"].items()}
    (told,) = plan.filtered(facts)  # not about other guests
    assert (told.where, told.detail, told.stops) == ("routemox-a", "wan, inside", False)
    assert plan.filtered(facts, [101]) == []
    off = {"net0": "name=wan,bridge=vmbr1,firewall=0"}
    facts["one"]["guests"][0]["cards"] |= {**off, "net1": "name=inside,bridge=vmbr0"}
    assert plan.filtered(facts) == []


@pytest.mark.parametrize("command", ["connect", "update", "back"])
def test_connect_update_and_back_say_it(monkeypatch, command):
    facts = installed(link_down=False)
    facts["one"]["guests"][0]["cards"]["net1"] += ",firewall=1"
    told = []
    monkeypatch.setattr(installer, "Hosts", lambda **_: FakeHosts(**facts))
    monkeypatch.setattr(installer.update, "look", looks({100: "a"}))
    monkeypatch.setattr(installer, "tell", told.append)
    installer.main([command, "--dry-run"])
    assert "proxmox-firewall" in {p.code for p in told}


@pytest.mark.parametrize("command", ["connect", "disconnect"])
def test_a_damaged_copy_can_still_go_back_to_the_old_router(monkeypatch, command):
    def damaged():
        raise ValueError

    monkeypatch.setattr(installer.update, "here", damaged)
    monkeypatch.setattr(installer, "Hosts", lambda **_: FakeHosts(one=host("one", [])))
    assert installer.main([command]) == 0


@pytest.mark.parametrize(
    ("command", "link_down", "asked"), [("connect", True, 1), ("connect", False, 0), ("disconnect", False, 0)]
)
def test_the_old_router_is_asked_about_only_when_none_of_ours_works_yet(monkeypatch, command, link_down, asked):
    """Here router b was just added: it is not connected, and router a is as `link_down` says."""
    facts = installed(link_down)
    down = {k: v if "link_down" in v else f"{v},link_down=1" for k, v in facts["one"]["guests"][0]["cards"].items()}
    facts["one"]["guests"][1] |= {"tags": ["routemox"], "cards": down}
    hosts, questions = FakeHosts(**facts), []
    monkeypatch.setattr(installer.update, "look", looks({100: "a", 101: "b"}))
    monkeypatch.setattr(installer, "carry_out", lambda steps, hosts: True)

    class Asking:
        def yes(self, question):
            questions.append(question)
            return True

    args = argparse.Namespace(container=[], host=[], dry_run=False, yes=False)
    assert installer.switch(args, hosts, Asking(), command == "connect") == 0
    assert len(questions) == asked


def pair_of(link_down_a, link_down_b):
    """Both routers on one host, with a sync link"""
    facts = installed(link_down_a)
    first, second = facts["one"]["guests"]
    first["cards"]["net2"] = f"name=sync,bridge=vmbr0,tag=3999{',link_down=1' if link_down_a else ''}"
    ended = installed(link_down_b)["one"]["guests"][0]["cards"]
    ended["net2"] = f"name=sync,bridge=vmbr0,tag=3999{',link_down=1' if link_down_b else ''}"
    second |= {"tags": ["routemox"], "cards": ended}
    return facts


@pytest.mark.parametrize("fails", [None, 100, 101])
def test_a_router_that_cannot_be_disconnected_does_not_keep_the_other_one_connected(monkeypatch, fails):
    tried = []

    def one(steps, hosts):
        tried.extend(steps)
        return not any(str(fails) in s.command for s in steps)

    monkeypatch.setattr(installer, "carry_out", one)
    args = argparse.Namespace(container=[], host=[], dry_run=False, yes=False)
    assert installer.switch(args, FakeHosts(**pair_of(False, False)), None, False) == (0 if fails is None else 1)
    assert [s.command[2] for s in tried] == ["100", "101"]
    assert all(s.command[s.command.index("--net2") + 1].endswith("link_down=1") for s in tried)


@pytest.mark.parametrize("active, waits", [(100, True), (None, False)])
@pytest.mark.parametrize("good", [True, False])
def test_connecting_a_second_router_waits_until_it_could_take_over(monkeypatch, active, waits, good):
    done = []

    def carry(steps, hosts, then=""):
        done.extend(steps)
        return good or "standby" not in steps[-1].command

    facts = pair_of(active is None, True)
    look = looks(
        {100: "a", 101: "b"}, links={100: "x", 101: "x"}, connected={active}, changes={100: 3, 101: 0}, active=active
    )
    site = answered("2")[0].site
    monkeypatch.setattr(installer.update, "look", lambda *a: replace(look(*a), site=site))
    monkeypatch.setattr(installer, "carry_out", carry)
    args = argparse.Namespace(container=[], host=[], dry_run=False, yes=True)
    assert installer.switch(args, FakeHosts(**facts), None, True) == (0 if good or not waits else 1)
    asked = [s for s in done if "standby" in s.command]
    assert [s.command[2] for s in asked] == (["100"] if waits else [])  # the one that works says so


def test_disconnecting_points_out_a_router_that_was_not_found(monkeypatch):
    facts, told = installed(link_down=False), []
    facts["one"]["guests"][0]["cards"]["net2"] = "name=sync,bridge=vmbr0,tag=3999"
    monkeypatch.setattr(installer, "tell", told.append)
    monkeypatch.setattr(installer, "carry_out", lambda steps, hosts: True)
    args = argparse.Namespace(container=[], host=[], dry_run=False, yes=False)
    assert installer.switch(args, FakeHosts(**facts), None, False) == 0
    assert [p.code for p in told] == ["other-stays"]


# ---- what is copied in


def test_the_container_gets_the_program_and_private_settings():
    answers, _ = answered("1")
    told = replace(answers, site={**answers.site, "dns": {"upstream": ["cloudflare"]}})  # the default
    with tarfile.open(fileobj=io.BytesIO(plan.bundle(told))) as tar:
        members = {m.name: m for m in tar}
        text = tar.extractfile("etc/routemox/site.yaml").read().decode()
    assert members["etc/routemox/site.yaml"].mode == 0o600
    new = plan.folder().lstrip("/")
    assert {f"{new}/routemox/setup.py", f"{new}/VERSION", "usr/local/sbin/routemox"} <= set(members)
    assert members["opt/routemox"].issym() and members["opt/routemox"].linkname == plan.folder()
    assert not any("__pycache__" in name for name in members)
    assert settings.load(text) == settings.check(answers.site)
    assert "dns" not in settings.read(text)


def test_written_settings_read_back_the_same():
    awkward = copy.deepcopy(SITE)
    awkward["dns"]["names"] = [{"name": "yes", "address": "10.10.10.60"}, {"name": "no", "address": "10.10.10.61"}]
    assert yaml.safe_load(settings.write(awkward)) == awkward
    assert settings.read(settings.write(awkward)) == awkward


@pytest.mark.parametrize("setup", plan.SETUPS)
def test_the_lab_is_valid_and_does_not_start_with_the_host(setup):
    answers = plan.from_json(json.dumps(names.answers(setup, LAB)))
    bridges = {
        b: {"vlan_aware": True, "ports": {}, "addresses": []}
        for b in (names.WAN, names.INSIDE, names.SYNC, LAB["bridge"])
    }
    storages = {LAB["storage"]: {"active": True, "free_gb": GB_FREE}}
    facts = {h: host(h, bridges=bridges, storages=storages, addresses={}) for h in (LAB["host"], LAB["other"])}
    assert found(answers, facts) == set()
    made = [c for c in commands(answers, facts) if c[:2] == ("pct", "create")]
    assert [c[c.index("--onboot") + 1] for c in made] == ["0"] * len(answers.places)


class Recorder:
    def __init__(self, fails=()):
        self.done, self.fails = [], fails

    def run(self, step, log):
        self.done.append(step.title)
        return step.title not in self.fails


def lane_steps():
    return [
        plan.Step("one", title, (), lane=lane) for title, lane in (("a1", "a"), ("a2", "a"), ("b1", "b"), ("end", ""))
    ]


def test_steps_of_one_router_stay_in_order_and_the_last_check_waits_for_both():
    hosts, done = Recorder(), []
    assert carry_out(lane_steps(), hosts, done)
    assert len(done) == 4
    assert hosts.done.index("a1") < hosts.done.index("a2")
    assert hosts.done[-1] == "end" and len(hosts.done) == 4


def test_nothing_follows_a_failure():
    hosts, done = Recorder(fails={"a1"}), []
    assert not carry_out(lane_steps(), hosts, done)
    assert "a1" not in {s.title for s in done}
    assert "a2" not in hosts.done and "end" not in hosts.done


def test_an_interrupt_that_arrives_as_another_error_stops_the_steps_too(monkeypatch):
    """Python can turn Ctrl+C into a RuntimeError about a lock while it starts the thread of the next lane."""
    began, go_on, told = threading.Event(), threading.Event(), []

    class Slow(Recorder):
        def run(self, step, log):
            began.set()
            go_on.wait(10)
            return super().run(step, log)

        def stop(self):
            told.append(True)
            go_on.set()
            return []

    class Pool(ThreadPoolExecutor):
        def submit(self, *args):
            if began.is_set():
                raise RuntimeError
            first = super().submit(*args)
            assert began.wait(10)
            return first

    monkeypatch.setattr(installer, "ThreadPoolExecutor", Pool)
    hosts = Slow()
    with pytest.raises(RuntimeError):
        carry_out(lane_steps(), hosts)
    assert told and hosts.done == ["a1"]


def test_a_container_cannot_control_the_terminal():
    bad = "a\x1b]0;x\x07b\r\x9bc\u202ed"
    clean = installer.printable(bad)
    assert len(clean) == len(bad)
    assert clean.isprintable()
    assert installer.printable("Zürich – 3 °C") == "Zürich – 3 °C"


@pytest.mark.parametrize(
    "said, code, stops",
    [
        ("named\nyes\n", None, None),
        ("no-dns\n", "no-dns", True),
        ("", "no-dns", True),  # a DNS server that is not there: the limit ended it
        ("named\nno-debian\n", "no-debian", False),
        ("named\n", "no-debian", False),  # the name was found, so its DNS server works
    ],
)
def test_a_host_that_cannot_reach_debian_is_noticed(said, code, stops):
    hosts = FakeHosts()
    hosts.output = lambda name, command: said
    told = [(p.where, p.code, p.stops) for p in installer.online(hosts, ["one"])]
    assert told == ([("one", code, stops)] if code else [])


@pytest.mark.parametrize("blind, asked", [("one", 0), ("two", 1)])
def test_it_is_noticed_before_the_questions_and_on_the_second_host_before_anything_is_made(monkeypatch, blind, asked):
    questions, answers = [], answered("3", "two")[0]
    monkeypatch.setattr(installer, "online", lambda _, names: [plan.Problem(blind, "no-dns")] if blind in names else [])
    monkeypatch.setattr(installer, "gather", lambda *_: questions.append(1) or answers)
    monkeypatch.setattr(installer, "in_the_way", lambda *_: [])
    monkeypatch.setattr(installer, "carry_out", lambda *_, **__: pytest.fail("something was made"))
    args = argparse.Namespace(devices=None, answers=None, dry_run=False, yes=True)
    hosts = FakeHosts()
    hosts.add("two")
    assert installer.install(args, hosts, None) == 1
    assert len(questions) == asked


def test_what_asks_for_debian_runs_and_says_one_word():
    for name, said in (("there-is-none.invalid", "no-dns\n"), ("localhost", "named\nno-debian\n")):
        code = host_facts.ONLINE.replace("deb.debian.org", name).replace("80", "1")
        done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)  # noqa: S603
        assert done.stdout == said


@pytest.mark.parametrize("free, code", [(["nic1"], "make-wan-bridge"), ([], "no-port-for-wan")])
def test_a_host_with_one_bridge_is_told_what_to_do_next(free, code):
    one = {"vmbr0": {"vlan_aware": False, "ports": {"nic0": True}, "addresses": ["192.0.2.9"]}}
    answers, facts = answered("1", hosts=FakeHosts(one=host("one", bridges=one, free_cards=free)))
    told = {p.code: p for p in plan.problems(answers, facts)}
    assert told["not-separate"].stops and not told[code].stops
    assert told[code].detail == ", ".join(free)


def test_with_a_bridge_for_the_wan_nobody_is_told_to_make_one(every_setup):
    assert not {"make-wan-bridge", "no-port-for-wan"} & {p.code for p in plan.problems(*every_setup)}


def test_a_bridge_for_the_wan_that_is_there_is_named():
    answers, facts = answered("1", *[""] * 6, "vmbr0", "-")
    wrong = [replace(p, wan=p.inside) for p in answers.places]
    told = {p.code: p.detail for p in plan.problems(replace(answers, places=tuple(wrong)), facts)}
    assert told["other-wan-bridge"] == "vmbr1" and "no-port-for-wan" not in told


@pytest.mark.parametrize("free, named", [(["nic1"], "nic1"), ([], "vmbr2")])
def test_a_bridge_without_a_port_is_named_for_the_wan_only_if_no_port_is_free(free, named):
    """It may be for the sync link, or for a network card that only the router sees."""
    bridges = {
        "vmbr0": {"vlan_aware": False, "ports": {"nic0": True}, "addresses": ["192.0.2.9"]},
        "vmbr2": {"vlan_aware": False, "ports": {}, "addresses": []},
    }
    answers, facts = answered("1", hosts=FakeHosts(one=host("one", bridges=bridges, free_cards=free)))
    wrong = tuple(replace(p, wan=p.inside) for p in answers.places)
    told = [p.detail for p in plan.problems(replace(answers, places=wrong), facts) if "wan" in p.code and not p.stops]
    assert told == [named]


def test_which_network_ports_are_free(tmp_path):
    for name, parts in {
        "nic0": ("device", "master"),
        "nic1": ("device",),
        "nic2": ("device",),
        "nic3": ("device", "upper_nic3.30"),
        "wlan0": ("device", "wireless"),
        "wlan1": ("device", "phy80211"),
        "vmbr0": (),
    }.items():
        for part in ("", *parts):
            (tmp_path / name / part).mkdir(exist_ok=True)
    assert host_facts.free_cards({"nic2": ["192.0.2.5"]}, tmp_path) == ["nic1"]


def test_an_address_that_only_a_later_router_needs_is_pointed_out():
    said, hosts = [], FakeHosts()
    has = lambda way_out, addresses: {a: "00:00:5e:00:53:03" for a in addresses if a == "192.168.1.3"}  # noqa: E731
    replies = iter(("1",))
    questions = Questions(hosts, read=lambda _: next(replies, ""), say=said.append, who_has=has)
    assert questions.new().setup == 1  # it goes on
    assert any("192.168.1.3" in text and "00:00:5e:00:53:03" in text for text in said)


SPARE = {"vlan_aware": False, "ports": {}, "addresses": []}


def with_spare(**changes):
    hosts = FakeHosts()
    bridges = {**hosts.facts["one"]["bridges"], "vmbr2": {**SPARE, **changes}}
    return FakeHosts(one=host("one", bridges=bridges), two=host("two", bridges=bridges))


def test_a_bridge_that_leads_nowhere_is_suggested_for_the_sync_link_on_one_host():
    answers, facts = answered("2", hosts=with_spare())
    assert [p.sync for p in answers.places] == [Plug("vmbr2")] * 2
    assert found(answers, facts) == set()


@pytest.mark.parametrize("setup", [("3", "two"), ("4", "two")])
def test_it_is_not_suggested_between_two_hosts(setup):
    answers, _ = answered(*setup, hosts=with_spare())
    assert all(p.sync.bridge == "vmbr0" for p in answers.places)


@pytest.mark.parametrize("changes", [{"ports": {"nic2": True}}, {"addresses": ["192.0.2.99"]}])
def test_a_bridge_that_is_used_is_not_suggested_for_the_sync_link(changes):
    answers, _ = answered("2", hosts=with_spare(**changes))
    assert all(p.sync.bridge == "vmbr0" for p in answers.places)


def test_a_wan_bridge_without_a_port_is_not_suggested_for_the_sync_link():
    """It can be for a network card that only the router sees (passthrough)."""
    bridges = {"vmbr0": FakeHosts().facts["one"]["bridges"]["vmbr0"], "vmbr1": SPARE, "vmbr2": SPARE}
    answers = Typed(FakeHosts(one=host("one", bridges=bridges)), wan=["vmbr1"]).new()
    assert {(p.wan.bridge, p.sync.bridge) for p in answers.places} == {("vmbr1", "vmbr2")}


def test_a_sync_link_on_the_lan_is_asked_again_at_once():
    hosts = with_spare()
    hosts.facts["one"]["bridges"]["vmbr0"]["vlan_aware"] = False
    questions = Typed(hosts, sync=["vmbr0", "vmbr1"])
    answers = questions.new()
    assert questions.asked.count("sync") == 4  # twice in vain, then once for each router
    assert answers.places[0].sync == Plug("vmbr2")


@pytest.mark.parametrize("aware", [True, False])
def test_a_lan_bridge_for_one_network_only_is_pointed_out(aware):
    hosts = FakeHosts()
    hosts.facts["one"]["bridges"]["vmbr0"]["vlan_aware"] = aware
    answers, facts = answered("1", hosts=hosts)
    told = [p for p in plan.problems(answers, facts) if p.code == "one-network-only"]
    assert len(told) == (not aware) and not any(p.stops for p in told)


@pytest.mark.parametrize("what", ["connect", "disconnect"])
def test_going_back_names_the_same_hosts_as_connecting(what):
    answers, _ = answered("3", "two")
    hosts = FakeHosts()
    hosts.facts["one"]["cluster"] = {}
    assert connect_command(answers, hosts, what) == ("./install", what, "--host", "two")


def test_only_a_network_that_the_routers_serve_is_searched_and_the_old_router_is_left_out(monkeypatch):
    """It may answer for devices in other networks too (proxy ARP)."""
    old, phone = "00:00:5e:00:53:01", "00:00:5e:00:53:02"
    found = {"192.168.1.1": old, "192.168.1.50": old, "192.168.1.77": phone}
    monkeypatch.setattr(installer.around, "in_use", lambda _: dict(found))
    site, hosts = answered("1")[0].site, FakeHosts()
    router = argparse.Namespace(site=site)
    assert installer.with_addresses(hosts, [router]) == {"192.168.1.77": phone}
    found.clear()  # too large
    assert installer.with_addresses(hosts, [router]) == {}
    hosts.facts["one"]["way_out"] = {**hosts.facts["one"]["way_out"], "network": "192.168.7.0/24"}
    found["192.168.7.5"] = phone
    assert installer.with_addresses(hosts, [router]) == {}
    hosts.facts["one"]["way_out"] = None
    assert installer.with_addresses(hosts, [router]) == {}


@pytest.mark.parametrize("link_down, asked", [(True, 2), (False, 0)])
def test_the_first_connection_asks_which_addresses_are_in_use(monkeypatch, link_down, asked):
    """Before and after the existing router is off. Later, the routers know that themselves."""
    times, carried = [], []
    one = {"192.168.1.77": "00:00:5e:00:53:02"}
    two = {"192.168.1.78": "00:00:5e:00:53:03"}
    monkeypatch.setattr(installer.around, "in_use", lambda _: times.append(1) or dict(one if len(times) == 1 else two))
    real, site = looks({100: "a"}, routers=1), answered("1")[0].site
    monkeypatch.setattr(installer.update, "look", lambda *given: replace(real(*given), site=site))
    monkeypatch.setattr(installer, "carry_out", lambda steps, hosts: carried.extend(steps) or True)
    args = argparse.Namespace(container=[], host=[], dry_run=False, yes=True)
    assert installer.switch(args, FakeHosts(**installed(link_down)), None, True) == 0
    assert len(times) == asked
    if asked:
        assert dict(reversed(pair) for pair in json.loads(carried[0].stdin)) == {
            "192.168.1.77": "00:00:5e:00:53:02",
            "192.168.1.78": "00:00:5e:00:53:03",
        }
        assert "start" in carried[-1].command[-1]  # connected after that


def test_bridges_and_cards_of_guests_are_not_taken_for_the_host_s(tmp_path, monkeypatch):
    """Proxmox makes one for each card of a guest that its firewall filters. It leads to the LAN through cards of the
    guest, and looks as if it led nowhere."""
    for bridge, ports in {
        "fwbr100i0": ("fwln100i0", "tap100i0"),
        "vmbr0": ("nic0", "fwpr100p0", "veth101i0", "tap102i1"),
        "vmbr2": (),
        "vmbr3": ("tap0",),  # a VPN
    }.items():
        (tmp_path / bridge / "bridge").mkdir(parents=True)
        (tmp_path / bridge / "brif").mkdir()
        for port in ports:
            (tmp_path / bridge / "brif" / port).mkdir()
    monkeypatch.setattr(host_facts, "NET", tmp_path)
    assert {name: list(b["ports"]) for name, b in host_facts.bridges({}).items()} == {
        "vmbr0": ["nic0"],
        "vmbr2": [],
        "vmbr3": ["tap0"],
    }


def test_a_bridge_that_a_guest_uses_is_not_suggested_for_the_sync_link():
    hosts = with_spare()
    hosts.facts["one"]["guests"] = [
        {
            "id": 200,
            "kind": "vm",
            "node": "one",
            "name": "x",
            "tags": [],
            "cards": {"net0": "virtio=02:00:00:00:00:09,bridge=vmbr2"},
        }
    ]
    answers, _ = answered("2", hosts=hosts)
    assert all(p.sync.bridge == "vmbr0" for p in answers.places)


def test_a_second_router_on_the_same_host_is_suggested_the_bridge_that_leads_nowhere():
    site = answered("1")[0].site
    hosts = with_spare()
    guest = {
        "id": 100,
        "node": "one",
        "name": "routemox-a",
        "tags": ["routemox"],
        "cards": {"net0": "name=wan,bridge=vmbr1", "net1": "name=inside,bridge=vmbr0"},
    }
    answers = Questions(hosts, read=lambda _: "", say=lambda _: None).second("one", guest, site)
    assert [p.sync for p in answers.places] == [Plug("vmbr2")] * 2


@pytest.mark.parametrize("in_use", [False, True])
def test_the_way_back_is_printed_at_the_end_while_there_is_an_old_router(monkeypatch, capsys, in_use):
    answers, facts = answered("1")
    hosts = FakeHosts(**facts)
    hosts.output = lambda _, command: "named yes" if command[0] == "sh" else "a-password"
    monkeypatch.setattr(installer, "gather", lambda *_: answers)
    monkeypatch.setattr(installer, "in_the_way", lambda *_: [])
    monkeypatch.setattr(installer, "carry_out", lambda *_, **__: True)
    monkeypatch.setattr(installer.plan, "in_use_already", lambda *_: in_use)
    args = argparse.Namespace(devices=None, answers=None, dry_run=False, yes=True)
    assert installer.install(args, hosts, None) == 0
    assert ("./install disconnect" in capsys.readouterr().out) is not in_use
