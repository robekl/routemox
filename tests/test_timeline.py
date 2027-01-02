"""What is written down for the timeline, how it gets to the other router, and what the page is given."""

import contextlib
import json
import os
import random
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from routemox import accounts, live, monitor, release, settings, timeline
from routemox.generate import services
from routemox.history import Entry
from routemox.timeline import Log, Recorder, Timeline, everything

NOW = 1_800_000_000
MAC, OTHER_MAC = "02:00:00:00:00:01", "02:00:00:00:00:02"


@pytest.fixture(autouse=True)
def not_this_machines_packages(monkeypatch, tmp_path):
    monkeypatch.setattr(timeline, "STATUS", tmp_path / "no-such-file")


def event(n, kind="active", **more):
    return {"n": n, "at": n, "kind": kind, **more}


# ---- the files


@pytest.fixture
def file(tmp_path):
    return tmp_path / "events/a.jsonl"


def numbers(file):
    return [e["n"] for e in Log(file).events]


def test_events_survive_a_restart(file):
    Log(file).add(event(1), event(2))
    Log(file).add(event(3))
    assert numbers(file) == [1, 2, 3]


@pytest.mark.parametrize(
    "rest", [b'{"n": 3, "at"', b"\0\0\0\0", b'{"n": 3}\n', b"[]\n", b'{"n":3,"at":3,"kind":"active"}']
)
def test_after_a_power_cut_the_file_is_put_right(file, rest):
    Log(file).add(event(1), event(2))
    with file.open("ab") as f:
        f.write(rest)
    Log(file).add(event(9))
    assert [n for n in numbers(file) if n != 3] == [1, 2, 9]
    assert timeline.read(file)[1]


def test_what_a_full_disk_kept_out_is_written_later(file, monkeypatch):
    log = Log(file)
    log.add(event(1))
    with monkeypatch.context() as m:
        m.setattr(timeline.os, "fsync", lambda _: (_ for _ in ()).throw(OSError))
        with pytest.raises(OSError):
            log.add(event(2))
    log.add(event(3))
    assert numbers(file) == [1, 2, 3]


def test_devices_never_push_out_a_failover(file):
    log = Log(file)
    log.add(event(1))
    for n in range(2, 2 + 3 * timeline.KEEP, 100):
        log.add(*(event(n + i, "device-new", mac=MAC) for i in range(100)))
    assert log.events[0]["n"] == 1
    assert timeline.KEEP < len(log.events) <= timeline.KEEP + timeline.SPARE + 1
    assert log.events[-1]["n"] == 1 + 3 * timeline.KEEP
    assert numbers(file) == [e["n"] for e in log.events]


@pytest.mark.parametrize("seed", range(5))
def test_every_event_arrives_once_and_in_order_whatever_is_lost(tmp_path, seed):
    chance = random.Random(seed)  # noqa: S311
    one, copy = Log(tmp_path / "one"), Log(tmp_path / "copy")
    heard, n = 0, 0
    for second in range(400):
        if second < 100:
            fresh = [event(n + i, mac="x" * chance.randrange(300)) for i in range(1, chance.randrange(5))]
            n += len(fresh)
            one.add(*fresh)
        packet = one.after(heard)
        assert len(packet) <= 1 or sum(map(len, map(timeline.line, packet))) <= timeline.PACKET
        if chance.random() < 0.5:
            copy.receive(packet)
        if chance.random() < 0.5:  # how far the copy goes is a message too
            heard = copy.newest
    assert copy.events == one.events
    assert n > 100


@pytest.mark.parametrize(
    "bad",
    [None, 5, "x", [5], [{}], [event("1")], [event(True)], [event(1, 5)], [event(1, "A b")], [event(1, x="y" * 3000)]],
)
def test_nonsense_from_the_other_router_is_left_out(file, bad):
    log = Log(file)
    log.receive(bad)
    assert log.events == []


# ---- what is noticed


class Router:
    """One router's timeline, a second at a time."""

    def __init__(self, router, site, folder):
        self.router, self.site, self.folder = router, site, folder
        self.leases, self.now, self.reached, self.used, self.asked = [], NOW, [], [], []
        self.boot()

    def boot(self):
        """The container starts: /run is empty."""
        (self.folder / "run/timeline.json").unlink(missing_ok=True)
        self.again()

    def again(self):
        """Only the watch service starts again."""
        self.timeline = Timeline(self.router, self.site, self.folder / "run", self.folder / "kept", self.ask, self.run)

    def run(self, *command, **_):
        """nft, asked for what its sets have. First for the devices that tried to reach attackers: [(MAC address,
        address, when)]"""
        assert command[:5] == ("nft", "--json", "list", "set", "inet")
        self.asked.append(command[-1])
        if command[-1].startswith("seen"):  # what seen.py asks for: [(the end of the set's name, MAC, address, when)]
            used = [s for s in self.used if command[-1] == f"seen{6 if ':' in s[2] else 4}_{s[0]}"]
            elem = [{"elem": {"val": {"concat": s[1:3]}, "expires": 900 - int(self.now - s[3])}} for s in used]
            return SimpleNamespace(returncode=0, stdout=json.dumps({"nftables": [{"set": {"elem": elem}}]}))
        name, found = command[-1], [r for r in self.reached if self.now - r[2] < 86400]
        if name == "suspects":
            last = {mac: max(at for m, _, at in found if m == mac) for mac, *_ in found}
            words = list(last.items())
        else:
            words = [({"concat": [mac, to]}, at) for mac, to, at in found if (":" in to) == name.endswith("6")]
        elem = [
            {"elem": {"val": val, "expires": 86400 - int(self.now - at), "counter": {"packets": 3, "bytes": 9}}}
            for val, at in words
        ]
        shown = {"nftables": [{"metainfo": {}}, {"set": {"name": command[-1], **({"elem": elem} if elem else {})}}]}
        return SimpleNamespace(returncode=0, stdout=json.dumps(shown))

    def ask(self):
        if self.leases is None:
            raise OSError
        return self.leases

    def seconds(self, count, partner=None, **mine):
        """partner: what the other router reports, or None while it is silent."""
        mine = {"role": "MASTER", "failed": [], "internet": True, "route": True, **mine}
        for _ in range(count):
            self.now += 1
            heard = {"at": self.now, "failed": [], "role": "BACKUP", **partner} if partner is not None else None
            self.timeline.step(self.now, mine, heard)
        return self

    def kinds(self, *groups):
        return [e["kind"] for e in self.events(*groups)]

    def events(self, *groups):
        return [e for e in self.timeline.mine.events if not groups or timeline.GROUP[e["kind"]] in groups]


@pytest.fixture
def a(site, tmp_path):
    return Router("a", site, tmp_path / "a")


@pytest.fixture
def idle(site, tmp_path):
    """Router b, which has stood by for a while."""
    return Router("b", site, tmp_path / "b").seconds(20, {}, role="BACKUP")


def test_a_start_of_the_container_is_not_a_start_of_the_service(a):
    a.seconds(5, {}).again()
    a.seconds(5, {}).boot()
    a.seconds(5, {})
    assert a.kinds("router") == ["started", "started"]
    assert "off" not in a.events("router")[0]
    assert "off" in a.events("router")[1]


@pytest.mark.parametrize(
    "before, during, after, why",
    [
        ({"leaving": {"why": "asked", "by": "sam"}}, {}, {}, {"why": "asked", "by": "sam"}),
        ({"leaving": {"why": "internet"}}, {"failed": ["dns"]}, {}, {"why": "internet"}),
        ({"failed": ["dns"]}, {"failed": ["dns"]}, {"failed": ["dns"]}, {"why": "fault", "failed": ["dns"]}),
        ({}, {"failed": ["dhcp", "inside-network"]}, {}, {"why": "fault", "failed": ["inside-network"]}),
        ({}, None, None, {"why": "silent"}),
        ({}, {"failed": ["dns"]}, None, {"why": "silent"}),  # its services stopped just before it did
        ({}, None, {"failed": ["dns"]}, {"why": "silent"}),  # it is back quickly, and its services are starting
        ({}, {}, {}, {}),
    ],
)
def test_the_reason_for_a_failover(idle, before, during, after, why):
    began = idle.now + 1
    idle.seconds(1, before).seconds(3, during).seconds(10, after)
    (found,) = idle.events("failover")
    assert {k: v for k, v in found.items() if k not in ("n", "at", "kind")} == why
    assert found["at"] == began * 1000


def test_active_for_a_moment_is_no_failover(idle):
    idle.seconds(timeline.SETTLE_SECONDS - 1, None).seconds(20, {}, role="BACKUP")
    assert idle.kinds("failover") == []


def test_becoming_active_right_after_the_start(a):
    a.seconds(20, {"failed": ["dns"]})  # the other one is just starting too
    assert [e["why"] for e in a.events("failover")] == ["started"]


def test_a_router_on_its_own_has_no_failovers(raw, tmp_path):
    from conftest import load

    alone = Router("a", load({**raw, "routers": 1}), tmp_path).seconds(60)
    assert alone.kinds() == ["started"]


def test_the_other_router_falls_silent_and_comes_back(a):
    a.seconds(5, {})
    last = a.now
    a.seconds(timeline.SILENT_SECONDS - 1)
    assert a.kinds("router") == ["started"]
    a.seconds(20).seconds(5, {})
    _, silent, answers = a.events("router")
    assert (silent["kind"], silent["at"]) == ("silent", last * 1000)
    assert (answers["kind"], answers["seconds"]) == ("answers", 30)


def test_a_fault_is_written_down_only_if_it_lasts(a):
    a.seconds(timeline.FAULT_SECONDS - 1, {}, failed=["dns"]).seconds(5, {})
    assert a.kinds("fault") == []
    a.seconds(20, {}, failed=["dns"]).again()
    a.seconds(10, {}, failed=["dns"]).seconds(timeline.FIXED_SECONDS + 1, {})
    fault, fixed = a.events("fault")
    assert (fault["what"], fixed["what"], fixed["seconds"]) == ("dns", "dns", 30)
    a.seconds(20, {}, behind=True)
    assert a.events("fault")[-1]["what"] == "settings"


def test_a_fault_that_comes_and_goes_is_one_fault(a):
    for _ in range(10):
        a.seconds(100, {}, failed=["inside-network", "dhcp"]).seconds(20, {})
    assert a.kinds("fault") == ["fault"]
    assert a.events("fault")[0]["what"] == "inside-network"


def test_a_short_gap_is_no_outage_and_a_short_return_does_not_end_one(a):
    a.seconds(5, {}).seconds(timeline.OUTAGE_SECONDS - 1, {}, internet=False).seconds(5, {})
    assert a.kinds("internet") == []
    began = a.now + 1
    a.seconds(30, {}, internet=False, route=False).seconds(10, {}).seconds(20, {}, internet=False).seconds(60, {})
    down, back = a.events("internet")
    assert (down["at"], down["route"]) == (began * 1000, False)
    assert (back["kind"], back["seconds"]) == ("internet-back", 60)


def test_an_outage_that_ends_on_the_other_router(a, idle):
    a.now = idle.now
    a.seconds(20, {}, internet=False).seconds(60, {}, role="BACKUP", internet=False)
    assert a.kinds("internet") == ["internet-down"]
    idle.timeline.receive(a.timeline.mine.events)
    idle.seconds(20, {}, role="BACKUP", internet=False).seconds(7, {}, internet=False).seconds(60, {})
    (back,) = idle.events("internet")
    assert (back["kind"], back["seconds"]) == ("internet-back", 27)


def lease(mac=MAC, now=NOW, hours=4, name="phone"):
    host = {"hw-address": mac, "ip-address": "10.10.10.20", "hostname": name, "subnet-id": 4095, "state": 0}
    return {**host, "cltt": now, "valid-lft": hours * 3600}


def test_a_device_comes_goes_and_comes_back(a):
    a.leases = [lease()]
    a.seconds(40, {})
    a.leases = None  # the DHCP server restarts: nobody has left
    a.seconds(40, {}).again()
    a.leases = []
    a.seconds(40, {}).again()
    a.leases = [lease(now=NOW + 100)]
    a.seconds(400, {})
    found = a.events("device")
    assert [(e["kind"], e["at"] // 1000 - NOW) for e in found] == [
        ("device-new", 0),
        ("device-gone", 0),
        ("device-back", 100),
    ]
    assert {(e["mac"], e["name"], e["address"]) for e in found} == {(MAC, "phone", "10.10.10.20")}


def test_a_device_that_was_there_first_is_written_down_too(a):
    a.leases = [lease()]
    a.seconds(4, {}, role="BACKUP").seconds(60, {})  # as at every start
    assert a.kinds("device") == ["device-new"]


def test_an_expired_lease_is_a_device_that_left(a):
    a.leases = [lease(hours=1)]
    a.seconds(60, {})
    a.now += 3600
    a.seconds(60, {})
    assert a.kinds("device") == ["device-new", "device-gone"]


def test_of_two_devices_with_one_mac_address_the_last_one_counts(a, raw):
    raw["reservations"] += [{"name": name, "client_id": f"ff:0{name}", "network": "home"} for name in "ab"]
    a.site = settings.check(raw)
    a.again()
    older, newer = ({**lease(now=NOW - n), "client-id": f"ff:0{name}"} for n, name in ((20, "b"), (10, "a")))
    moved = {**older, "subnet-id": 300, "ip-address": "10.10.30.20", "cltt": NOW}  # b is a guest now
    for leases, name, network in (
        ([older, newer], "a", "home"),
        ([newer, older], "a", "home"),
        ([older, newer, moved], "phone", "guest"),
    ):
        a.leases = leases
        a.seconds(40, {})
        known = a.timeline.known[MAC]
        assert (a.kinds("device"), known["name"], known["network"]) == (["device-new"], name, network)


def device_events(*routers):
    return [(e["kind"], e["mac"]) for r in routers for e in r.events("device")]


def test_one_router_writes_a_device_down_whoever_looks_first(a, idle):
    """The standby router sees the same leases."""
    a.now = idle.now
    a.seconds(20, {})
    a.leases = idle.leases = [lease()]
    idle.seconds(40, {}, role="BACKUP")
    a.seconds(40, {})
    idle.timeline.receive(a.timeline.mine.events)
    idle.seconds(60)
    assert device_events(a, idle) == [("device-new", MAC)]


def listed(router):
    return {d["mac"]: d for d in json.loads((router.folder / "run" / monitor.LISTED).read_text())["devices"]}


def test_monitoring_systems_get_each_device_once(a):
    a.seconds(20, {})
    a.leases = [lease(), lease(now=NOW - 30) | {"subnet-id": 20, "ip-address": "10.10.20.99"}]
    a.seconds(40, {})
    there = listed(a)[MAC]
    assert (there["here"], there["network"], there["last_renewal"]) == (True, "home", a.leases[0]["cltt"])
    assert not listed(a).keys() - {MAC, *(r.mac for r in a.site.reservations)}


def test_a_device_that_left_stays_on_the_list_of_monitoring_systems(a):
    """Home Assistant wants to know that somebody is away, not that there is no such device."""
    a.leases = [lease()]
    a.seconds(40, {})
    name, last = listed(a)[MAC]["name"], listed(a)[MAC]["last_renewal"]
    a.leases = []
    a.seconds(60, {})
    assert (listed(a)[MAC]["here"], listed(a)[MAC]["name"], listed(a)[MAC]["last_renewal"]) == (False, name, last)


def test_not_every_device_that_was_ever_here_is_on_that_list(a, monkeypatch):
    monkeypatch.setattr(timeline, "MOST_LISTED", 2)
    a.leases = [lease(f"02:00:00:00:01:0{n}") | {"ip-address": f"10.10.10.3{n}"} for n in range(5)]
    a.seconds(40, {})
    assert sum(d["here"] for d in listed(a).values()) == 5
    a.leases = []
    a.seconds(60, {})
    assert len([mac for mac in listed(a) if mac.startswith("02:00:00:00:01")]) == 2


def test_monitoring_systems_get_the_ipv6_addresses_and_devices_without_a_lease(a):
    other, home = "02:00:00:00:00:77", a.site.networks["home"]
    a.leases = [lease()]
    a.used = [["untagged", MAC, "2001:db8::5", NOW + 9], ["untagged", MAC, "2001:db8::6", NOW + 12]]
    a.used += [["untagged", other, "2001:db8::7", NOW + 10], ["untagged", other, "10.10.10.77", NOW + 11]]
    a.seconds(40, {}, prefixes={"home": {"2001:db8::/64": None}})
    phone, tv = listed(a)[MAC], listed(a)[other]
    assert [d["address"] for d in phone["ipv6"]] == ["2001:db8::6", "2001:db8::5"]
    assert (phone["lease"], phone["here"], phone["address"]) == (True, True, "10.10.10.20")
    assert (tv["lease"], tv["here"], tv["address"], tv["network"]) == (False, True, "10.10.10.77", "home")
    assert tv["last_renewal"] is None and device_events(a) == [("device-new", MAC)]
    a.used, a.leases = [["untagged", MAC, "2001:db8::6", NOW + 30]], []  # the phone has left
    a.seconds(40, {})
    assert not listed(a)[MAC]["here"] and listed(a)[other]["here"]
    a.used = []
    a.now += home.lease_minutes * 60
    a.seconds(40, {})
    assert not listed(a)[other]["here"] and listed(a)[other]["ipv6"]  # who had that address can still be found out


def test_while_dhcp_does_not_answer_nobody_has_left(a):
    a.leases = [lease()]
    a.seconds(40, {})
    a.leases, a.asked = None, []
    a.seconds(60, {})
    assert listed(a)[MAC]["here"]
    sets = [name for name in a.asked if name.startswith("seen")]
    assert sets and max(map(sets.count, sets)) <= 60 / timeline.DEVICES_SECONDS[True] + 1  # not every second


def test_a_full_memory_does_not_stop_the_events_of_devices(a, monkeypatch):
    a.leases = [lease()]
    monkeypatch.setattr(timeline.seen, "write", mock.Mock(side_effect=OSError))
    a.seconds(40, {})
    assert device_events(a) == [("device-new", MAC)]


def test_an_old_address_is_not_shown_in_another_network(a):
    a.leases = [lease()]
    a.seconds(40, {})
    hours = a.site.networks["home"].lease_minutes * 120
    a.leases, a.now = [], a.now + hours
    a.used = [["20", MAC, "fd12:3456:789a:14::5", a.now]]
    a.seconds(40, {})
    assert listed(a)[MAC]["network"] == "devices"
    assert listed(a)[MAC]["here"] and listed(a)[MAC]["address"] is None
    a.used = [["untagged", MAC, "fd12:3456:789a:a::5", a.now]]  # back at home, where it is still known
    a.seconds(40, {})
    assert (listed(a)[MAC]["network"], listed(a)[MAC]["address"]) == ("home", "10.10.10.20")


def test_reservations_are_on_the_list_of_monitoring_systems(a):
    a.seconds(40, {})
    [r, *_] = [r for r in a.site.reservations if r.mac]
    assert (listed(a)[r.mac]["name"], listed(a)[r.mac]["here"]) == (r.name, False)


def test_a_device_the_other_router_did_not_get_to_is_written_down_by_this_one(idle):
    idle.leases = [lease()]
    idle.seconds(400, {}, role="BACKUP").seconds(60)
    assert device_events(idle) == [("device-new", MAC)]


def test_a_device_that_renewed_and_left_between_two_looks(idle):
    """The standby router saw the renewal, the active one did not."""
    idle.timeline.receive([event(NOW * 1000, "device-new", mac=MAC)])
    idle.leases = [lease(now=NOW + 200)]
    idle.seconds(400, {}, role="BACKUP")
    idle.timeline.receive([event(NOW * 1000 + 1, "device-gone", mac=MAC)])
    idle.leases = []
    idle.seconds(400)
    assert device_events(idle) == []


def test_the_last_events_of_the_other_router_come_before_the_first_look(idle):
    idle.leases = [lease()]
    idle.seconds(timeline.SETTLE_SECONDS - 1)
    idle.timeline.receive([event(NOW * 1000, "device-new", mac=MAC)])
    idle.seconds(100)
    assert device_events(idle) == []


def test_a_device_that_left_while_the_other_router_was_active(idle):
    idle.timeline.receive([event(5000, "device-new", mac=MAC, name="phone", address="10.10.10.20", network="home")])
    idle.leases = []
    idle.seconds(60)
    assert device_events(idle) == [("device-gone", MAC)]


def test_changed_accounts_are_told_once(a):
    run = a.folder / "run"
    a.seconds(1)
    for kind, more in (("account-new", {"by": "admin"}), ("wrong-passwords", {"times": 20}), ("nonsense", {})):
        accounts.note(run, a.now, kind, name="sam", **more)
    a.seconds(3)
    a.again()
    a.seconds(3)
    found = [{k: e.get(k) for k in ("kind", "name", "by", "times")} for e in a.events("account")]
    assert found == [
        {"kind": "account-new", "name": "sam", "by": "admin", "times": None},
        {"kind": "wrong-passwords", "name": "sam", "by": None, "times": 20},
    ]
    accounts.note(run, a.now, "account-gone", name="sam", by="admin")
    assert a.seconds(2).kinds("account")[-1] == "account-gone"


def test_every_sign_in_is_told_with_the_address_of_the_device(a):
    """Apart from the changes of accounts: a row of sign-ins must not push those out."""
    run = a.folder / "run"
    a.seconds(1)
    own = [str(x) for n in a.timeline.site.places.values() for x in (n.gateway, n.router("a"))]
    for address in ("10.10.10.9", "fd12:3456:789a:a::9", *own, None):
        accounts.note(run, a.now, "signed-in", name="sam", address=address)
    a.seconds(2)
    assert not a.events("account")
    assert [(e["name"], e.get("address")) for e in a.events("login")] == [
        ("sam", "10.10.10.9"),
        ("sam", "fd12:3456:789a:a::9"),
        *[("sam", None)] * (len(own) + 1),  # through Tailscale, the router itself asks
    ]


def test_an_event_of_a_later_version_is_kept(tmp_path):
    log, other = Log(tmp_path / "a.jsonl"), Log(tmp_path / "b.jsonl")
    log.add(event(1), event(2, "wifi6-on", more=[1, {"x": 2}]))
    other.receive(log.after(0))
    assert Log(tmp_path / "b.jsonl").events == log.events
    assert Log(tmp_path / "b.jsonl").whole


@pytest.mark.parametrize("kept", [True, False])
def test_a_router_added_later_knows_older_devices_from_the_other_one(idle, kept):
    idle.timeline.receive([event(5000, "device-new", mac=MAC), event(6000, "device-gone", mac=MAC)])
    if kept:
        idle.seconds(1, {}, role="BACKUP").again()  # its own files are enough
    idle.leases = [lease()]
    idle.seconds(400)
    assert device_events(idle) == [("device-back", MAC)]


def test_a_lease_that_is_older_than_the_departure_makes_one_event(a):
    a.timeline.receive([event((NOW + 500) * 1000, "device-gone", mac=MAC)])
    a.leases = [lease()]
    a.seconds(400, {})
    assert device_events(a) == [("device-back", MAC)]


def test_a_devices_name_is_one_short_line(a):
    a.leases = [lease(name="a\nb\x1b" + "c" * 500)]
    a.seconds(60, {})
    (found,) = a.events("device")
    assert found["name"].isprintable()
    assert len(found["name"]) <= 63


# ---- updates


@pytest.fixture
def dpkg(a, monkeypatch, tmp_path):
    """Install packages: {name: version}, at the time it is now."""
    status, version, now, asked = tmp_path / "status", tmp_path / "VERSION", {}, []
    monkeypatch.setattr(timeline, "STATUS", status)
    monkeypatch.setattr(release, "VERSION", version)
    version.write_text("13.1\n")

    def run(*command, seconds=None):
        asked.append(command)
        rows = "".join(f"{p} installed {v}\n" for p, v in now.items())
        return SimpleNamespace(returncode=0 if now else 2, stdout=rows + "old config-files 1\n")

    def install(**packages):
        now.update(packages)
        status.touch()
        timeline.os.utime(status, (a.now, a.now))

    a.timeline.run, install.asked = run, asked
    return install, version


def test_a_failing_dpkg_is_not_asked_every_second(a, dpkg):
    install, _ = dpkg
    install()
    a.seconds(180, {})
    assert 1 < len([c for c in install.asked if c[0] != "nft"]) <= 3


def test_an_update_is_one_event_once_it_is_finished(a, dpkg):
    install, _ = dpkg
    install(unbound="1", nginx="1", kea="1")
    a.seconds(100, {})
    assert a.kinds("update") == []  # what was there from the start is no update
    install(unbound="2")
    a.seconds(30, {})
    install(nginx="2")
    a.seconds(timeline.UPDATED_SECONDS - 1, {})
    assert a.kinds("update") == []
    a.seconds(100, {})
    (found,) = a.events("update")
    assert (found["count"], found["names"]) == (2, ["nginx", "unbound"])


def test_a_new_version_of_routemox_is_an_update(a, dpkg):
    install, version = dpkg
    install(unbound="1")
    a.seconds(100, {})
    version.write_text("13.2\n")
    run = a.timeline.run
    a.again()
    a.timeline.run = run
    a.seconds(5, {})
    assert [e["names"] for e in a.events("update")] == [["routemox"]]


def test_a_very_large_update_still_fits(a, dpkg):
    install, _ = dpkg
    names = [f"a-package-with-quite-a-long-name-{i}" for i in range(500)]
    install(**dict.fromkeys(names, "1"))
    a.seconds(100, {})
    install(**dict.fromkeys(names, "2"))
    a.seconds(100, {})
    (found,) = a.events("update")
    assert found["count"] == 500
    assert timeline.proper(found)
    assert len(timeline.line(found)) < timeline.PACKET


# ---- clocks, disks and reinstallation


@pytest.mark.parametrize("off", [-3600, -300, 300])
def test_clocks_that_differ_make_no_flood(a, idle, off):
    """An outage begins on one router and ends on the other, whose clock shows something else."""
    a.seconds(20, {}, internet=False)
    idle.timeline.receive(a.timeline.mine.events)
    idle.now = a.now + off
    idle.seconds(120).seconds(60, internet=False).seconds(120)
    assert [e["kind"] for e in idle.events("internet")] == ["internet-back", "internet-down", "internet-back"]
    assert all(e.get("seconds", 0) >= 0 for e in idle.events())
    began = a.now + off
    assert all(began <= e["at"] // 1000 <= idle.now for e in idle.events("internet"))  # its own clock's time


def test_an_outage_is_not_ended_again_after_a_restart_of_the_service(a, idle):
    a.now = idle.now + 300  # this host's clock is ahead
    a.seconds(20, {}, internet=False)
    idle.timeline.receive(a.timeline.mine.events)
    idle.seconds(120).again()
    idle.now += 86400
    idle.seconds(120)
    assert idle.kinds("internet") == ["internet-back"]


def test_an_outage_that_becomes_known_late_changes_nothing(a, idle):
    """The other router stopped before it could tell."""
    a.now = idle.now
    a.seconds(20, {}, internet=False)
    idle.now += 100
    idle.seconds(60).seconds(20, internet=False).seconds(60)
    idle.timeline.receive(a.timeline.mine.events)
    idle.seconds(60)
    assert idle.kinds("internet") == ["internet-down", "internet-back"]


def test_a_clock_that_is_set_back_makes_no_flood(a):
    a.seconds(20, {}, internet=False).seconds(60, {})
    a.now -= 3600
    a.seconds(60, {}, internet=False).seconds(60, {})
    assert a.kinds("internet") == ["internet-down", "internet-back"] * 2
    assert "seconds" not in {**a.events("internet")[2]}


@pytest.mark.parametrize("ahead", [900, -900])
def test_events_of_a_router_restored_from_a_backup_arrive_once(a, tmp_path, ahead):
    """The other router has newer ones than the backup, perhaps from a clock that was ahead of the one it has now."""
    copy = Log(tmp_path / "copy")
    old = [event((NOW - 9000 + i) * 1000) for i in range(5)]
    copy.add(*old, event((NOW + ahead) * 1000, "updated"))
    a.timeline.mine.add(*old)
    a.again()
    a.seconds(3)  # it is not heard at once
    for _ in range(20):
        a.seconds(1, {"have": copy.newest})
        copy.receive(a.timeline.mine.after(copy.newest))
    assert [e["kind"] for e in copy.events] == ["active"] * 5 + ["updated", "started", "active"]
    a.again()
    assert a.timeline.mine.newest == copy.newest


def test_one_part_that_fails_does_not_take_the_others_with_it(a, monkeypatch):
    monkeypatch.setattr(a.timeline, "faults", lambda *_: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        a.seconds(1, {})
    assert a.kinds() == ["started"]
    assert (a.folder / "run/timeline.json").exists()


def test_a_device_is_not_lost_when_its_file_cannot_be_written(a, monkeypatch):
    a.leases, real = [lease()], timeline.write
    broken = lambda path, data: (_ for _ in ()).throw(OSError) if path.name == "devices.json" else real(path, data)  # noqa: E731
    a.seconds(8, {})
    monkeypatch.setattr(timeline, "write", broken)
    for _ in range(40):
        with contextlib.suppress(OSError):
            a.seconds(1, {})
    assert device_events(a) == [("device-new", MAC)]


def test_the_other_router_never_came_up(a):
    a.seconds(timeline.NEVER_SECONDS - 1)
    assert "silent" not in a.kinds()
    a.seconds(20)
    assert a.kinds("router") == ["started", "silent"]


@pytest.mark.parametrize("orderly", [True, False])
def test_a_stop_and_what_the_next_start_says_about_it(a, orderly):
    a.seconds(5, {})
    if orderly:
        a.timeline.stop(a.now)
    a.boot()
    a.seconds(5, {})
    assert a.kinds("router") == ["started", *(["stopped"] if orderly else []), "started"]
    assert a.events("router")[-1]["sudden"] is not orderly


@pytest.mark.parametrize("age, sudden", [(0, False), (60, True), (-9000, False)])
def test_a_note_about_the_last_stop_counts_when_nobody_wrote_it_down_in_time(a, age, sudden):
    a.seconds(5, {})
    note = a.folder / "kept" / Path(services.ORDERLY).name  # of the unit that stops with the container
    note.touch()
    os.utime(note, (time.time() - age,) * 2)  # an older one is about an earlier stop
    a.boot()
    a.seconds(5, {})
    assert a.events("router")[-1]["sudden"] is sudden
    a.boot()
    a.seconds(5, {})
    assert a.events("router")[-1]["sudden"] is True  # the note counted once


def test_the_unit_that_stops_with_the_container_leaves_the_note(tmp_path):
    stop = re.search(r"^ExecStop=/bin/sh -c '(.*)'$", services.WHEN_IT_STOPS, re.M)[1].replace("$$", "$")
    note = tmp_path / "note"
    for state in ("running", "stopping"):
        assert not note.exists()
        script = f"systemctl() {{ echo {state}; }}; flock() {{ :; }}; {stop.replace(services.ORDERLY, str(note))}"
        assert subprocess.run(["sh", "-c", script], check=False).returncode == 0  # noqa: S603, S607
    assert note.exists()


@pytest.mark.parametrize("why", [None, "update"])
def test_a_restart_for_an_update_says_so(a, why):
    """All the way from the watch service's last call to the event."""
    a.seconds(5, {})
    recorder = Recorder(None)
    recorder.timeline = a.timeline
    recorder.start()
    assert recorder.finish(5, a.now, why)
    found = a.events("router")[-1]
    assert (found["kind"], found.get("why")) == ("stopped", why)


def test_a_restart_of_the_service_keeps_the_reason_for_a_failover(idle):
    idle.seconds(2, {"leaving": {"why": "asked", "by": "sam"}}).again()
    idle.seconds(10, {})
    assert [(e["why"], e["by"]) for e in idle.events("failover")] == [("asked", "sam")]


def test_a_restart_of_the_service_is_no_silence_of_the_other_router(idle):
    idle.seconds(2, {"failed": ["dns"]}).again()
    idle.seconds(1).seconds(10, {"failed": ["dns"]})
    assert [e["why"] for e in idle.events("failover")] == ["fault"]


# ---- in the watch service

MINE = {"role": "MASTER", "failed": [], "internet": True, "route": True}


@pytest.fixture
def watch(site, monkeypatch, tmp_path):
    """The real watch service, on a made-up network. what: the packets that arrive; sent: those that left."""
    monkeypatch.setattr(live, "HOLD_FILE", str(tmp_path / "hold"))
    monkeypatch.setattr(live.health, "kea", lambda *_, **__: {"result": 3})

    def make(router="a"):
        monkeypatch.setattr(live, "RUN", tmp_path / router / "run")
        monkeypatch.setattr(live, "KEPT", tmp_path / router / "kept")
        live.RUN.mkdir(parents=True)
        w = live.Watch(router, site)
        made = w.recorder.make()  # with the folders of now
        made.run = lambda *_, **__: SimpleNamespace(returncode=1, stdout="")
        w.recorder.make = lambda: made
        w.recorder.hand = w.recorder.take  # at once, and not in its thread
        what, sent = [], []
        w.socket = SimpleNamespace(sendto=lambda data, _: sent.append(json.loads(data)))
        w.socket.recvfrom = lambda _: what.pop(0) if what else (_ for _ in ()).throw(BlockingIOError)
        other = str(site.sync_address(w.partner)), 3781
        return w, lambda message: what.append((json.dumps(message).encode(), other)), sent

    return make


def quiet(w, monkeypatch, **mine):
    """Leave out everything of a step that is not about the timeline."""
    for name in ("truth", "settings", "both", "dhcp", "list", "attackers"):
        monkeypatch.setattr(w, f"look_after_{name}", lambda *_: None)
    monkeypatch.setattr(w, "look_after_updates", lambda mine, now: mine.update(seen=True))
    monkeypatch.setattr(w, "internet", lambda active, now: True)
    monkeypatch.setattr(w, "ipv6", lambda active, now: {})
    monkeypatch.setattr(w, "in_step", lambda now: {})
    monkeypatch.setattr(w.changes, "pending", lambda: None)
    monkeypatch.setattr(live.health, "failures", lambda checks: [])
    monkeypatch.setattr(live.metrics, "counters", lambda: None)
    monkeypatch.setattr(live, "queues_of", lambda *_: dict)  # this would run a program
    monkeypatch.setattr(w, "pings", SimpleNamespace(tick=lambda: None, there=lambda: True, history=[]))
    (live.RUN / "role").write_text("MASTER")


def test_a_whole_step_reports_and_copies(watch, monkeypatch):
    w, arrives, sent = watch()
    w.container = 102
    quiet(w, monkeypatch)
    arrives({"role": "BACKUP", "failed": [], "have": 0})
    arrives({"events": [event(7)]})
    w.step(NOW)
    assert w.news is None
    w.step(NOW + 1)
    reports = [m for m in sent if "events" not in m]
    assert [m["have"] for m in reports] == [0, 7]
    assert all(m["seen"] for m in reports)  # each part that adds to the report was asked
    assert {(m["program"], m["container"]) for m in reports} == {(release.current(), 102)}
    assert [e["kind"] for e in [m for m in sent if "events" in m][0]["events"]] == ["started"]


def test_the_other_router_learns_why_before_this_one_steps_aside(watch, monkeypatch):
    w, arrives, sent = watch()
    quiet(w, monkeypatch)
    held = []
    monkeypatch.setattr(live, "step_aside", lambda yes: held.append((yes, sent[-1].get("leaving"))))
    monkeypatch.setattr(live.time, "time", lambda: NOW)
    monkeypatch.setattr(live.handover, "refusals", lambda *_: [])
    why = {"why": "asked", "by": "sam"}
    # the watch service looks while the one who asked waits
    monkeypatch.setattr(live.time, "sleep", lambda _: held or w.step(NOW))
    assert live.hand_over("a", w.site, by="sam", wait=0.1)[0] == "TAKEN-BACK"
    assert held == [(True, why)]
    w.step(NOW + 1)
    assert [m["leaving"] for m in sent if "events" not in m][-1] == why  # one message may get lost
    arrives({"role": "MASTER", "failed": [], "have": 0})
    w.step(NOW + 2)
    w.step(NOW + 3)
    w.step(NOW + 4)
    assert held[-1][0] is False
    assert [m["leaving"] for m in sent if "events" not in m][-1] is None


def test_a_try_for_the_internet_says_so(watch, monkeypatch):
    w, _, sent = watch()
    quiet(w, monkeypatch)
    monkeypatch.setattr(live, "step_aside", lambda yes: None)
    monkeypatch.setattr(live.handover, "one_try", lambda *_: (NOW, "try"))
    w.step(NOW)
    assert (sent[-1]["leaving"], sent[-1]["tried"]) == ({"why": "internet"}, NOW)


def test_the_dhcp_server_says_no_is_not_no_devices(monkeypatch):
    monkeypatch.setattr(live.health, "kea", lambda *_: {"result": 1, "text": "busy"})
    with pytest.raises(ValueError):
        live.all_leases()
    monkeypatch.setattr(live.health, "kea", lambda *_: {"result": 3})
    assert live.all_leases() == []


@pytest.mark.parametrize("stopping", [True, False])
@pytest.mark.parametrize("heard", [True, False])
def test_only_a_stopping_container_says_goodbye(watch, monkeypatch, stopping, heard):
    w, _, sent = watch()
    w.recorder.start()
    Recorder.hand(
        w.recorder, NOW, MINE, {"at": NOW, "role": "BACKUP", "have": 0, "failed": []} if heard else None, None
    )
    while not w.recorder.timeline or not w.recorder.timeline.mine.events or not w.recorder.work.empty():
        time.sleep(0.001)
    monkeypatch.setattr(live, "run", lambda *_, **__: SimpleNamespace(stdout="stopping\n" if stopping else "running\n"))
    w.say_goodbye()
    assert not w.recorder.is_alive()
    told = [["started", "stopped"]] if stopping and heard else []
    assert [[e["kind"] for e in m["events"]] for m in sent] == told
    written = Log(live.KEPT / "events/a.jsonl").events
    assert [e["kind"] for e in written] == ["started", *(["stopped"] if stopping else [])]


def test_a_slow_disk_does_not_hold_up_a_shutdown(watch, monkeypatch):
    w, _, sent = watch()
    hold = threading.Event()
    w.recorder.make = lambda: hold.wait(10) and None
    w.recorder.start()
    Recorder.hand(w.recorder, NOW, MINE, None, None)
    monkeypatch.setattr(live, "run", lambda *_, **__: SimpleNamespace(stdout="stopping\n"))
    began = time.monotonic()
    w.say_goodbye()
    assert time.monotonic() - began < live.GOODBYE_SECONDS + 1
    assert sent == []
    hold.set()


SERVICE = """
import sys, time
from pathlib import Path
from types import SimpleNamespace
sys.path[:0] = [sys.argv[2]]
from conftest import SITE, load
from routemox import live
folder = Path(sys.argv[1])
live.RUN, live.KEPT, live.HOLD_FILE, live.SITE = folder / "run", folder / "kept", str(folder / "hold"), folder / "none"
live.RUN.mkdir()
live.run = lambda *_, **__: SimpleNamespace(stdout="stopping", stderr="", returncode=0)
live.reach.Pings.open = lambda self: None
w = live.Watch("a", load({**SITE, "routers": 1}))
mine = {"role": "MASTER", "failed": [], "internet": True, "route": True}
w.step = lambda now: (w.recorder.hand(now, mine, None, None), print("step", flush=True))
w.forever()
"""


def test_the_service_itself_starts_the_timeline_and_ends_in_order(tmp_path):
    tests = Path(__file__).parent
    command = (sys.executable, "-B", "-c", SERVICE, str(tmp_path), str(tests))
    with subprocess.Popen(command, cwd=tests.parent, stdout=subprocess.PIPE) as service:  # noqa: S603
        service.stdout.readline()
        file = tmp_path / "kept/events/a.jsonl"
        end = time.monotonic() + 10
        while not file.exists() and time.monotonic() < end:
            time.sleep(0.01)
        service.terminate()
        service.wait(10)
    assert [e["kind"] for e in Log(file).events] == ["started", "stopped"]


def test_a_change_of_settings_ends_the_thread_first(watch, monkeypatch, tmp_path):
    w, _, _ = watch()
    order = []
    monkeypatch.setattr(live, "SITE", tmp_path)
    monkeypatch.setattr(w.changes, "version", lambda: "new")
    monkeypatch.setattr(w.recorder, "finish", lambda seconds: order.append("finish"))
    monkeypatch.setattr(live.os, "execv", lambda *_: order.append("again") or sys.exit())
    with pytest.raises(SystemExit):
        w.look_after_settings({"role": "MASTER"}, NOW)
    assert order == ["finish", "again"]


def test_a_slow_disk_does_not_slow_down_the_watch_service():
    hold, seen = threading.Event(), []
    step = lambda now, *_: hold.wait(10) and seen.append(now)  # noqa: E731
    log = SimpleNamespace(newest=0)
    recorder = Recorder(lambda: SimpleNamespace(step=step, theirs=log, mine=log))
    recorder.start()
    began = time.monotonic()
    for now in range(3 * timeline.WAITING):
        recorder.hand(now, MINE, None, None)
    assert time.monotonic() - began < 1
    hold.set()
    while len(seen) < timeline.WAITING:
        time.sleep(0.001)
    assert recorder.finish(5)
    assert seen[:3] == [0, 1, 2]  # nothing is left out until there is too much


def test_a_timeline_that_cannot_be_read_does_not_stop_the_router(watch, tmp_path):
    w, _, _ = watch()
    w.recorder.make = lambda: Log(tmp_path)  # a folder
    w.recorder.take(NOW, MINE, None, None)
    w.recorder.take(NOW + 1, MINE, None, [event(1)])
    assert w.recorder.packet == []


def test_a_damaged_line_of_any_kind_is_skipped(file):
    Log(file).add(event(1))
    with file.open("ab") as f:
        f.write(b"[" * 200_000 + b"\n")
    assert numbers(file) == [1]


def test_a_full_disk_does_not_make_the_other_router_look_silent(watch, monkeypatch):
    """Its events come in the same way as its reports."""
    w, arrives, _ = watch()
    monkeypatch.setattr(timeline, "write", lambda *_: (_ for _ in ()).throw(OSError))
    monkeypatch.setattr(timeline.os, "fsync", lambda *_: (_ for _ in ()).throw(OSError))
    arrives({"role": "BACKUP"})
    arrives({"events": [event(1)]})
    assert w.listen() == {"role": "BACKUP"}
    w.recorder.take(NOW, MINE, None, w.news)


# ---- what the page gets


@pytest.fixture
def events(tmp_path):
    Log(tmp_path / "a.jsonl").add(
        event(1000),
        event(3000, "device-new", mac=MAC, name="phone"),
        event(5000, "device-gone", mac=MAC, name="mobile"),
    )
    Log(tmp_path / "b.jsonl").add(event(2000, "started"), event(4000, "device-new", mac=OTHER_MAC, name=""))
    entry = Entry(3, "1970-01-01T00:00:02.500Z", "sam", "undo", "{}", "", 2)
    return everything(tmp_path, [entry])


def times(events, **wanted):
    return [e["at"] for e in timeline.choose(events, wanted)["events"]]


def test_everything_is_in_one_list_newest_first(events):
    assert times(events) == [5000, 4000, 3000, 2500, 2000, 1000]


@pytest.mark.parametrize(
    "wanted, found",
    [
        ({"groups": ["failover", "settings"]}, [2500, 1000]),
        ({"groups": []}, []),
        ({"router": "b"}, [4000, 2500, 2000]),
        ({"device": MAC}, [5000, 3000]),
        ({"from": 2000, "to": 3000}, [3000, 2500, 2000]),
        ({"from": 2000, "router": "a", "groups": ["device"]}, [5000, 3000]),
        ({"most": 2}, [5000, 4000]),
        ({"most": -5}, [5000]),
    ],
)
def test_filters(events, wanted, found):
    assert times(events, **wanted) == found


@pytest.mark.parametrize(
    "wrong",
    [{"groups": "device"}, {"router": 1}, {"device": []}, {"from": "1"}, {"to": 1.5}, {"most": "9"}, {"most": True}],
)
def test_a_filter_of_the_wrong_type_is_refused(events, wrong):
    with pytest.raises(ValueError):
        timeline.choose(events, wrong)


def test_a_very_long_filter_costs_nothing(events):
    began = time.monotonic()
    timeline.choose(events * 1000, {"groups": ["x"] * 500_000})
    assert time.monotonic() - began < 1


def test_more_says_whether_there_are_older_ones(events):
    assert timeline.choose(events, {"most": 6})["more"] is False
    assert timeline.choose(events, {"most": 5})["more"] is True


def test_the_choice_of_devices_does_not_depend_on_the_filters(events):
    wanted = [[OTHER_MAC, OTHER_MAC], [MAC, "mobile"]]  # each with its newest name
    assert timeline.choose(events, {"groups": []})["devices"] == wanted


def test_the_mark_changes_with_every_event(tmp_path):
    before = timeline.mark(tmp_path)
    Log(tmp_path / "b.jsonl").add(event(1))
    between = timeline.mark(tmp_path)
    timeline.os.utime(tmp_path / "b.jsonl", (1, 1))
    assert len({before, between, timeline.mark(tmp_path)}) == 3


# ---- known attackers


def attacker_events(router):
    return [(e["mac"], e["to"]) for e in router.timeline.mine.events if e["kind"] == "attacker"]


def test_a_device_that_tries_to_reach_attackers_is_one_event_a_day(a):
    a.seconds(5, {})
    began = a.now
    a.reached = [(MAC, "203.0.113.9", began), (MAC, "203.0.113.10", began - 1), (OTHER_MAC, "2001:db8::9", began)]
    a.seconds(timeline.REACHED_SECONDS, {})
    first = attacker_events(a)
    assert first == [(MAC, "203.0.113.9"), (OTHER_MAC, "2001:db8::9")]
    assert {e["at"] for e in a.events("attacker")} == {began * 1000}  # when it tried
    a.again()
    a.now += 12 * 3600
    a.reached.append((MAC, "203.0.113.9", a.now))
    assert attacker_events(a.seconds(2, {})) == first
    # nothing new since: the firewall still remembers it, but that is no reason to warn again
    a.now += 11 * 3600 + 3500
    assert attacker_events(a.seconds(200, {})) == first
    a.now += 3600
    a.reached.append((MAC, "203.0.113.11", a.now))
    assert attacker_events(a.seconds(60, {})) == [*first, (MAC, "203.0.113.11")]


def test_one_try_is_one_event_although_nft_counts_whole_seconds(a):
    a.reached = [(MAC, "203.0.113.9", a.now - 0.95)]
    for i in range(100):
        a.now += timeline.REACHED_SECONDS + i * 0.37 % 1
        a.seconds(1, {})
    assert len(attacker_events(a)) == 1


def test_after_a_failover_nobody_is_warned_twice(a, idle):
    a.reached = idle.reached = [(MAC, "203.0.113.9", a.now)]
    idle.timeline.receive(a.seconds(timeline.REACHED_SECONDS, {}).timeline.mine.events)
    idle.now = a.now
    assert attacker_events(idle.seconds(60, None)) == []


def test_only_the_active_router_with_that_list_tells(a, idle, raw):
    idle.reached = a.reached = [(MAC, "203.0.113.9", a.now)]
    a.site = settings.check({**raw, "attackers": {"spamhaus": False}})
    a.again()
    assert attacker_events(a.seconds(60, {})) == []
    assert attacker_events(idle.seconds(60, {}, role="BACKUP")) == []


def test_what_people_do_with_their_own_account_never_pushes_out_what_happened_to_accounts(tmp_path):
    log = Log(tmp_path / "a.jsonl")
    log.add(event(1, "account-gone"), *(event(n, "own-password") for n in range(2, 2 * timeline.KEEP)))
    assert "account-gone" in {e["kind"] for e in Log(tmp_path / "a.jsonl").events}
