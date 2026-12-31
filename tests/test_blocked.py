"""Devices that may not use the internet: what the firewall does with them, how long, and that both routers know it."""

import json
import re
import threading
import time
from types import SimpleNamespace

import pytest
from conftest import load
from nft import Packet, run
from test_change import Pair
from test_control import Service, codes

from routemox import __main__, blocked, change, control, event_text, live, settings, timeline
from routemox.blocked import Blocked
from routemox.generate import firewall

PHONE, TV = "02:00:00:00:00:61", "02:00:00:00:00:62"
SERVER = "02:00:00:00:00:50"  # reserved, with the address 10.10.10.50
DONE = {"works": True, "saved": True, "told": True}
LEASES = {PHONE: "10.10.10.61", TV: "10.10.10.62"}


class Sets:
    """nft's sets: what is in them, and until when. As measured, an element that is added again keeps its old time."""

    def __init__(self, clock):
        self.clock, self.sets, self.works = clock, {}, True

    def __call__(self, command, script="", *_, **__):
        assert command == "nft"
        if not self.works:
            return SimpleNamespace(returncode=1, stdout="")
        for one in script.split("; "):
            words = one.split(" ", 5)
            assert words[2:4] == ["inet", "routemox"]
            if words[0] == "flush":
                self.sets[words[4]] = {}
                continue
            assert words[:2] == ["add", "element"]
            for element in re.fullmatch(r"\{ (.*) \}", words[5])[1].split(", "):
                value, *more = element.split()
                until = self.clock() + int(more[1].removesuffix("s")) if more else None
                self.sets[words[4]].setdefault(value, until)
        return SimpleNamespace(returncode=0, stdout="")

    def now(self, name="blocked"):
        return {v for v, until in self.sets.get(name, {}).items() if until is None or until > self.clock()}


class Both:
    """A pair, each router with its list and its firewall."""

    def __init__(self, folder, raw):
        self.pair, self.clock = Pair(folder, raw), None
        self.clock = self.pair.clock
        self.sets, self.lists = {}, {}
        for name in "ab":
            router = getattr(self.pair, name)
            self.sets[name] = router.changes.run = Sets(self.clock)
            self.lists[name] = Blocked(router.changes, leases=self.leases)
        self.a, self.b = self.lists["a"], self.lists["b"]

    def leases(self):
        about = {"subnet-id": 4095, "cltt": self.clock() - 60, "valid-lft": 9999999, "hostname": ""}
        return [{"hw-address": mac, "ip-address": address, **about} for mac, address in LEASES.items()]

    def blocked(self):
        return self.sets["a"].now(), self.sets["b"].now()


@pytest.fixture
def both(tmp_path, raw, monkeypatch):
    monkeypatch.setattr(blocked, "kea", lambda: [])
    return Both(tmp_path, raw)


# ---- the firewall


def sent(site, out=True, version=4, sets=(), **more):
    inside, outside = {4: ("10.10.10.61", "203.0.113.9"), 6: ("2001:db8::61", "2001:db8:ffff::9")}[version]
    ends = {"src": inside, "dst": outside} if out else {"src": outside, "dst": inside}
    cards = {"iif": "untagged", "oif": "wan"} if out else {"iif": "wan", "oif": "untagged"}
    packet = Packet(**ends, **cards, mac=PHONE if out else "02:00:00:00:00:01", sets=sets, **more)
    return run(firewall.table(site, "a"), "forward", packet), packet.noted


@pytest.mark.parametrize("version", [4, 6])
@pytest.mark.parametrize("state", ["new", "established"])
@pytest.mark.parametrize("proto", ["tcp", "udp"])
def test_a_blocked_device_sends_nothing_and_its_address_is_learned(site, version, state, proto):
    how = {"version": version, "state": state, "proto": proto}
    # an ICMP error does not end an open TCP connection
    ends = "reset" if proto == "tcp" else "reject"
    assert sent(site, sets=(("blocked", PHONE),), **how) == (ends, [f"blocked{version}"])
    assert sent(site, sets=(("blocked", TV),), **how) == ("accept", [])


@pytest.mark.parametrize("version", [4, 6])
@pytest.mark.parametrize("more", [{"state": "established"}, {"dnat": True}, {"proto": "udp", "state": "established"}])
def test_nothing_comes_from_the_internet_for_a_learned_address(site, version, more):
    inside = {4: "10.10.10.61", 6: "2001:db8::61"}[version]
    assert sent(site, out=False, version=version, sets=((f"blocked{version}", inside),), **more)[0] == "drop"
    assert sent(site, out=False, version=version, **more)[0] == "accept"


@pytest.mark.parametrize("version", [4, 6])
def test_the_first_packet_after_a_pause_frees_the_address(site, version):
    """Otherwise a connection from a fixed port, such as WireGuard's, would never get an answer again."""
    inside = {4: "10.10.10.61", 6: "2001:db8::61"}[version]
    answer = sent(site, version=version, sets=((f"blocked{version}", inside),), state="established")
    assert answer == ("accept", [f"-blocked{version}"])


@pytest.mark.parametrize(
    "source, version",
    [
        ("10.10.10.1", 4),
        ("10.10.10.3", 4),
        ("10.10.23.80", 4),
        ("198.51.100.1", 4),
        ("2001:db8:0:1::9", 6),
    ],
)
def test_a_blocked_device_cannot_cut_off_another_one(site, source, version):
    """With a forged address: a router's, or one from another network."""
    to = "203.0.113.9" if version == 4 else "2001:db8:ffff::9"
    back = "vlan20" if version == 6 else ""  # the way to that address does not lead back to this card
    packet = Packet(iif="untagged", oif="wan", src=source, dst=to, mac=PHONE, sets=(("blocked", PHONE),), back=back)
    assert run(firewall.table(site, "a"), "forward", packet) == "reset"
    assert packet.noted == []


def test_a_blocked_device_still_reaches_the_home_networks(site):
    packet = Packet(iif="untagged", oif="vlan20", src="10.10.10.61", dst="10.10.23.80", mac=PHONE)
    packet.sets = (("blocked", PHONE), ("blocked4", "10.10.10.61"))
    assert run(firewall.table(site, "a"), "forward", packet) == "accept"
    dns = Packet(
        iif="untagged", src="10.10.10.61", dst="10.10.10.1", proto="udp", dport=53, mac=PHONE, sets=packet.sets
    )
    assert run(firewall.table(site, "a"), "input", dns) == "accept"


# ---- both routers


def test_it_counts_on_both_routers_at_once(both):
    assert both.a.change(PHONE, "kim") == DONE
    assert both.blocked() == ({PHONE}, {PHONE})
    assert both.sets["a"].now("blocked4") == {LEASES[PHONE]}  # before the device sends anything
    assert both.b.change(PHONE, "sam", allowed=True) == DONE
    assert both.blocked() == (set(), set())
    assert both.sets["a"].now("blocked4") == set()


def test_a_reserved_address_is_known_without_a_lease(both):
    both.a.change(SERVER, "kim")
    assert both.sets["b"].now("blocked4") == {"10.10.10.50"}


def test_a_pause_ends_by_itself_also_after_the_firewall_was_loaded_again(both):
    both.a.change(PHONE, "kim", 30)
    both.clock.now += 20 * 60
    both.sets["a"].sets = {}  # a change of the settings makes the table anew
    assert both.a.load()
    both.clock.now += 9 * 60
    assert both.blocked() == ({PHONE}, {PHONE})
    both.clock.now += 61
    assert both.blocked() == (set(), set())
    assert both.a.in_force() == both.b.in_force() == {}


@pytest.mark.parametrize("first, second, left", [(30, 60, 60), (60, 30, 30), (30, None, None), (None, 30, 30)])
def test_the_newest_choice_counts(both, first, second, left):
    both.a.change(PHONE, "kim", first)
    both.clock.now += 60
    both.a.change(PHONE, "kim", second)
    for name in "ab":
        until = both.sets[name].sets["blocked"][PHONE]
        assert until == (left and both.clock() + left * 60)


def test_asked_twice_it_changes_nothing_more(both):
    both.a.change(PHONE, "kim")
    before = both.a.read()
    both.clock.now += 5
    assert both.a.change(PHONE, "sam") == DONE
    assert both.a.read() == before
    both.a.change(TV, "sam", allowed=True)  # was never blocked
    assert both.a.read() == before


def test_the_other_routers_clock_does_not_matter(both, monkeypatch):
    ahead = lambda: both.clock() + 3 * 3600  # noqa: E731
    both.b.clock = both.pair.b.changes.clock = ahead
    both.sets["b"].clock = ahead
    both.a.change(PHONE, "kim", 30)
    assert both.b.read()[PHONE]["until"] == ahead() + 30 * 60
    assert both.sets["b"].sets["blocked"][PHONE] == ahead() + 30 * 60
    both.b.change(PHONE, "sam", 60)
    assert both.a.read()[PHONE]["until"] == both.clock() + 60 * 60


def test_without_the_other_router_it_counts_here_and_later_there(both):
    both.pair.b.up = False
    assert both.a.change(PHONE, "kim") == {**DONE, "told": False}
    assert both.blocked() == ({PHONE}, set())
    both.pair.b.up = True
    assert blocked.identity(both.a.read()) != blocked.identity(both.b.read())
    assert both.b.tell() is True  # whichever of the two notices it
    assert both.blocked() == ({PHONE}, {PHONE})
    assert blocked.identity(both.a.read()) == blocked.identity(both.b.read())


def test_a_block_that_was_lifted_meanwhile_does_not_come_back(both):
    both.a.change(PHONE, "kim")
    both.pair.b.up = False
    both.clock.now += 60
    both.a.change(PHONE, "kim", allowed=True)
    both.pair.b.up = True
    both.b.tell()
    assert both.blocked() == (set(), set())


def test_both_can_ask_each_other_at_the_same_moment(both):
    asking = [threading.Thread(target=x.change, args=(mac, "kim")) for x, mac in ((both.a, PHONE), (both.b, TV)) * 5]
    for t in asking:
        t.start()
    for t in asking:
        t.join(20)
        assert not t.is_alive()
    both.a.tell()
    assert both.blocked() == ({PHONE, TV}, {PHONE, TV})


def test_a_single_router_has_nobody_to_tell(tmp_path, raw):
    raw["routers"] = 1
    alone = Both(tmp_path, raw)
    assert alone.a.change(PHONE, "kim") == {**DONE, "told": None}
    assert alone.sets["a"].now() == {PHONE}


@pytest.mark.parametrize("answer", [ValueError, KeyError])
def test_a_router_with_an_older_version_does_not_know_the_question(both, answer):
    def older(verb, given=None):
        raise change.Unreachable(answer.__name__) if answer is ValueError else answer(verb)

    both.pair.a.changes.partner = older
    assert both.a.change(PHONE, "kim") == {**DONE, "told": False}
    assert both.sets["a"].now() == {PHONE}


# ---- the disk


def test_it_survives_a_restart(both):
    both.a.change(PHONE, "kim")
    both.sets["a"].sets = {}
    for file in both.a.running.glob("blocked*"):
        file.unlink()
    assert Blocked(both.pair.a.changes, leases=both.leases).load()
    assert both.sets["a"].now() == {PHONE}


def test_with_a_full_disk_it_counts_and_that_is_said(both, monkeypatch):
    write = blocked.write

    def full(path, data):
        if path.is_relative_to(both.a.kept):
            raise OSError("no space left")
        write(path, data)

    monkeypatch.setattr(blocked, "write", full)
    for _ in range(2):  # the second time, there is nothing to change, but still nothing is saved
        assert both.a.change(PHONE, "kim") == {**DONE, "saved": False}
    assert both.blocked() == ({PHONE}, {PHONE})
    monkeypatch.setattr(blocked, "write", write)
    assert both.a.change(PHONE, "kim") == DONE  # there is room again
    assert set(json.loads((both.a.kept / blocked.NAME).read_text())) == {PHONE}
    assert not (both.a.running / blocked.NAME).exists()


# ---- the list and the firewall


def test_what_the_firewall_did_not_accept_is_said_and_tried_again(both):
    both.sets["a"].works = False
    assert both.a.change(PHONE, "kim") == {**DONE, "works": False}
    assert not blocked.loaded(both.a.read(), both.a.running, both.clock())
    both.sets["a"].works = True
    assert both.a.change(PHONE, "kim") == DONE  # the watch service does the same, see below
    assert blocked.loaded(both.a.read(), both.a.running, both.clock())
    assert both.sets["a"].now() == {PHONE}


def test_a_block_that_comes_in_while_the_sets_are_filled_is_not_lost(both, raw):
    """A change of the settings makes the table anew, and asks the DHCP server first, which can take a second."""
    both.a.change(TV, "kim")

    def slow():
        both.a.change(PHONE, "kim")
        return []

    assert blocked.load(load(raw), both.a.kept, both.a.running, both.sets["a"], both.clock, slow)
    assert both.sets["a"].now() == {PHONE, TV}


def test_a_block_that_comes_in_while_nft_works_is_not_lost_either(both):
    both.a.change(TV, "kim")
    sets, second = both.sets["a"], []

    def slowly(*command):
        if not second:
            second.append(threading.Thread(target=both.a.change, args=(PHONE, "kim")))
            second[0].start()
            time.sleep(0.2)  # long enough for the other one, if nothing held it back
        return sets(*command)

    both.a.run = slowly
    both.a.load()
    second[0].join(20)
    assert sets.now() == set(both.a.in_force()) == {PHONE, TV}


def test_without_the_dhcp_server_the_addresses_are_asked_for_again(both):
    """At a restart, the firewall is there before it."""
    both.a.change(PHONE, "kim")
    answers, both.a.leases = both.a.leases, lambda: (_ for _ in ()).throw(OSError)
    assert both.a.load()
    assert both.sets["a"].now("blocked4") == set()
    assert not blocked.loaded(both.a.read(), both.a.running, both.clock())
    both.a.leases = answers
    both.a.load()
    assert both.sets["a"].now("blocked4") == {LEASES[PHONE]}
    assert blocked.loaded(both.a.read(), both.a.running, both.clock())


def test_one_change_waits_for_the_other(both, monkeypatch):
    """Without the lock, the second one would write a list in which the first one is missing."""
    keep, inside = blocked.keep, []

    def slowly(*given):
        inside.append(1)
        assert len(inside) == 1
        time.sleep(0.05)
        inside.pop()
        return keep(*given)

    monkeypatch.setattr(blocked, "keep", slowly)
    both.pair.b.up = False
    changing = [threading.Thread(target=both.a.change, args=(mac, "kim")) for mac in (PHONE, TV, SERVER)]
    for t in changing:
        t.start()
    for t in changing:
        t.join(20)
    assert set(both.a.read()) == {PHONE, TV, SERVER}


def test_after_a_pause_no_address_stays_behind(both):
    """A server that only answers would otherwise not be reached from the internet for up to an hour."""
    both.a.change(PHONE, "kim", 5)
    both.sets["a"].sets["blocked4"]["10.10.10.99"] = None  # learned from a packet
    assert blocked.loaded(both.a.read(), both.a.running, both.clock())
    both.clock.now += 301
    assert not blocked.loaded(both.a.read(), both.a.running, both.clock())  # so the watch service loads it again
    both.a.load()
    assert both.sets["a"].sets["blocked4"] == {}
    assert blocked.loaded(both.a.read(), both.a.running, both.clock())
    both.clock.now += 99999
    assert blocked.loaded(both.a.read(), both.a.running, both.clock())  # with nothing to do, never again


def test_each_address_stays_as_long_as_its_own_device_is_blocked(both):
    both.a.change(SERVER, "kim")
    both.a.change(PHONE, "kim", 1)
    both.clock.now += 61
    assert both.sets["a"].now() == {SERVER}
    assert both.sets["a"].now("blocked4") == {"10.10.10.50"}
    both.a.load()
    assert blocked.loaded(both.a.read(), both.a.running, both.clock())
    both.clock.now += firewall.LEARNED_SECONDS / 2
    assert not blocked.loaded(both.a.read(), both.a.running, both.clock())  # in time, before the address is gone


def test_the_last_word_counts_although_the_clock_went_back(both):
    both.a.change(PHONE, "kim")
    both.clock.now -= 3600
    both.a.change(PHONE, "kim", allowed=True)
    assert both.blocked() == (set(), set())
    both.b.change(PHONE, "sam")
    assert both.blocked() == ({PHONE}, {PHONE})


def test_a_clock_that_goes_back_makes_no_pause_longer(both):
    both.a.change(PHONE, "kim", 30)
    both.clock.now -= 30 * 86400
    both.sets["a"].sets = {}
    both.a.load()
    assert both.sets["a"].sets["blocked"][PHONE] == both.clock() + 1800
    for _ in range(4):  # the watch service loads it again every half hour, which must not begin the pause anew
        both.clock.now += 10 * 60
        both.a.load()
    assert both.sets["a"].now() == set() and both.a.in_force() == {}


def test_the_lists_become_the_same_although_one_router_drops_an_entry_first(both):
    ahead = lambda: both.clock() + 120  # noqa: E731
    both.b.clock = both.pair.b.changes.clock = ahead
    both.a.change(PHONE, "kim", 30)
    both.clock.now += blocked.KEEP_SECONDS - 60
    both.b.change(TV, "kim")  # by its clock, the entry is old. By the other one's, not yet
    both.clock.now += 121
    assert blocked.identity(both.a.read()) == blocked.identity(both.b.read())


@pytest.mark.parametrize(
    "entry",
    [None, 7, {}, {"n": "1"}, {"n": -1}, {"until": "x"}, {"allowed": None}, {"on": "c"}, {"by": None}, {"at": None}],
)
def test_what_is_damaged_does_not_count(both, entry):
    both.a.change(TV, "kim")
    good = both.a.read()[TV]
    bad = {**good, "n": good["n"] + 1, **entry} if isinstance(entry, dict) and entry else entry
    file = both.a.kept / blocked.NAME
    file.write_text(json.dumps({TV: good, PHONE: bad, "not a MAC": good}))
    assert set(both.a.read()) == {TV}
    both.a.hear({PHONE: bad, "x": good})
    assert set(both.a.read()) == {TV}
    file.write_text("[")
    assert both.a.read() == {}


def test_what_a_later_version_added_to_a_block_stays(both):
    both.a.change(TV, "kim")
    entry = {**both.a.read()[TV], "why": "homework", "days": ["sat", "sun"]}
    entry["n"] += 1
    del entry["until"], entry["minutes"]
    both.a.hear({TV: entry})
    assert both.a.read()[TV] == {**entry, "until": None, "minutes": None}
    both.b.hear(blocked.give(both.a.read(), both.clock()))
    assert both.b.read() == both.a.read()


def test_nobody_can_make_a_pause_longer_than_it_was_meant(both):
    entry = {"n": 9**15, "at": 1, "minutes": 30, "allowed": False, "by": "kim", "on": "b"}
    both.a.hear({PHONE: {**entry, "until": 999999}})
    assert both.a.read()[PHONE]["until"] == both.clock() + 30 * 60


def test_old_entries_go_and_blocks_stay(both):
    both.a.change(PHONE, "kim", 30)
    both.a.change(TV, "kim")
    both.clock.now += blocked.KEEP_SECONDS + 3600
    both.a.change(SERVER, "kim")
    assert set(both.a.read()) == {TV, SERVER}


def test_there_is_room_for_so_many_and_no_more(both, monkeypatch):
    monkeypatch.setattr(blocked, "MOST", 2)
    both.a.change(PHONE, "kim")
    both.a.change(TV, "kim", 30)
    with pytest.raises(blocked.Full):
        both.a.change(SERVER, "kim")
    both.a.change(PHONE, "kim", 30)  # this one is in it already
    both.a.change(TV, "kim", allowed=True)
    both.a.change(SERVER, "kim")
    assert both.blocked()[0] == {PHONE, SERVER}


# ---- the watch service, the timeline, the page and the command


@pytest.fixture
def watching(both, monkeypatch):
    """The watch service of router a, as far as blocked devices are concerned."""
    started = []
    monkeypatch.setattr(live, "start", started.append)
    monkeypatch.setattr(live, "KEPT", both.a.kept)
    monkeypatch.setattr(live, "RUN", both.a.running)
    watch = SimpleNamespace(heard=None, blocked_due={})

    def step(theirs="same", seconds=1):
        both.clock.now += seconds
        started.clear()
        now = both.clock()
        mine = {"blocked": blocked.identity(both.a.read())}
        watch.heard = {"at": now, "blocked": mine["blocked"] if theirs == "same" else theirs}
        live.Watch.look_after_blocked(watch, mine, now)
        return started

    both.a.load()
    return step


def test_the_watch_service_makes_both_lists_the_same(watching):
    assert [watching(theirs="other") for _ in range(3)] == [
        [],
        [],
        [],
    ]  # whoever changed it tells the other one at once
    assert watching(theirs="other", seconds=live.BLOCKED_SECONDS) == ["share-blocked"]
    assert watching(theirs="other", seconds=live.BLOCKED_SECONDS) == []  # not again right away
    assert watching(theirs="other", seconds=live.BLOCKED_AGAIN_SECONDS) == ["share-blocked"]
    assert watching() == []
    assert watching(theirs="other") == []
    for _ in range(3):
        assert watching(theirs=None, seconds=99) == []  # an older version


def test_the_watch_service_loads_the_firewall_when_a_pause_ends_or_something_failed(both, watching):
    both.a.change(PHONE, "kim", 1)
    assert watching(seconds=30) == []
    watching(seconds=31)
    assert watching(seconds=live.BLOCKED_SECONDS) == ["load-blocked"]
    both.a.load()
    assert watching(seconds=99) == []
    both.sets["a"].works = False
    both.a.change(PHONE, "kim")
    watching()
    assert watching(seconds=live.BLOCKED_SECONDS) == ["load-blocked"]


def test_the_watch_service_and_the_timeline_look_after_it_every_second():
    """What is tested above is of no use if nobody calls it."""
    assert "look_after_blocked" in live.Watch.step.__code__.co_names
    called = {n for c in timeline.Timeline.step.__code__.co_consts if hasattr(c, "co_names") for n in c.co_names}
    assert "blocks" in called


def recorder(router, both):
    changes = getattr(both.pair, router).changes
    site = changes.site()
    return timeline.Timeline(router, site, changes.running, changes.kept, lambda: [], both.sets[router])


def test_the_router_where_it_happened_writes_it_down_once(both):
    a, b = recorder("a", both), recorder("b", both)
    a.state, b.state = {}, {}
    a.known[PHONE] = {"name": "phone", "address": "10.10.10.61", "network": "home"}

    def look(one, blocks):
        one.note(both.clock(), one.blocks(both.clock(), blocked.identity(blocks.read())))
        return [(e["kind"], e["mac"], e["by"], e["minutes"]) for e in one.mine.events]

    both.a.change(PHONE, "kim", 30)
    assert look(a, both.a) == [("blocked", PHONE, "kim", 30)]
    assert look(b, both.b) == []
    both.clock.now += 60
    both.b.change(PHONE, "sam", allowed=True)
    assert look(b, both.b) == [("allowed", PHONE, "sam", None)]
    a.state = {}  # after a restart
    assert len(look(a, both.a)) == 1
    assert a.mine.events[0]["name"] == "phone"
    for event in a.mine.events + b.mine.events:
        assert event_text.text({**event, "router": "a"}) != event["kind"]  # it has words


@pytest.fixture
def service(both, monkeypatch):
    monkeypatch.setattr(control.health, "kea", lambda *_, **__: {"result": 0, "arguments": {"leases": both.leases()}})
    return Service(both.pair)


def test_on_the_page(service, both):
    assert codes(service.ask("block", "viewer", mac=PHONE)) == {"not-allowed"}
    assert service.ask("block", mac=PHONE.upper().replace(":", "-"), minutes=30) == {"ok": {**DONE, "active": True}}
    assert both.blocked() == ({PHONE}, {PHONE})
    device = {d["mac"]: d for d in service.ask("devices", "viewer")["ok"]}
    assert device[PHONE]["blocked"] == {"until": both.clock() + 1800, "by": "admin"}
    assert device[TV]["blocked"] is None
    assert service.ask("allow", mac=PHONE) == {"ok": {**DONE, "active": True}}
    assert both.blocked() == (set(), set())


@pytest.mark.parametrize(
    "given, where",
    [
        ({}, "mac"),
        ({"mac": "phone"}, "mac"),
        ({"mac": "01:00:5e:00:00:01"}, "mac"),
        *(({"mac": PHONE, "minutes": m}, "minutes") for m in (0, -5, 1.5, "30", True, blocked.LONGEST_MINUTES + 1)),
    ],
)
def test_what_makes_no_sense_is_refused(service, both, given, where):
    assert [p["where"] for p in service.ask("block", **given)["problems"]] == [where]
    assert both.a.read() == {}


def test_a_device_that_is_not_here_can_be_found_and_allowed_again(service, both):
    kept = {
        "02:00:00:00:00:70": {"name": "old-pc", "address": "10.10.10.70", "network": "home", "last": 5, "here": False},
        PHONE: {"name": "phone", "address": "10.10.10.61", "network": "home", "last": 9, "here": True},
    }
    (both.a.kept / "devices.json").write_text(json.dumps(kept))
    both.a.change("02:00:00:00:00:71", "kim")  # nobody has ever seen this one
    found = {d["mac"]: d for d in service.ask("devices")["ok"] if d["mac"]}
    assert found["02:00:00:00:00:70"]["gone"] and found["02:00:00:00:00:70"]["name"] == "old-pc"
    assert found["02:00:00:00:00:71"]["gone"] and found["02:00:00:00:00:71"]["blocked"]
    assert "gone" not in found[PHONE]
    assert len([d for d in service.ask("devices")["ok"] if d["mac"] == PHONE]) == 1


def test_the_page_says_when_there_is_no_room(service, monkeypatch):
    monkeypatch.setattr(blocked, "MOST", 0)
    assert codes(service.ask("block", mac=PHONE)) == {"too-many-blocked"}


def test_the_command(both, monkeypatch, capsys):
    monkeypatch.setattr(__main__, "this_router", lambda: "a")
    monkeypatch.setattr(__main__.change, "Changes", lambda router: both.pair.a.changes)
    assert __main__.main(["block", PHONE, "--minutes", "30"]) == 0
    assert both.blocked() == ({PHONE}, {PHONE})
    assert PHONE in capsys.readouterr().out
    both.sets["a"].sets = {}
    assert __main__.main(["load-blocked"]) == 0
    assert both.sets["a"].now() == {PHONE}
    assert __main__.main(["share-blocked"]) == 0
    assert __main__.main(["allow", PHONE]) == 0
    assert both.blocked() == (set(), set())
    assert __main__.main(["block", "nonsense"]) == 1
    both.sets["a"].works = False
    assert __main__.main(["load-blocked"]) == 1


def test_a_change_of_the_settings_keeps_the_blocks(both, raw):
    """The firewall's table is made anew then, with empty sets."""
    both.a.change(PHONE, "kim")
    both.sets["a"].sets = {}
    applier = change.apply.Applier("a", both.pair.a.root, both.sets["a"])
    applier.act("load-blocked", {}, load(raw))
    assert both.sets["a"].now() == {PHONE}


def test_the_sets_are_there_from_the_start(raw):
    for routers in (1, 2):
        text = firewall.table(settings.load(json.dumps({**raw, "routers": routers})), "a")
        assert {"blocked", "blocked4", "blocked6"} <= set(re.findall(r"^  set (\w+) \{", text, re.M))
        for name in ("blocked4", "blocked6"):  # or an address would stay there for good
            assert re.search(rf"^  set {name} .*flags dynamic,timeout; timeout {firewall.LEARNED_SECONDS}s", text, re.M)
