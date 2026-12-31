"""Both routers active at once: which one gives up, and when it comes back."""

import collections
import json
import random
import time

import pytest

from routemox import apart, health, live, settings
from routemox.generate import failover


@pytest.mark.parametrize(
    ("mine", "theirs", "a_gives_up"),
    [(0, 8, True), (8, 0, False), (2, 3, True), (3, 2, False), (5, 5, False), (0, 0, False)],
)
def test_the_one_that_reaches_fewer_devices_gives_up(mine, theirs, a_gives_up):
    long = apart.WAIT_SECONDS
    assert apart.gives_up("a", mine, theirs, long) == a_gives_up
    assert apart.gives_up("b", theirs, mine, long) != a_gives_up  # never both, never neither
    assert not apart.gives_up("a", mine, theirs, 1)  # a handover looks like this for a moment


def test_without_a_number_only_one_of_them_gives_up():
    assert not apart.gives_up("b", None, 3, 60)
    assert not apart.gives_up("b", 3, None, 5)
    assert apart.gives_up("b", 3, None, 60)
    assert not apart.gives_up("a", 3, None, 60)


MAC, KEY = bytes.fromhex("020000000001"), b"a key only our routers have"
MODEM = "192.168.100.1"


def test_the_sign_is_an_ordinary_question_with_something_behind_it():
    frame = apart.sign(MAC, MODEM, "b", 7, KEY, 1000)
    assert len(frame) == 60  # the smallest a network card sends, so it arrives as it was sent
    assert frame[12:14] == b"\x08\x06"
    assert apart.read_sign(frame, MAC, KEY, 1000) == ("b", 7)
    assert apart.read_sign(apart.sign(MAC, MODEM, "a", None, KEY, 1000), MAC, KEY, 1060) == ("a", None)


def test_nobody_else_can_give_the_sign():
    """A neighbor on the same provider may run Routemox too."""
    frame = apart.sign(MAC, MODEM, "b", 7, KEY, 1000)
    assert apart.read_sign(apart.sign(MAC, MODEM, "b", 7, b"another key", 1000), MAC, KEY, 1000) is None
    assert apart.read_sign(frame, bytes(6), KEY, 1000) is None  # another internet MAC
    assert apart.read_sign(frame, MAC, KEY, 1000 + 600) == ("b", 7)  # the hosts' clocks may differ
    assert apart.read_sign(frame, MAC, KEY, 1000 + 2 * 3600) is None  # sent again later
    assert apart.read_sign(frame[:45] + b"\0" + frame[46:], MAC, KEY, 1000) is None
    assert apart.read_sign(frame[:42].ljust(60, b"\0"), MAC, KEY, 1000) is None
    assert apart.read_sign(b"", MAC, KEY, 1000) is None


class Wire:
    def __init__(self, *frames):
        self.frames = list(frames)

    def getsockname(self):
        return ("wan", 0, 0, 1, MAC)

    def send(self, frame):
        self.frames.append(frame)  # everything comes back, as from a faulty switch

    def recv(self, _):
        if not self.frames:
            raise BlockingIOError
        return self.frames.pop()


def test_a_router_does_not_mistake_its_own_sign_for_the_other_ones(tmp_path):
    (tmp_path / "key").write_bytes(KEY)
    rival = apart.Rival("a", tmp_path / "key")
    rival.socket = Wire()
    assert rival.look(1000, MODEM, 4) == (False, None)
    rival.socket = Wire(apart.sign(MAC, MODEM, "b", 7, KEY, 1000))
    assert rival.look(1001, MODEM, 4) == (True, 7)
    rival.socket = Wire()
    assert rival.look(1003, MODEM, 4) == (True, 7)
    assert rival.look(1010, MODEM, 4) == (False, None)


def test_only_inside_devices_are_asked_and_never_the_routers(site):
    home, guest = site.networks["home"], site.networks["guest"]
    leases = [
        {"ip-address": str(home.subnet[20]), "cltt": 0, "valid-lft": 2000, "state": 0},
        {"ip-address": str(home.subnet[21]), "cltt": 0, "valid-lft": 10, "state": 0},  # over
        {"ip-address": str(home.subnet[22]), "cltt": 0, "valid-lft": 2000, "state": 1},  # declined
    ]
    neighbors = [{"dst": str(a)} for a in (guest.subnet[9], home.gateway, home.router("b"), "203.0.113.1")]
    found = apart.devices(site, leases, neighbors, 1000)
    reserved = {str(r.address) for r in site.reservations}
    everyone = {a for addresses in found.values() for a in addresses}
    assert everyone == reserved | {str(home.subnet[20]), str(guest.subnet[9])}
    assert str(guest.subnet[9]) in found["guest"]


def test_a_reservation_for_a_name_only_is_no_address_to_ask(raw):
    fixed = apart.devices(settings.check(raw), [], [], 1000)
    raw["reservations"].append({"name": "phone", "mac": "02:00:00:00:00:77", "network": "home"})
    assert apart.devices(settings.check(raw), [], [], 1000) == fixed


# ---- both routers together, with keepalived, the cables and the devices made up


class World:
    """Two real watch services. keepalived is a few lines: the group is active after 4 seconds without hearing the
    other router, and of two active ones the higher priority stays."""

    def __init__(self, site, monkeypatch, tmp_path, seed=0):
        self.random = random.Random(seed)  # noqa: S311
        self.now = 1_800_000_000
        self.inside = self.link = self.internet = self.vrrp = True
        self.up = {"a": True, "b": True}
        self.broken = set()  # their health check fails
        self.reach = {"a": 9, "b": 9}
        self.role = {"a": "MASTER", "b": "BACKUP"}
        self.hold = {"a": 0, "b": 0}
        self.dhcp = {"a": True, "b": True}
        self.quiet = {"a": 0, "b": 0}
        self.told, self.signs, self.timer = {}, {}, {"a": 0, "b": 0}
        self.watch = {r: live.Watch(r, site) for r in "ab"}
        self.current = None
        for r in "ab":
            monkeypatch.setattr(self.watch[r].rival, "look", self.look)
        monkeypatch.setattr(live, "held", lambda: self.hold[self.current])
        monkeypatch.setattr(live, "hold", lambda value: self.hold.update({self.current: value}))
        monkeypatch.setattr(live, "run", self.run)
        monkeypatch.setattr(live, "recall", lambda name: None)
        monkeypatch.setattr(live.health, "kea", self.kea)
        monkeypatch.setattr(live.apart, "look_inside", self.look_inside)

    def other(self, r):
        return "b" if r == "a" else "a"

    def look(self, now, address, reach):
        if self.internet:
            self.signs[self.current] = (now, reach)
        at, theirs = self.signs.get(self.other(self.current), (0, None))
        there = self.internet and now - at <= apart.SEEN_SECONDS
        return there, theirs if there else None

    def look_inside(self, *_):
        r = self.current
        return self.reach[r], 20, self.inside and self.up[self.other(r)]

    def run(self, *command, **_):
        if command[-1] == live.DHCP:
            self.dhcp[self.current] = "start" in command
            assert "--no-block" in command  # the other router would think that this one is silent

    def kea(self, command, **_):
        self.quiet[self.current] = self.now + live.QUIET_SECONDS if command == "dhcp-disable" else 0

    def keepalived(self, r):
        rival = self.other(r)
        hears = self.vrrp and self.inside and self.up[rival] and self.role[rival] == "MASTER"
        priority = {x: failover.PRIORITY[x] + 10 * self.hold[x] for x in "ab"}
        if self.hold[r] == failover.ASIDE or r in self.broken:
            self.role[r], self.timer[r] = "FAULT", 0
        elif self.role[r] == "MASTER":
            if hears and priority[rival] > priority[r]:
                self.role[r], self.timer[r] = "BACKUP", 0
        else:
            self.role[r] = "BACKUP"
            self.timer[r] = 0 if hears else self.timer[r] + 1
            if self.timer[r] >= 4:
                self.role[r] = "MASTER"

    def seconds(self, count):
        """Returns how often each number of routers was active."""
        seen = collections.Counter()
        for _ in range(count):
            self.now += 1
            for r in self.random.sample("ab", 2):
                if not self.up[r]:
                    self.role[r] = "off"
                    continue
                self.current, rival, w = r, self.other(r), self.watch[r]
                self.keepalived(r)
                w.heard = {**self.told[rival], "at": self.now} if self.link and rival in self.told else w.heard
                mine = {"role": self.role[r], "reach": w.both["reach"] if w.both else w.reach}
                mine["failed"] = [live.GAVE_UP] if w.given_up else []
                self.told[r] = mine
                w.look_after_both(mine, self.now)
                w.look_after_dhcp(mine, self.now)
            if not self.up["a"]:
                self.told.pop("a", None)
            if not self.up["b"]:
                self.told.pop("b", None)
            seen[sum(role == "MASTER" for role in self.role.values())] += 1
        return seen

    def active(self):
        return [r for r in "ab" if self.role[r] == "MASTER"]


@pytest.fixture
def world(site, monkeypatch, tmp_path):
    return lambda seed=0: World(site, monkeypatch, tmp_path, seed)


@pytest.mark.parametrize("link", [True, False])
@pytest.mark.parametrize("first", ["a", "b"])
@pytest.mark.parametrize("cut_off", ["a", "b"])
@pytest.mark.parametrize("asleep", range(0, 10, 3))
def test_an_inside_cable_out_leaves_exactly_the_right_router_active(world, link, first, cut_off, asleep):
    """However many devices are asleep. The first design let both give up when most of them were (found in a review)."""
    w = world(asleep)
    w.role = {r: "MASTER" if r == first else "BACKUP" for r in "ab"}
    w.reach = {r: 0 if r == cut_off else 9 - asleep for r in "ab"}
    w.inside, w.link = False, link
    w.seconds(25)
    right = [w.other(cut_off)] if asleep < 9 else w.active()  # nobody answers at all: either one
    seen = w.seconds(3600)
    assert w.active() == right
    assert len(w.active()) == 1
    assert seen[0] == 0
    # without the link, the other one must look now and then whether it is needed
    assert seen[2] <= (0 if link else 3600 / 300 * 8 + 10)
    # its DHCP server would keep the other one's from answering
    assert w.dhcp == {right[0]: True, w.other(right[0]): False}
    # the cable is back
    w.inside, w.link = True, True
    w.reach = dict.fromkeys("ab", 9)
    assert w.seconds(120)[0] == 0
    assert w.active() == right
    assert w.role[w.other(right[0])] == "BACKUP"
    assert w.dhcp == {"a": True, "b": True}


@pytest.mark.parametrize("seed", range(60))
def test_somebody_is_always_active_whatever_happens(world, seed):
    """Random faults, one after the other, and then everything is mended."""
    w = world(seed)
    choose = w.random
    for _ in range(12):
        w.inside, w.link, w.internet = (choose.random() < 0.6 for _ in range(3))
        w.reach = {r: choose.choice([0, 1, 4, 9]) for r in "ab"}
        w.up = choose.choice([{"a": True, "b": True}] * 3 + [{"a": True, "b": False}, {"a": False, "b": True}])
        w.seconds(20)  # time to notice
        seen = w.seconds(400)
        # with the link and one router gone, the one that had given up needs up to 5 minutes to find out
        alone = sum(w.up.values()) == 1
        assert seen[0] <= (max(apart.LOOK_AGAIN_SECONDS) + 10 if alone else 12), (w.up, w.inside, w.link, w.reach)
        assert w.active()
        for r in "ab":
            w.role[r] = "BACKUP" if w.role[r] == "off" else w.role[r]
    w.inside = w.link = w.internet = True
    w.up, w.reach = dict.fromkeys("ab", True), dict.fromkeys("ab", 9)
    w.seconds(2000)
    assert w.seconds(300) == {1: 300}


def test_one_that_gave_up_helps_out_when_the_other_one_fails(world):
    """Few devices are better served than none."""
    w = world()
    w.inside, w.reach = False, {"a": 3, "b": 9}
    w.seconds(30)
    assert w.active() == ["b"]
    w.broken.add("b")
    w.seconds(20)
    assert w.active() == ["a"]


def test_without_the_link_a_survivor_finds_out_by_itself(world):
    w = world()
    w.inside, w.link, w.reach = False, False, {"a": 3, "b": 9}
    w.seconds(600)
    assert w.active() == ["b"]
    w.up["b"] = False
    w.seconds(max(apart.LOOK_AGAIN_SECONDS) + 20)
    assert w.active() == ["a"]


def test_each_router_counts_only_once(world):
    """Otherwise both could give up, each because of the other one's older number."""
    w = world()
    w.inside, counted = False, collections.Counter()
    real = w.look_inside

    def count(*given):
        counted[w.current] += 1
        return real(*given)

    live.apart.look_inside = count
    w.seconds(apart.WAIT_SECONDS + 3)
    assert set(counted.values()) == {1}


def test_a_survivor_that_had_given_up_takes_over_soon(world):
    w = world()
    w.inside, w.reach = False, {"a": 3, "b": 9}
    w.seconds(30)
    assert w.active() == ["b"]
    w.up["b"] = False
    w.seconds(20)
    assert w.active() == ["a"]


@pytest.mark.parametrize("night", [{"a": 3, "b": 2}, {"a": 0, "b": 0}])
def test_the_right_router_takes_over_when_the_devices_wake_up(world, night):
    """At night the one that is cut off may reach more, if only on its own host."""
    w = world()
    w.inside, w.reach = False, dict(night)
    w.seconds(600)
    assert w.active() == ["a"]
    w.reach["b"] = 12
    w.seconds(90)
    assert w.active() == ["b"]
    assert w.dhcp == {"a": False, "b": True}
    assert w.seconds(3600) == {1: 3600}


@pytest.mark.parametrize("link", [True, False])
def test_devices_that_come_and_go_do_not_bring_the_loser_back(world, link):
    w = world()
    w.inside, w.link, w.reach = False, link, {"a": 3, "b": 9}
    w.seconds(30)
    seen = collections.Counter()
    for _ in range(720):
        w.reach["a"] = w.random.choice([2, 3, 4])
        seen += w.seconds(5)
    assert w.active() == ["b"]
    assert seen[0] == 0
    # without the link it looks every 5 minutes, and is active for a few seconds then
    assert seen[2] <= (0 if link else 3600 / 300 * 8 + 10)


@pytest.mark.parametrize("link", [True, False])
def test_lost_vrrp_alone_does_not_repeat_for_ever(world, link):
    """The routers reach each other, but the switch swallows VRRP."""
    w = world()
    w.vrrp, w.link = False, link
    seen = w.seconds(2 * 3600)
    assert seen[0] == 0
    assert seen[2] < 120


def test_a_cable_that_comes_out_twice_does_not_keep_the_router_out(world):
    w = world()
    for _ in range(3):
        w.inside, w.reach = False, {"a": 0, "b": 9}
        w.seconds(30)
        assert w.role == {"a": "FAULT", "b": "MASTER"}
        w.inside, w.reach = True, {"a": 9, "b": 9}
        w.seconds(20)
        assert w.role == {"a": "BACKUP", "b": "MASTER"}


def test_alone_and_cut_off_it_only_gives_way(world):
    """The other router is off, or everything is unplugged. Being active must not end: the devices may be asleep."""
    w = world()
    w.up["b"], w.reach["a"] = False, 0
    assert w.seconds(600) == {1: 600}
    assert w.hold["a"] == failover.ALONE
    w.reach["a"] = 1
    w.seconds(10)
    assert w.hold["a"] == 0
    # everything unplugged: both are active, each for nobody. The one with devices stays when they meet again
    w = world()
    w.inside = w.link = w.internet = False
    w.reach = {"a": 0, "b": 9}
    w.seconds(30)
    assert w.active() == ["a", "b"]
    w.inside = w.link = w.internet = True
    w.seconds(5)
    assert w.active() == ["b"]


def test_a_change_of_settings_is_left_alone(world):
    w = world()
    w.up["b"], w.reach["a"], w.hold["a"] = False, 0, failover.STAY
    w.seconds(20)
    assert w.hold["a"] == failover.STAY


@pytest.mark.parametrize("active", ["a", "b"])
def test_only_one_dhcp_server_answers_without_the_link(world, active):
    w = world()
    w.role = {r: "MASTER" if r == active else "BACKUP" for r in "ab"}
    w.link = False
    w.seconds(10)
    for _ in range(60):
        w.seconds(1)
        assert w.quiet[w.other(active)] > w.now
        assert w.quiet[active] == 0
    w.link = True
    w.seconds(3)
    assert w.quiet == {"a": 0, "b": 0}


# ---- the health check of a pair


@pytest.mark.parametrize(
    ("failed", "partner", "steps_aside"),
    [
        ([], None, False),
        (["dns"], {"role": "BACKUP", "failed": []}, True),
        (["dns"], {"role": "MASTER", "failed": []}, True),
        (["dns"], {"role": "BACKUP", "failed": ["dns"]}, False),
        (["dns"], {"role": "FAULT", "failed": []}, False),
        (["dns"], {"role": "BACKUP", "failed": [], "age": 60}, False),
        (["dns"], None, False),
        (["firewall"], None, True),
    ],
)
def test_a_problem_moves_the_role_only_to_a_router_that_is_well(monkeypatch, tmp_path, failed, partner, steps_aside):
    file = tmp_path / "partner.json"
    if partner:
        file.write_text(json.dumps({"at": time.time() - partner.pop("age", 0), **partner}))
    facts = tmp_path / "live.json"
    facts.write_text(json.dumps({"name": "x"}))
    monkeypatch.setattr(health, "FACTS", facts)
    monkeypatch.setattr(health, "failures", lambda checks: failed)
    monkeypatch.setattr(health, "partner", lambda read=health.partner: read(file))
    assert health.main() == int(steps_aside)
