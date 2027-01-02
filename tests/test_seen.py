"""Which addresses each device uses: what the firewall notes, what is kept, and what both routers know."""

import ipaddress
import json
import os
from types import SimpleNamespace

import pytest
from conftest import load
from nft import Packet, run
from test_change import Pair
from test_control import Service

from routemox import control, live, seen
from routemox.generate import firewall
from routemox.seen import Seen

NOW = 1_800_000_000
PHONE, TV, ROUTER, LEFT = (f"02:00:00:00:00:{n}" for n in ("61", "62", "01", "64"))
GLOBAL = "2001:db8:0:1:a:b:c:d"
BLOCKS = {"home": {"2001:db8:0:1::/64": None}, "devices": {"2001:db8:0:2::/64": None}}


class Nft:
    """The sets of the firewall: {name: [(MAC address, address, seconds since then)]}"""

    def __init__(self, **sets):
        self.sets, self.works = sets, True

    def __call__(self, *command, **_):
        assert command[:5] == ("nft", "--json", "list", "set", "inet")
        elem = [
            {"elem": {"val": {"concat": [mac, address]}, "expires": firewall.SEEN_SECONDS - ago}}
            for mac, address, ago in self.sets.get(command[-1], ())
        ]
        shown = {"nftables": [{"metainfo": {}}, {"set": {"name": command[-1], **({"elem": elem} if elem else {})}}]}
        return SimpleNamespace(returncode=0 if self.works else 1, stdout=json.dumps(shown) if self.works else "")


def used(network="home", **addresses):
    return {network: {a.replace("_", ":"): at for a, at in addresses.items()}}


# ---- the firewall


def noted(site, **packet):
    p = Packet(**packet)
    assert run(firewall.table(site, "a"), "seen", p) is None  # it only looks
    return p.noted


@pytest.mark.parametrize(
    ("packet", "expected"),
    [
        ({"src": "10.10.10.61", "dst": "203.0.113.9"}, ["seen4_untagged"]),
        ({"src": "10.10.10.61", "dst": "203.0.113.9", "state": "established"}, []),
        ({"src": "192.168.7.1", "dst": "203.0.113.9"}, []),  # of no network here
        ({"src": "2001:db8::61", "dst": "2001:db8:ffff::9"}, ["seen6_untagged"]),
        ({"src": "2001:db8::61", "dst": "2001:db8:ffff::9", "state": "established"}, []),
        ({"src": "2001:db8::61", "dst": "2001:db8:ffff::9", "back": "vlan20"}, []),  # an address of another network
        ({"src": "2001:db8::61", "dst": "fe80::1", "state": "untracked"}, ["seen6_untagged"]),  # neighbor discovery
        ({"src": "fe80::61", "dst": "fe80::1", "state": "untracked"}, []),
    ],
)
def test_the_firewall_notes_the_addresses_of_new_connections(site, packet, expected):
    assert noted(site, iif="untagged", mac=PHONE, **packet) == expected


@pytest.mark.parametrize(
    ("iif", "target", "expected"),
    [
        ("inside", "2001:db8::61", ["seen6_untagged"]),  # without VLANs, the card itself
        ("vlan20", "fd00::61", ["seen6_20"]),
        ("vlan20", "fe80::61", []),
        ("wan", "2001:db8::61", []),
    ],
)
def test_the_question_whether_an_address_is_free_shows_it_before_its_first_use(site, iif, target, expected):
    asks = {"src": "::", "dst": "ff02::1:ff00:61", "proto": "icmpv6", "icmp": "nd-neighbor-solicit"}
    assert noted(site, iif=iif, mac=PHONE, target=target, state="untracked", **asks) == expected


def test_each_network_has_room_of_its_own(site):
    """A guest that uses very many addresses must not hide what the devices at home do."""
    names = [name for n in site.networks.values() for name in firewall.seen_sets(n).values()]
    text = firewall.table(site, "a")
    assert len(names) == len(set(names)) and all(f"set {name} {{" in text for name in names)


def test_only_addresses_of_devices_in_that_network_count(site):
    home, devices = site.networks["home"], site.networks["devices"]
    local = [str(n.local_ipv6[0xABC]) for n in (home, devices)]
    nft = Nft(
        seen4_untagged=[(PHONE, "10.10.10.61", 100), (ROUTER, str(home.router("b")), 1)],
        seen6_untagged=[
            (PHONE, GLOBAL, 50),
            (PHONE, "2001:db8:0:2::61", 5),  # asked about, and a block of another network
            (PHONE, "2606:4700::1111", 5),
            (ROUTER, str(home.gateway_ipv6), 1),
            (ROUTER, "2001:db8:0:1::2", 1),
        ],
        seen6_20=[(TV, local[1], 5), (TV, local[0], 5)],
    )
    assert sorted(seen.remembered(site, BLOCKS, nft, NOW)) == [
        (PHONE, "home", "10.10.10.61", NOW - 100),
        (PHONE, "home", GLOBAL, NOW - 50),
        (TV, "devices", local[1], NOW - 5),
    ]
    assert GLOBAL not in str(seen.remembered(site, {}, nft, NOW))  # nobody knows yet whose block that is
    nft.works = False
    assert seen.remembered(site, BLOCKS, nft, NOW) == []


# ---- what is kept


def test_an_address_stays_for_two_days(site, tmp_path):
    here, nft = Seen(tmp_path / "kept", tmp_path / "run"), Nft(seen6_untagged=[(PHONE, GLOBAL, 0)])
    look = lambda now: here.look(site, BLOCKS, nft, now)  # noqa: E731
    assert look(NOW) == {PHONE: {"home": {GLOBAL: NOW}}}
    nft.sets = {"seen6_20": [(PHONE, "2001:db8:0:2::61", 10)]}  # in another network now
    later = look(NOW + 1000)[PHONE]
    assert seen.ipv6(later) == [
        {"address": "2001:db8:0:2::61", "network": "devices", "last_seen": NOW + 990},
        {"address": GLOBAL, "network": "home", "last_seen": NOW},
    ]
    nft.sets = {}
    assert look(NOW + seen.KEEP_SECONDS) == {PHONE: {"devices": {"2001:db8:0:2::61": NOW + 990}}}
    assert look(NOW + 2 * seen.KEEP_SECONDS) == {} and here.read() == {}


def test_a_restart_loses_little_and_the_disk_is_written_now_and_then(site, tmp_path):
    kept, nft = tmp_path / "kept", Nft(seen6_untagged=[(PHONE, GLOBAL, 0)])
    kept.mkdir()
    here = Seen(kept, tmp_path / "run")
    here.look(site, BLOCKS, nft, NOW)
    for after, written in ((seen.SAVE_SECONDS - 1, False), (seen.SAVE_SECONDS, True)):
        os.utime(kept / seen.NAME, (NOW, NOW))
        here.look(site, BLOCKS, nft, NOW + after)
        assert ((kept / seen.NAME).stat().st_mtime != NOW) is written
    again = Seen(kept, tmp_path / "empty")  # /run after a start
    assert list(again.read()) == [PHONE]
    assert list(again.look(site, BLOCKS, Nft(), NOW + 700)) == [PHONE]


def test_a_full_disk_stops_nothing(site, tmp_path):
    (tmp_path / "kept").write_text("a file where the folder should be")
    here = Seen(tmp_path / "kept", tmp_path / "run")
    assert list(here.look(site, BLOCKS, Nft(seen6_untagged=[(PHONE, GLOBAL, 0)]), NOW)) == [PHONE]


def test_what_is_forged_in_one_network_changes_nothing_in_another_one():
    many = {str(ipaddress.ip_address("2001:db8::") + i): NOW - i for i in range(100, 200)}
    guests = {f"02:00:00:01:{i // 256:02x}:{i % 256:02x}": used("guest", fd00__1=NOW - i) for i in range(seen.MOST + 5)}
    found = seen.current(
        {PHONE: {"guest": many, **used(fd00__7=NOW - 5000)}, TV: used(fd00__8=NOW - 9000), **guests}, NOW
    )
    assert list(found[PHONE]["guest"]) == list(many)[: seen.MOST_ADDRESSES]
    assert found[PHONE]["home"] == {"fd00::7": NOW - 5000} and found[TV] == used(fd00__8=NOW - 9000)
    assert sum("guest" in networks for networks in found.values()) == seen.MOST


def test_a_clock_that_was_ahead_keeps_nothing_longer():
    assert seen.current({PHONE: used(fd00__1=NOW + 9_000_000)}, NOW) == {PHONE: used(fd00__1=NOW)}


@pytest.mark.parametrize(
    "damaged",
    [
        [],
        None,
        {"phone": used(fd00__1=NOW)},
        {PHONE: []},
        {PHONE: {"home": None}},
        {PHONE: used(fd00__1="yesterday")},
        {PHONE: used(fd00__1=float("nan"))},
        {PHONE: used(nonsense=NOW)},
        {PHONE: used(fd00__0001=NOW)},  # not in its only right form, so it could be there twice
        {PHONE: used()},
    ],
)
def test_what_is_damaged_does_not_count(damaged):
    assert seen.merge(damaged, {TV: used(fd00__2=NOW)}) == {TV: used(fd00__2=NOW)}


def test_a_device_that_left_is_not_here_for_longer_than_its_lease(site):
    """Without a lease, its last connections count. But a phone that left made them while it still had one."""
    lease = site.networks["home"].lease_minutes * 60
    networks = used(fd00__1=NOW - 60)
    assert seen.here(site, networks, NOW)["network"] == "home"  # it never had a lease
    assert seen.here(site, networks, NOW, renewed=NOW - lease) is None  # it has just ended
    assert seen.here(site, networks, NOW, renewed=NOW - 2 * lease)  # it uses the network without one
    assert seen.here(site, networks, NOW + lease) is None
    assert seen.here(site, used("gone", fd00__1=NOW), NOW) is None and seen.here(site, {}, NOW) is None


# ---- both routers


@pytest.fixture
def both(tmp_path, raw):
    pair = Pair(tmp_path, raw)
    pair.lists = {name: Seen(r.changes.kept, r.changes.running) for name, r in (("a", pair.a), ("b", pair.b))}
    return pair


def test_the_other_router_learns_what_it_did_not_see(both):
    now = both.clock()
    a, b = both.lists["a"], both.lists["b"]
    a.add({PHONE: used(fd00__1=now - 50)}, now)
    b.add({PHONE: used(fd00__1=now - 90), TV: used(fd00__2=now - 10)}, now)
    assert a.tell(both.a.changes.partner, now)
    expected = {PHONE: used(fd00__1=now - 50), TV: used(fd00__2=now - 10)}
    assert a.read() == b.read() == expected


def test_clocks_that_differ_do_not_matter():
    theirs = seen.shift({PHONE: used(fd00__1=NOW - 50)}, NOW)
    assert seen.shift(theirs, NOW + 500) == {PHONE: used(fd00__1=NOW + 450)}


def test_an_older_version_does_not_know_the_question(both):
    def partner(verb, given):
        raise OSError

    assert both.lists["a"].tell(partner, NOW) is False


@pytest.mark.parametrize(
    ("role", "theirs", "lease", "starts"),
    [("MASTER", True, 240, 2), ("MASTER", True, 5, 5), ("MASTER", None, 240, 0), ("BACKUP", True, 240, 0)],
)
def test_the_other_router_gets_the_list_before_a_device_would_seem_gone(raw, monkeypatch, role, theirs, lease, starts):
    raw["networks"]["home"]["lease_minutes"] = lease
    w, started = live.Watch("a", load(raw)), []
    monkeypatch.setattr(live, "start", started.append)
    for now in range(1000, 1000 + live.SEEN_AGAIN_SECONDS + 1, 10):
        w.heard = {"at": now, "seen": theirs}
        w.look_after_seen({"role": role}, now)
    assert started == ["share-seen"] * starts


# ---- on the page


@pytest.fixture
def service(both, monkeypatch):
    lease = {"hw-address": PHONE, "ip-address": "10.10.10.61", "subnet-id": 4095, "hostname": "phone"}
    lease |= {"cltt": both.clock() - 60, "valid-lft": 9999}
    monkeypatch.setattr(control.health, "kea", lambda *_, **__: {"result": 0, "arguments": {"leases": [lease]}})
    return Service(both)


def test_a_device_without_a_lease_is_shown_while_it_uses_the_network(service, both):
    now, home = both.clock(), service.changes.site().networks["home"]
    lease = home.lease_minutes * 60
    both.lists["a"].add(
        {
            PHONE: {"home": {"fd00::1": now - 9, "10.10.10.61": now}},
            TV: {"home": {"fd00::2": now - 5, "10.10.10.62": now - 7}},
            ROUTER: {"home": {"fd00::3": now - lease}},  # too long ago
            LEFT: {"home": {"fd00::4": now - 60}},
        },
        now,
    )
    left = {"name": "tablet", "address": "10.10.10.64", "network": "home", "last": now - lease - 1, "here": False}
    (both.a.changes.kept / "devices.json").write_text(json.dumps({LEFT: left}))
    found = {d["mac"]: d for d in service.ask("devices", "viewer")["ok"] if d["mac"]}
    assert ROUTER not in found
    assert found[LEFT]["gone"] and "unleased" not in found[LEFT]
    assert [a["address"] for a in found[PHONE]["ipv6"]] == ["fd00::1"] and "unleased" not in found[PHONE]
    tv = found[TV]
    assert (tv["address"], tv["network"], tv["seen"], tv["unleased"]) == ("10.10.10.62", "home", now - 5, True)
    assert "gone" not in tv and tv["blocked"] is None


@pytest.mark.parametrize(("network", "address"), [("home", "10.10.10.64"), ("devices", None)])
def test_an_old_address_is_shown_only_in_its_own_network(service, both, network, address):
    now = both.clock()
    left = {"name": "tablet", "address": "10.10.10.64", "network": "home", "last": now - 9 * 86400, "here": False}
    (both.a.changes.kept / "devices.json").write_text(json.dumps({LEFT: left}))
    both.lists["a"].add({LEFT: {network: {"fd00::4": now}}}, now)
    [found] = [d for d in service.ask("devices", "viewer")["ok"] if d["mac"] == LEFT]
    assert (found["network"], found["address"], found["unleased"]) == (network, address, True)
