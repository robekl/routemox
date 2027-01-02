"""What a running router decides, without running any command."""

import fcntl
import json
import os
import re
import socket
import threading
import time
from dataclasses import replace
from types import SimpleNamespace

import pytest
from conftest import load

from routemox import __main__, attackers, blocklist, change, download, handover, health, live
from routemox.change import Changes
from routemox.generate import firewall

HOUR = 3600


def order(commands, *wanted):
    return [commands.index(w) for w in wanted]


def test_going_idle_never_copies_the_loss_of_the_internet_side(site):
    commands = live.commands(False, site)
    places = order(commands, ("systemctl", "stop", "conntrackd"), ("networkctl", "down", "wan"))
    places += order(commands, ("systemctl", "start", "conntrackd"))
    assert places == sorted(places)


def test_becoming_active_restores_connections_before_the_internet_side_is_up(site):
    commands = live.commands(True, site)
    assert commands.index(("conntrackd", "-c")) < commands.index(("networkctl", "up", "wan"))


def test_a_router_on_its_own_does_not_use_conntrackd(raw):
    alone = load({**raw, "routers": 1})
    assert not any("conntrackd" in c for active in (True, False) for c in live.commands(active, alone))


def test_only_the_active_router_announces_ipv6(site):
    assert ("systemctl", "start", "radvd") in live.commands(True, site)
    assert ("systemctl", "stop", "radvd") in live.commands(False, site)


class Ran(list):
    """The commands that were run, which of them fail, and what they print."""

    def __init__(self):
        self.failing, self.says = [], {}


@pytest.fixture
def calls(tmp_path, monkeypatch):
    monkeypatch.setattr(live, "RUN", tmp_path / "run")
    monkeypatch.setattr(live, "RADVD", tmp_path / "radvd.conf")

    def run(*command, seconds=30):
        ran.append(command)
        failed = command in ran.failing
        return type("Done", (), {"returncode": int(failed), "stdout": ran.says.get(command[0], ""), "stderr": ""})

    ran = Ran()
    monkeypatch.setattr(live, "run", run)
    monkeypatch.setattr(live, "KEPT", tmp_path / "kept")
    monkeypatch.setattr(live, "HOLD_FILE", str(tmp_path / "hold"))
    monkeypatch.setattr(live.health, "firewall", lambda: True)
    monkeypatch.setattr(live, "Changes", lambda router: Changes(router, root=tmp_path))
    return ran


def test_the_same_state_twice_does_nothing_the_second_time(site, calls):
    live.changed("BACKUP", site)
    assert calls
    calls.clear()
    live.changed("BACKUP", site)
    assert calls == []


@pytest.fixture
def nft(calls, monkeypatch):
    """The set with the gateways' cards, as the firewall keeps it"""

    def run(*command, **_):
        if command[0] == "nft" and "--json" in command:
            return SimpleNamespace(returncode=0, stdout=json.dumps({"nftables": [{}, {"set": {"elem": sorted(kept)}}]}))
        if command[0] == "nft":
            calls.append(command)
            kept.clear()
            kept.update(re.findall(r'"(\w+)"', command[1]))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    kept = set()
    monkeypatch.setattr(live, "run", run)
    return kept


def test_only_the_idle_router_ignores_what_is_sent_to_the_gateways(site, nft):
    cards = {n.gateway_interface for n in site.networks.values()} | {
        n.gateway_interface_ipv6 for n in site.ipv6_networks
    }
    for role in ("BACKUP", "MASTER", "BACKUP", "FAULT"):
        live.changed(role, site)
        assert nft == (set() if role == "MASTER" else cards)


def test_the_new_active_router_does_not_wait_for_an_earlier_change(site, nft, monkeypatch):
    live.changed("BACKUP", site)
    with (live.RUN / "changing").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        active = threading.Thread(target=live.changed, args=("MASTER", site), daemon=True)
        active.start()
        active.join(0.5)
        assert active.is_alive() and nft == set()
    active.join(10)
    assert not active.is_alive()


def test_a_change_to_idle_that_is_still_going_on_never_has_the_last_word(site, nft, monkeypatch):
    """keepalived says "idle" and right after it "active". The first call has read its role already."""
    run, at_nft, go_on, stopping, stop = live.run, *(threading.Event() for _ in range(4))

    def slow(*command, **more):
        if threading.current_thread() is idle:
            if command[0] == "nft":
                at_nft.set()
                assert go_on.wait(10)
            else:
                stopping.set()
                assert stop.wait(10)
        return run(*command, **more)

    monkeypatch.setattr(live, "run", slow)
    idle, active = (threading.Thread(target=live.changed, args=(s, site), daemon=True) for s in ("BACKUP", "MASTER"))
    idle.start()
    assert at_nft.wait(10)
    active.start()
    active.join(0.3)
    go_on.set()
    assert stopping.wait(10)  # from here on, the first call may take long
    active.join(0.5)
    assert active.is_alive() and nft == set()
    stop.set()
    for one in (idle, active):
        one.join(10)
    assert nft == set() and (live.RUN / "done").read_text() == "MASTER"


def test_the_role_counts_that_is_there_when_its_turn_comes(site, nft):
    live.changed("BACKUP", site)
    with (live.RUN / "gateways").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        waiting = threading.Thread(target=live.take, args=(site,), daemon=True)
        waiting.start()
        waiting.join(0.3)
        assert waiting.is_alive()
        (live.RUN / "role").write_text("MASTER")
    waiting.join(10)
    assert nft == set()


def test_the_active_router_tries_again_and_says_it(site, calls, capsys):
    command = ("nft", firewall.standby(site, active=True))
    calls.failing = [command]
    live.RUN.mkdir(parents=True, exist_ok=True)
    (live.RUN / "role").write_text("MASTER")
    live.take(site)
    assert calls == [command] * 2 and capsys.readouterr().out
    calls.clear()
    calls.failing = []
    live.take(site)
    assert calls == [command] and not capsys.readouterr().out


def test_the_internet_side_waits_for_a_hanging_nft_only_twice(site, calls, monkeypatch):
    asked = []

    def run(*command, **_):
        asked.append(command[0])
        return SimpleNamespace(returncode=live.TOOK_TOO_LONG if command[0] == "nft" else 0, stdout="", stderr="")

    monkeypatch.setattr(live, "run", run)
    live.changed("MASTER", site)
    assert asked[:3].count("nft") == asked.count("nft") == 2


@pytest.mark.parametrize(("lone", "asked"), [(False, 2), (True, 0)])
def test_the_watch_service_looks_every_10_seconds(raw, calls, monkeypatch, lone, asked):
    def ends(*_):
        raise Stop

    looked = []
    monkeypatch.setattr(live, "stand_by", looked.append)
    watch = live.Watch("a", load({**raw, "routers": 1}) if lone else load(raw))
    monkeypatch.setattr(watch, "look_after_truth", lambda *_: None)
    monkeypatch.setattr(watch, "internet", ends)
    watch.pings = SimpleNamespace(tick=lambda: None)
    for now in range(1000, 1000 + 2 * live.STANDBY_SECONDS):
        with pytest.raises(Stop):
            watch.step(now)
    assert len(looked) == asked


@pytest.mark.parametrize("role", ["BACKUP", "MASTER"])
def test_a_firewall_that_was_loaded_again_learns_which_router_it_is_on(site, nft, calls, role):
    live.changed(role, site)
    right = set(nft)
    for wrong in (set(), {"gw0"}):
        nft.clear()
        nft.update(wrong)
        live.stand_by(site)
        assert nft == right
    calls.clear()
    live.stand_by(site)
    assert calls == []


def test_nobody_else_says_so_while_the_role_changes(site, nft, calls):
    """What was read before would count after it, and the active router would ignore its devices."""
    live.changed("BACKUP", site)
    nft.clear()
    (live.RUN / "role").write_text("MASTER")  # keepalived has said it, and `changed` waits for its turn
    live.stand_by(site)
    assert nft == set()
    (live.RUN / "role").write_text("BACKUP")
    with (live.RUN / "changing").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        live.stand_by(site)
        assert nft == set()
    live.stand_by(site)
    assert nft


def test_a_router_on_its_own_never_ignores_the_gateways(raw, nft, calls):
    alone = load({**raw, "routers": 1})
    live.changed("BACKUP", alone)
    assert calls == [] and firewall.STANDBY not in firewall.table(alone, "a")


class Stop(Exception):
    pass


@pytest.mark.parametrize("routers, brings_it_up", [(1, True), (2, False)])
def test_only_a_lone_router_makes_itself_active(raw, calls, monkeypatch, routers, brings_it_up):
    watch = live.Watch("a", load({**raw, "routers": routers}))

    def after(*_):
        raise Stop

    monkeypatch.setattr(watch, "internet", after)
    monkeypatch.setattr(watch.pings, "tick", lambda: None)
    with pytest.raises(Stop):
        watch.step(1000)
    assert (("networkctl", "up", "wan") in calls) is brings_it_up


# ---- IPv6 blocks

A, B = "2001:db8:1::/64", "2001:db8:2::/64"


def test_a_block_that_goes_missing_is_kept(site):
    assert live.merge({"home": {A: None}}, {}, 1000) == {"home": {A: None}}


def test_a_replaced_block_is_announced_as_old_for_as_long_as_devices_may_keep_it():
    after = live.merge({"home": {A: None}}, {"home": B}, 1000)
    assert after == {"home": {A: 1000, B: None}}
    assert live.merge(after, {"home": B}, 1000 + HOUR) == after
    assert live.merge(after, {"home": B}, 1000 + 23 * HOUR) == after  # the lifetime from a router with 13.1
    assert live.merge(after, {"home": B}, 1000 + 24 * HOUR) == {"home": {B: None}}
    assert live.services.VALID_SECONDS <= live.services.OLD_BLOCK_SECONDS


def test_only_the_newest_old_blocks_are_announced():
    """A provider may give another one at every connection, and each would be announced for a day."""
    known = {"home": {"2001:db8::/64": None}}
    for n in range(1, 30):
        known = live.merge(known, {"home": f"2001:db8:{n}::/64"}, 1000 + n)
    old = {p for p, since in known["home"].items() if since}
    assert old == {f"2001:db8:{n}::/64" for n in range(29 - live.services.MOST_OLD_BLOCKS, 29)}


def test_a_block_that_comes_back_is_current_again():
    assert live.merge({"home": {A: 1000, B: None}}, {"home": A}, 2000) == {"home": {A: None, B: 2000}}


def test_only_the_providers_addresses_count(site):
    home = site.networks["home"]
    found = [
        {
            "ifname": home.interface,
            "addr_info": [
                {"local": str(home.router_ipv6("a")), "scope": "global"},
                {"local": "fe80::2", "scope": "link"},
                {"local": "2001:db8:1::1", "scope": "global"},
            ],
        },
        {"ifname": "wan", "addr_info": [{"local": "2001:db8:9::1", "scope": "global"}]},
    ]
    assert live.delegated(site, found) == {"home": A}


# ---- the two routers and the health check


@pytest.fixture
def pair(site, monkeypatch):
    """Two routers on this machine, each hearing the other."""
    watches = {r: live.Watch(r, site) for r in site.routers}
    sockets = {}
    for r, watch in watches.items():
        watch.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        watch.socket.bind(("127.0.0.1", 0))
        watch.socket.setblocking(False)
        sockets[r] = watch.socket.getsockname()
    yield watches, sockets
    for watch in watches.values():
        watch.socket.close()


def test_a_message_from_anyone_else_is_ignored(pair):
    watches, sockets = pair
    # it comes from 127.0.0.1, which is not the other router's address
    watches["b"].socket.sendto(json.dumps({"role": "MASTER"}).encode(), sockets["a"])
    assert watches["a"].listen() is None


@pytest.mark.parametrize(
    "words",
    [
        "[]",
        "7",
        "null",
        '"events"',
        "{",
        '{"reach": 1}',
        '{"role": 5}',
        '{"events": 5}',
        '{"role": "MASTER", "failed": 5}',
        '{"role": "MASTER", "failed": [5]}',
    ],
)
def test_nonsense_from_the_other_router_is_ignored(pair, monkeypatch, words):
    watches, sockets = pair
    monkeypatch.setattr(type(watches["a"].site), "sync_address", lambda *_: "127.0.0.1")
    for text in (json.dumps({"role": "MASTER"}), words, json.dumps({"events": ["last"]})):
        watches["b"].socket.sendto(text.encode(), sockets["a"])
    heard, end = [], time.monotonic() + 5
    while watches["a"].news != ["last"] and time.monotonic() < end:
        heard.append(watches["a"].listen())
        time.sleep(0.01)
    assert [h for h in heard if h] == [{"role": "MASTER"}]
    for text in (words, json.dumps({"role": "BACKUP"})):
        watches["b"].socket.sendto(text.encode(), sockets["a"])
    while not (heard := watches["a"].listen()) and time.monotonic() < end:
        time.sleep(0.01)
    assert (heard, watches["a"].news) == ({"role": "BACKUP"}, ["last"])


def test_the_routers_seal_what_they_tell_and_ask_for_it(pair, monkeypatch, tmp_path):
    watches, sockets = pair
    monkeypatch.setattr(type(watches["a"].site), "sync_address", lambda *_: "127.0.0.1")
    monkeypatch.setattr(live, "HEARTBEAT_PORT", sockets["a"][1])
    (tmp_path / "key").write_bytes(b"the key of the pair")
    for watch in watches.values():
        watch.seal.file = tmp_path / "key"

    def roles():
        """What router a hears, until the events that end each try have come"""
        watches["b"].tell({"events": ["last"]})
        found, end = [], time.monotonic() + 5
        while watches["a"].news != ["last"] and time.monotonic() < end:
            found.append(watches["a"].listen())
            time.sleep(0.01)
        watches["a"].news = None
        return [f["role"] for f in found if f]

    watches["b"].tell({"role": "MASTER"})
    assert roles() == ["MASTER"]
    for text in (b'{"role": "BACKUP"}', b'{"seal": "\\ud800"}', b"[" * 9000):
        watches["b"].socket.sendto(text, sockets["a"])
    assert roles() == []


def test_a_new_run_knows_the_last_report(site, monkeypatch, tmp_path):
    asked = []
    monkeypatch.setattr(live, "RUN", tmp_path)
    monkeypatch.setattr(live.seal.Seal, "go_on", lambda _, last, now: asked.append((last, now)))
    live.Watch("a", site)
    [(last, now)] = asked
    assert last == tmp_path / "partner.json" and abs(time.monotonic() - now) < 60


def test_a_long_report_arrives_whole(pair, monkeypatch):
    """A later version may have more to say. macOS sends no more than 9,216 bytes in one packet."""
    watches, sockets = pair
    monkeypatch.setattr(type(watches["a"].site), "sync_address", lambda *_: "127.0.0.1")
    report = {"role": "MASTER", "more": "x" * 9000}
    watches["b"].socket.sendto(json.dumps(report).encode(), sockets["a"])
    end = time.monotonic() + 5
    while not (heard := watches["a"].listen()) and time.monotonic() < end:
        time.sleep(0.01)
    assert heard == report


def serve(answer):
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))

    def once():
        asked, sender = server.recvfrom(512)
        server.sendto(asked[:2] + answer, sender)
        server.close()

    threading.Thread(target=once, daemon=True).start()
    return server.getsockname()


@pytest.mark.parametrize(
    "answer, good",
    [(b"\x81\x80\0\1\0\1\0\0\0\0", True), (b"\x81\x83\0\1\0\0\0\0\0\0", False), (b"\x81\x80\0\1\0\0\0\0\0\0", False)],
)
def test_dns_must_give_a_record(answer, good):
    assert health.dns("routemox-a.home.arpa", serve(answer)) is good


def test_a_check_that_breaks_counts_as_failed():
    def broken():
        raise TimeoutError

    assert health.failures({"one": lambda: True, "two": broken, "three": lambda: False}) == ["two", "three"]


# ---- looking after the settings


class Settings:
    """Stands for change.Changes."""

    def __init__(self):
        self.waiting, self.late, self.begun, self.entries, self.mine = None, False, 0, ["1"], "same"
        self.not_newest, self.nobody = False, True
        self.history = self

    def version(self):
        return "v1"

    def pending(self):
        return self.waiting

    def lapsed(self, waiting):
        return self.late

    def digest(self):
        return self.mine

    def ids(self):
        return self.entries

    def begin(self):
        self.begun += 1

    def behind(self):
        return self.not_newest

    def may_try(self, theirs=None):
        return True

    def trouble(self):
        return {}

    def changing(self):
        return not self.nobody


@pytest.fixture
def watch(site, calls, monkeypatch):
    """The watch service of router a in a pair, and which programs it started."""
    started = []
    monkeypatch.setattr(live, "start", lambda name, **_: started.append(name))
    w = live.Watch.__new__(live.Watch)
    w.changes, w.settings, w.partner, w.apart_since = Settings(), "v1", "b", None
    w.stay_since, w.troubles = None, set()

    def seconds(count, role="MASTER", **partner):
        for now in range(1000, 1000 + count):
            w.heard = {"at": now, "history": "same", "entries": 1, "unconfirmed": False, **partner}
            w.look_after_settings({"role": role}, now)
        return started

    return w, seconds


def test_a_change_nobody_confirmed_is_undone(watch):
    w, seconds = watch
    w.changes.waiting = {"id": "x"}
    assert seconds(1) == []
    w.changes.late = True
    assert seconds(1) == ["lapse"]


def test_routers_with_the_same_history_fetch_nothing(watch):
    _, seconds = watch
    assert seconds(60) == []


def test_a_difference_that_stays_is_fetched(watch):
    _, seconds = watch
    assert seconds(live.APART_SECONDS, history="other") == []
    assert set(seconds(live.APART_SECONDS + 1, history="other")) == {"catch-up"}


@pytest.mark.parametrize("where", ["here", "there"])
def test_nothing_is_fetched_while_a_change_waits(watch, where):
    w, seconds = watch
    w.changes.waiting = {"id": "x"} if where == "here" else None
    assert seconds(60, history="other", unconfirmed=where == "there") == []


@pytest.mark.parametrize(
    ("role", "theirs", "begins"), [("MASTER", 0, True), ("BACKUP", 0, False), ("MASTER", 3, False)]
)
def test_one_router_writes_the_first_entry_for_both(watch, role, theirs, begins):
    w, seconds = watch
    w.changes.entries = []
    seconds(1, role, entries=theirs)
    assert w.changes.begun == begins


def test_the_first_entry_waits_while_the_disk_is_full(watch):
    w, seconds = watch
    w.changes.entries, w.changes.begin = [], full
    seconds(3, entries=0)
    assert w.troubles


def test_a_router_that_is_behind_catches_up_even_when_the_other_one_is_silent(watch):
    w, _ = watch
    w.changes.not_newest, w.heard = True, None
    started = []
    live.start = started.append
    for now in range(1000, 1000 + live.APART_SECONDS + 1):
        w.look_after_settings({"role": "BACKUP"}, now)
    assert started == ["catch-up"]


@pytest.mark.parametrize(
    "role, theirs, on, starts",
    [
        ("MASTER", {}, True, True),
        ("MASTER", {}, False, False),
        ("BACKUP", {"role": "MASTER", "list": "x"}, True, True),
        ("BACKUP", {"role": "MASTER", "list": "x"}, False, False),
        ("BACKUP", {"role": "MASTER", "list": None}, True, False),
        ("BACKUP", {"role": "BACKUP", "list": "x"}, True, False),  # it may be an old one
        ("BACKUP", {"role": "MASTER", "list": "x", "at": 0}, True, False),  # said long ago
    ],
)
def test_a_new_blacklist_is_asked_for(watch, raw, monkeypatch, tmp_path, role, theirs, on, starts):
    w, _ = watch
    monkeypatch.setattr(live, "BLOCKLIST", tmp_path / "none")
    started = []
    monkeypatch.setattr(live, "start", lambda name, **_: started.append(name))
    raw["dns"]["blocking"] = {"enabled": on}
    w.site, w.heard = load(raw), {"at": 1000, **theirs}
    mine = {"role": role, "internet": role == "MASTER", "unconfirmed": False, "failed": []}
    w.list_asked = 0
    w.look_after_list({**mine, "unconfirmed": True}, 1000)
    assert started == []  # a change on trial comes first
    for _ in range(3):  # and not every second, even if nothing could be written down
        w.look_after_list(mine, 1000)
    assert started == ["new-list"] * starts


def test_the_first_blacklist_waits_for_this_routers_own_dns(watch, raw, monkeypatch, tmp_path):
    """Asked too early, it would fail, and the next try comes only minutes later."""
    w, _ = watch
    started = []
    monkeypatch.setattr(live, "BLOCKLIST", tmp_path / "none")
    monkeypatch.setattr(live, "start", lambda name, **_: started.append(name))
    w.site, w.heard, w.list_asked = load(raw), None, 0
    mine = {"role": "MASTER", "internet": True, "unconfirmed": False}
    w.look_after_list({**mine, "failed": ["dns"]}, 1000)
    assert started == []
    w.look_after_list({**mine, "failed": ["dhcp"]}, 1001)
    assert started == ["new-list"]


def test_a_last_try_in_the_future_does_not_stop_the_next_one(watch, raw, monkeypatch, tmp_path):
    """The clock was wrong, for example before the first answer of a time server."""
    w, _ = watch
    file, started = tmp_path / "blocklist.json", []
    monkeypatch.setattr(live, "BLOCKLIST", file)
    monkeypatch.setattr(live, "start", lambda name, **_: started.append(name))
    w.site, w.heard, w.list_asked = load(raw), None, 9_000_000
    file.write_text(json.dumps({"asked": 9_000_000}))
    w.look_after_list({"role": "MASTER", "internet": True, "unconfirmed": False, "failed": []}, 1000)
    assert started == ["new-list"]


def test_a_list_on_the_disk_is_read_again_without_the_internet(watch, raw, monkeypatch, tmp_path):
    w, _ = watch
    monkeypatch.setattr(live, "BLOCKLIST", tmp_path / "none")
    monkeypatch.setattr(live.blocklist, "kept", lambda: True)
    started = []
    monkeypatch.setattr(live, "start", lambda name, **more: started.append((name, more["seconds"])))
    w.site, w.heard, w.list_asked = load(raw), None, 0
    w.look_after_list({"role": "MASTER", "internet": False, "unconfirmed": False, "failed": []}, 1000)
    [(name, seconds)] = started
    # a download and three loads fit, and nothing can block the next one for ever
    assert (name, seconds > download.FETCH_SECONDS + 3 * blocklist.LOAD_SECONDS) == ("new-list", True)


@pytest.mark.parametrize(
    "role, theirs, on, starts",
    [
        ("MASTER", {}, True, True),
        ("MASTER", {}, False, False),
        ("BACKUP", {"role": "MASTER", "attackers": "x"}, True, True),
        ("BACKUP", {"role": "MASTER", "attackers": None}, True, False),
        ("BACKUP", {"role": "BACKUP", "attackers": "x"}, True, False),
        ("BACKUP", {"role": "MASTER", "attackers": "x", "at": 0}, True, False),
    ],
)
def test_new_lists_of_attackers_are_asked_for(watch, raw, monkeypatch, tmp_path, role, theirs, on, starts):
    w, _ = watch
    started = []
    monkeypatch.setattr(live, "ROOT", tmp_path)
    monkeypatch.setattr(live, "start", lambda name, **_: started.append(name))
    raw["attackers"] = {"spamhaus": on, "dshield": False}
    w.site, w.heard, w.attackers_asked = load(raw), {"at": 1000, **theirs}, 0
    mine = {"role": role, "internet": role == "MASTER", "unconfirmed": False, "failed": []}
    w.look_after_attackers({**mine, "unconfirmed": True}, 1000)
    w.look_after_attackers({**mine, "failed": ["dns"]}, 1000) if role == "MASTER" else None
    assert started == []
    for second in range(attackers.COPY_SECONDS):  # and not every second, even if nothing could be written down
        w.look_after_attackers(mine, 1000 + second * 0.1)
    assert started == ["new-attackers"] * starts


def test_every_step_looks_after_the_attackers_and_tells_which_lists_are_here(raw, calls, monkeypatch):
    w, answer = live.Watch("a", load({**raw, "routers": 1})), object()
    monkeypatch.setattr(live.attackers, "there", lambda _: "the id")
    monkeypatch.setattr(live, "connected", lambda: answer)
    for name in ("look_after_truth", "look_after_settings", "look_after_list", "ipv6", "in_step"):
        monkeypatch.setattr(w, name, lambda *_: {})
    monkeypatch.setattr(w, "chosen", lambda *_: "chosen")
    monkeypatch.setattr(w, "internet", lambda *_: True)
    monkeypatch.setattr(w.pings, "tick", lambda: None)

    def look(mine, now):
        assert mine["attackers"] == "the id" and mine["forced"] == "chosen"
        assert mine["connected"] is answer
        assert set(change.LATER) <= set(mine["knows"])  # or the other router leaves these files out of the comparison
        raise Stop

    monkeypatch.setattr(w, "look_after_attackers", look)
    with pytest.raises(Stop):
        w.step(1000)


def test_a_program_that_is_started_may_have_an_end(monkeypatch):
    done = []
    monkeypatch.setattr(live, "run", lambda *command: done.append(command))
    live.start("lapse")
    live.start("new-list", seconds=5)
    assert ["RuntimeMaxSec=5" in " ".join(c) for c in done] == [False, True]


@pytest.mark.parametrize("role", ["MASTER", "BACKUP"])
def test_only_the_active_router_downloads_the_list(monkeypatch, tmp_path, role):
    asked = []
    (tmp_path / "role").write_text(role)
    monkeypatch.setattr(live, "RUN", tmp_path)
    monkeypatch.setattr(__main__.change, "Changes", lambda _: None)
    monkeypatch.setattr(__main__, "this_router", lambda: "a")
    monkeypatch.setattr(__main__.blocklist, "Blocklist", lambda _: SimpleNamespace(renew=asked.append))
    assert __main__.main(["new-list"]) == 0
    assert asked == [role == "MASTER"]


def test_every_step_looks_after_the_blacklist_and_tells_which_one_is_here(raw, calls, monkeypatch, tmp_path):
    w = live.Watch("a", load({**raw, "routers": 1}))
    monkeypatch.setattr(live.blocklist, "there", lambda: "the id")
    for name in ("look_after_truth", "look_after_settings", "ipv6", "in_step"):
        monkeypatch.setattr(w, name, lambda *_: {})
    monkeypatch.setattr(w, "internet", lambda *_: True)
    monkeypatch.setattr(w.pings, "tick", lambda: None)

    def look(mine, now):
        assert mine["list"] == "the id"
        raise Stop

    monkeypatch.setattr(w, "look_after_list", look)
    with pytest.raises(Stop):
        w.step(1000)


@pytest.mark.parametrize("role", ["MASTER", "BACKUP"])
def test_every_step_looks_at_the_queues_of_the_active_router(site, calls, monkeypatch, role):
    shaped = replace(site, connections=(replace(site.wan, shaping=replace(site.wan.shaping, enabled=True)),))
    w, looks = live.Watch("a", shaped), []
    (live.RUN / "role").parent.mkdir(parents=True, exist_ok=True)
    (live.RUN / "role").write_text(role)
    for name in ("look_after_truth", "look_after_settings", "look_after_list", "look_after_updates", "ipv6", "in_step"):
        monkeypatch.setattr(w, name, lambda *_: {})
    monkeypatch.setattr(w, "internet", lambda *_: True)
    monkeypatch.setattr(w.pings, "tick", lambda: None)

    def step(*given):
        looks.append(given[-1])
        raise Stop

    monkeypatch.setattr(w.meter, "step", step)
    with pytest.raises(Stop):
        w.step(1000)
    assert looks == [live.metrics.queues if role == "MASTER" else dict]


def test_dns_that_is_loading_a_long_list_is_no_fault(tmp_path, monkeypatch):
    folder = tmp_path / health.LOADING.lstrip("/")
    assert not health.loading(time.time(), folder)
    with health.dns_is_loading(60, tmp_path):
        assert health.loading(time.time(), folder)
        [file] = folder.iterdir()
        end = float(file.read_text())
        assert health.loading(end - 1, folder)
        assert not health.loading(end, folder)  # it takes too long: now it is one
        assert not health.loading(end - health.LONGEST_LOADING - 1, folder)  # a wrong clock
    assert not health.loading(time.time(), folder)
    folder.rmdir()
    folder.write_text("5")  # what an earlier version made
    assert not health.loading(time.time(), folder)
    folder.unlink()
    folder.mkdir()
    (folder / "damaged").write_text("?")
    assert not health.loading(time.time(), folder)


def test_one_load_that_ends_does_not_hide_another_one(tmp_path):
    folder, longer = tmp_path / health.LOADING.lstrip("/"), health.dns_is_loading(60, tmp_path)
    with health.dns_is_loading(60, tmp_path):
        longer.__enter__()
    assert health.loading(time.time(), folder)
    longer.__exit__(None, None, None)
    assert not health.loading(time.time(), folder)


@pytest.mark.parametrize("loads", [True, False])
def test_both_who_ask_about_dns_know_that_it_loads(watch, raw, monkeypatch, tmp_path, loads):
    """The health check, which can move the role, and what this router tells the other one and the page."""
    w, _ = watch
    facts, folder = tmp_path / "facts.json", tmp_path / "loading"
    facts.write_text('{"name": "x"}')
    folder.mkdir()
    (folder / "one").write_text(str(time.time() + (60 if loads else -1)))
    monkeypatch.setattr(health, "FACTS", facts)
    monkeypatch.setattr(health, "LOADING", str(folder))
    for name, value in {"dns": False, "dhcp": True, "firewall": True, "well": True}.items():
        monkeypatch.setattr(health, name, lambda *_, value=value: value)
    w.router, w.site = "a", load(raw)
    assert health.main() == int(not loads)
    assert w.dns() is loads


@pytest.mark.parametrize(("before", "after"), [("1\n", "1\n"), ("-26\n", "0\n"), (None, None)])
def test_starting_again_during_a_change_does_not_give_up_the_role(watch, monkeypatch, tmp_path, before, after):
    w, _ = watch
    hold = tmp_path / "hold"
    monkeypatch.setattr(live, "HOLD_FILE", str(hold))
    if before:
        hold.write_text(before)
    w.partner, w.pings = None, type("P", (), {"open": lambda self: None})()
    began = []
    parts = ("recorder", "names", "alerts")
    w.recorder, w.names, w.alerts = (type("R", (), {"start": lambda self, n=n: began.append(n)})() for n in parts)
    w.open()
    assert (hold.read_text() if hold.exists() else None) == after
    assert began == list(parts)


# ---- a role change that went wrong


def test_unbound_reads_no_files_for_the_names_while_settings_change(site):
    watch = live.Watch("a", site)
    assert watch.names.lock == watch.changes.lock


def test_a_hanging_command_does_not_keep_the_internet_side_up(site, calls):
    calls.failing = [("systemctl", "stop", "conntrackd")]
    live.changed("BACKUP", site)
    assert ("networkctl", "down", "wan") in calls


def test_what_did_not_work_is_done_again(site, calls):
    calls.failing = [("networkctl", "up", "wan")]
    live.changed("MASTER", site)
    calls.failing = []
    watch = live.Watch("a", site)
    calls.says["ip"] = f"1: gw0 inet {site.networks['home'].gateway}/24 scope global gw0"
    calls.clear()
    for now in range(1000, 1010):
        watch.look_after_truth("MASTER", now)
    assert calls.count(("networkctl", "up", "wan")) == 1


def test_the_internet_side_stays_down_until_the_firewall_is_loaded(site, calls, monkeypatch):
    monkeypatch.setattr(live.health, "firewall", lambda: False)
    live.changed("MASTER", site)
    assert {c[0] for c in calls} <= {"nft"}
    monkeypatch.setattr(live.health, "firewall", lambda: True)
    watch = live.Watch("a", site)
    calls.says["ip"] = f"1: gw0 inet {site.networks['home'].gateway}/24 scope global gw0"
    for now in range(1000, 1010):  # the watch service does what is missing
        watch.look_after_truth("MASTER", now)
    assert ("networkctl", "up", "wan") in calls


def test_a_firewall_that_does_not_answer_counts_as_missing(monkeypatch):
    def hang(*_, timeout, **__):
        raise live.health.subprocess.TimeoutExpired("nft", timeout)

    monkeypatch.setattr(live.health.subprocess, "run", hang)
    assert live.health.firewall() is False


def test_without_a_firewall_the_internet_side_can_still_be_taken_down(site, calls, monkeypatch):
    monkeypatch.setattr(live.health, "firewall", lambda: False)
    live.changed("BACKUP", site)
    assert ("networkctl", "down", "wan") in calls


@pytest.mark.parametrize(("role", "has_gateway"), [("MASTER", False), ("BACKUP", True)])
def test_what_keepalived_really_does_wins_over_what_it_said(site, calls, role, has_gateway):
    """Two of its messages can overtake each other."""
    live.changed(role, site)
    watch = live.Watch("a", site)
    calls.says["ip"] = f"1: gw0 inet {site.networks['home'].gateway}/24 scope global gw0" if has_gateway else ""
    watch.look_after_truth(role, 1000)
    assert live.read_text(live.RUN / "role") == role  # it may still be on its way
    watch.look_after_truth(role, 1010)
    assert live.read_text(live.RUN / "role") == ("MASTER" if has_gateway else "BACKUP")


def test_a_lone_router_without_a_firewall_stays_off_the_internet(raw, calls, monkeypatch):
    monkeypatch.setattr(live.health, "firewall", lambda: False)
    watch = live.Watch("a", load({**raw, "routers": 1}))
    monkeypatch.setattr(watch, "internet", lambda *_: (_ for _ in ()).throw(Stop))
    monkeypatch.setattr(watch.pings, "tick", lambda: None)
    with pytest.raises(Stop):
        watch.step(1000)
    assert ("networkctl", "up", "wan") not in calls


# ---- internet access comes back


@pytest.mark.parametrize("fixed", [False, True])
def test_dns_forgets_silent_servers_once_the_internet_answers(site, calls, monkeypatch, fixed):
    """With a fixed address, the route is there long before the modem has started."""
    watch, flush = live.Watch("a", site), ("unbound-control", "flush_infra", "all")
    answers = False
    monkeypatch.setattr(watch.pings, "there", lambda: answers)
    calls.says["ip"] = "default via 203.0.113.1 dev wan proto static" if fixed else ""
    watch.internet(True, 1000)
    calls.clear()
    watch.internet(True, 1001)
    assert flush not in calls
    answers = True
    calls.says["ip"] = "default via 203.0.113.1 dev wan"
    for now in (1002, 1003):
        watch.internet(True, now)
    assert calls.count(flush) == 1


@pytest.mark.parametrize("content", [None, b"", b"x", b"13", b"\xff\xfe"])
def test_a_damaged_release_number_does_not_stop_a_router(site, calls, monkeypatch, tmp_path, content):
    file = tmp_path / "VERSION"
    if content is not None:
        file.write_bytes(content)
    monkeypatch.setattr(live.release, "VERSION", file)
    assert live.Watch("a", site).program is None


# ---- a block that is gone for good


@pytest.mark.parametrize(("ipv4", "wanted", "gone"), [(True, True, True), (False, True, False), (True, False, True)])
def test_a_block_that_never_comes_back_is_taken_back(raw, calls, monkeypatch, ipv4, wanted, gone):
    raw["connections"]["main"]["ipv6"] = {"enabled": wanted}
    watch = live.Watch("a", load(raw))
    monkeypatch.setattr(live, "announce", lambda *_: False)
    live.write_json(live.KEPT / "prefixes.json", {"home": {A: None}})
    watch.online = ipv4
    calls.says["ip"] = "[]"
    current = lambda: watch.ipv6(True, now)["home"][A] is None  # noqa: E731
    now = 1000
    assert current() == wanted
    now += live.NO_BLOCK_SECONDS + 1
    assert current() != gone


@pytest.mark.parametrize(("nobody", "after"), [(True, "0\n"), (False, "1\n")])
def test_the_role_is_not_held_for_ever_after_a_change_that_was_killed(watch, nobody, after):
    from pathlib import Path

    w, seconds = watch
    Path(live.HOLD_FILE).write_text("1\n")
    w.changes.nobody = nobody
    seconds(live.FREE_SECONDS + 1)
    assert Path(live.HOLD_FILE).read_text() == after


def test_the_role_is_not_put_right_while_settings_are_changing(site, calls):
    """The first network may just be getting another address."""
    live.changed("MASTER", site)
    w = live.Watch("a", site)
    w.changes = Settings()
    w.changes.nobody = False
    for now in range(1000, 1010):
        w.look_after_truth("MASTER", now)
    assert live.read_text(live.RUN / "role") == "MASTER"


def full(*_):
    raise OSError(28, "No space left on device")


@pytest.fixture
def full_disk(calls, monkeypatch):
    """Only what is in memory, below /run, can be written. `end` makes room again."""
    real, now = live.write, SimpleNamespace(full=True)
    monkeypatch.setattr(
        live, "write", lambda path, *more: real(path, *more) if not now.full or live.RUN in path.parents else full()
    )
    now.end = lambda: setattr(now, "full", False)
    return now


def test_a_value_waits_in_memory_while_the_disk_is_full(site, full_disk, capsys):
    (live.KEPT / "tried").parent.mkdir(exist_ok=True)
    (live.KEPT / "tried").write_text("0")
    w = live.Watch("a", site)
    capsys.readouterr()
    for value in ("1", "2", "2"):
        w.note("tried", value)
        w.save_the_rest()
        assert live.recall("tried") == value
    assert (live.KEPT / "tried").read_text() == "0"
    assert len(capsys.readouterr().out.splitlines()) == 1
    assert live.Watch("a", site).site and live.recall("tried") == "2"  # also for another program
    full_disk.end()
    w.save_the_rest()
    assert (live.KEPT / "tried").read_text() == "2"
    assert list((live.RUN / live.UNSAVED).iterdir()) == []
    assert live.recall("tried") == "2"


def test_a_full_disk_does_not_keep_a_router_from_becoming_active(site, calls, full_disk):
    live.changed("MASTER", site)
    assert (live.RUN / "done").read_text() == "MASTER"
    assert ("networkctl", "up", "wan") in calls


def test_the_announcements_go_on_with_a_full_disk(site, calls, full_disk, monkeypatch):
    monkeypatch.setattr(live, "delegated", lambda *_: {"home": A})
    calls.says["ip"] = "[]"
    w = live.Watch("a", site)
    for now in (1000, 1001):
        assert w.ipv6(True, now) == {"home": {A: None}}
    assert live.recall_json("prefixes.json") == {"home": {A: None}}
    full_disk.end()
    w.save_the_rest()
    w.ipv6(True, 1002)
    assert live.read_json(live.KEPT / "prefixes.json", None) == {"home": {A: None}}
    assert live.RADVD.exists()


def test_the_provider_is_remembered_with_a_full_disk(site, calls, full_disk):
    calls.says["ip"] = "default via 192.0.2.1 dev wan"
    w = live.Watch("a", site)
    w.pings = SimpleNamespace(there=lambda: True)
    assert w.internet(True, 1000)
    assert live.recall("gateway") == "192.0.2.1"


def test_a_service_without_rights_can_read_the_role(site, calls):
    """keepalived starts programs with a umask that closes new files and folders (keepalived.conf(5), "umask")."""
    before = os.umask(0o077)
    try:
        live.changed("MASTER", site)
    finally:
        os.umask(before)
    assert live.RUN.stat().st_mode & 0o005 == 0o005
    assert (live.RUN / "role").stat().st_mode & 0o004


@pytest.mark.parametrize(
    ("days", "well", "safe"), [(0, True, True), (0, False, False), (13, False, False), (15, False, True)]
)
def test_updates_wait_for_the_other_router_but_not_for_ever(site, calls, monkeypatch, days, well, safe):
    monkeypatch.setattr(live.health, "partner", lambda: {})
    monkeypatch.setattr(live.health, "well", lambda *_: False)
    live.safe_to_update(site, 1000)
    monkeypatch.setattr(live.health, "well", lambda *_: well)
    assert live.safe_to_update(site, 1000 + days * 86400) == safe
    if well:  # and the next time it is counted from the start
        monkeypatch.setattr(live.health, "well", lambda *_: False)
        assert not live.safe_to_update(site, 1000 + 40 * 86400)


def test_the_health_check_believes_the_other_router_as_long_as_the_rest():
    """It runs without the rest of Routemox, so it has a copy."""
    assert health.FRESH_SECONDS == handover.FRESH_SECONDS


def test_only_the_active_router_with_shaping_has_queues_to_look_at(site):
    looks = {}
    for enabled in (True, False):
        shaped = replace(site, connections=(replace(site.wan, shaping=replace(site.wan.shaping, enabled=enabled)),))
        for active in (True, False):
            looks[enabled, active] = live.queues_of(active, shaped) is live.metrics.queues
    assert looks == {(True, True): True, (True, False): False, (False, True): False, (False, False): False}


@pytest.mark.parametrize("carrier, there", [("1\n", True), ("0\n", False), (None, False)])
def test_a_router_says_whether_it_is_connected_yet(tmp_path, carrier, there):
    (tmp_path / "inside").mkdir()
    if carrier:
        (tmp_path / "inside/carrier").write_text(carrier)
    assert live.connected(tmp_path) is there
