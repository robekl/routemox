"""Changing settings on a pair: two routers in two folders that call each other directly instead of over SSH."""

import base64
import copy
import json
import re
import shutil
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from routemox import __main__, apply, blocklist, change, history, link, live, machine, public_keys, settings, setup
from routemox.blocklist import Blocklist
from routemox.change import Changes, Refused
from routemox.generate.dns import zone
from routemox.handover import ACTIVE, IDLE
from routemox.link import Unreachable


class Clock:
    now = 1_800_000_000.0

    def __call__(self):
        return self.now


class Applier:
    """Notes what it was asked to use, and fails for settings that have `breaks` in them."""

    def __init__(self, site):
        self.site, self.used, self.breaks, self.expected = site, [], None, []

    def expect(self, before, after):
        self.expected.append((before, after, len(self.used)))

    def apply(self, before, after, extra=(), carry_on=False):
        self.used.append(after)
        failed = ["dns"] if self.breaks and self.breaks in after else []
        if carry_on or not failed:
            self.site.write_text(after)
        return failed


class Router:
    def __init__(self, folder, name, clock):
        self.root, self.name, self.up = folder, name, True
        for part in ("etc/routemox/tls", "etc/routemox/secrets", "var/lib/routemox", "run/routemox"):
            (folder / part).mkdir(parents=True)
        (folder / "etc/routemox/secrets/email-login").write_text("[smtp.example.com]:587 made:up\n")
        self.site = folder / "etc/routemox/site.yaml"
        self.applier = Applier(self.site)
        self.changes = Changes(
            name, root=folder, run=self.run, partner=self.ask, applier=self.applier, settle=self.settle, clock=clock
        )
        self.reached = {}  # what nft says about devices that tried to reach attackers: {MAC address: [addresses]}

    def run(self, *command, **more):
        if command[:3] != ("nft", "--json", "list"):
            return machine.run(*command, **more)
        pairs = [{"concat": [mac, to]} for mac, found in self.reached.items() for to in found]
        found = {"suspects": list(self.reached), "reached4": pairs}.get(command[-1], [])
        elem = [{"elem": {"val": val, "expires": 9, "counter": {"packets": 3}}} for val in found]
        return SimpleNamespace(returncode=0, stdout=json.dumps({"nftables": [{"set": {"elem": elem}}]}))

    def settle(self, site, roles):
        return [] if apply.role(self.root) in roles else ["failover"]

    def ask(self, verb, given=None):
        if not self.other.up:
            raise Unreachable
        try:
            # over the wire everything is JSON
            return json.loads(json.dumps(self.other.changes.answer(verb, json.loads(json.dumps(given or {})))))
        except Refused as error:
            raise Unreachable from error

    def report(self, name, value):
        (self.root / f"run/routemox/{name}.json").write_text(json.dumps(value))

    @property
    def raw(self):
        return settings.read(self.site.read_text())


class Pair:
    def __init__(self, folder, raw):
        self.clock = Clock()
        self.a, self.b = (Router(folder / n, n, self.clock) for n in "ab")
        self.a.other, self.b.other = self.b, self.a
        for r in (self.a, self.b):
            r.site.write_text(settings.write(raw))
        self.active(self.a)

    def active(self, router):
        for r in (self.a, self.b):
            (r.root / "run/routemox/role").write_text(ACTIVE if r is router else IDLE)
        self.beat()

    def beat(self):
        """What the watch service does every second."""
        for r in (self.a, self.b):
            state = {
                "router": r.name,
                "role": (r.root / "run/routemox/role").read_text(),
                "failed": [],
                "settings": r.changes.version(),
                "unconfirmed": r.changes.pending() is not None,
                "knows": change.LATER,
                "at": self.clock(),
            }
            r.report("status", state)
            if r.up:
                r.other.report("partner", state)


@pytest.fixture
def pair(tmp_path, raw):
    return Pair(tmp_path, raw)


def with_forward(raw, name="game", port=25565):
    raw = copy.deepcopy(raw)
    raw["port_forwards"] = [f for f in raw["port_forwards"] if f["name"] != name]
    raw["port_forwards"].append({"name": name, "port": port, "to": "server"})
    return raw


def codes(error):
    return {r.code for r in error.value.refusals}


def confirmed(pair, raw, router=None, **more):
    pair.beat()
    changes = (router or pair.a).changes
    entry = changes.propose(raw, "someone", **more)
    changes.confirm()
    pair.beat()
    return entry


# ---- the normal way


def test_a_confirmed_change_is_on_both_and_in_both_histories(pair, raw):
    entry = confirmed(pair, with_forward(raw), label="Game server")
    for r in (pair.a, pair.b):
        assert r.raw == with_forward(raw)
        assert r.changes.history.newest() == entry
        assert r.changes.pending() is None
    assert [e.kind for e in pair.a.changes.history.entries()] == ["installed", "change"]


def test_the_active_router_is_told_before_the_idle_one_changes(pair, raw):
    """Its firewall then accepts the idle router's new addresses in time."""
    told = []
    use = pair.b.applier.apply
    pair.b.applier.apply = lambda *given: told.append(list(pair.a.applier.expected)) or use(*given)
    before = pair.a.site.read_text()
    confirmed(pair, with_forward(raw))
    ((was, now, _),) = told[0]
    assert (was, now) == (before, pair.a.site.read_text())


def with_routers(raw, *last):
    home = {**raw["networks"]["home"], "router_addresses": [f"10.10.10.{n}" for n in last]}
    return {**raw, "networks": {**raw["networks"], "home": home}}


@pytest.mark.parametrize(("before", "after"), [((2, 3), (3, 2)), ((2, 3), (3, 4)), ((3, 4), (2, 3)), ((4, 5), (6, 4))])
def test_no_router_gets_an_address_that_the_other_one_still_has(pair, raw, before, after):
    """Its kernel would drop the other one's VRRP as coming from itself, and both would be active."""
    if before != (2, 3):
        for step in ((8, 9), before):
            confirmed(pair, with_routers(raw, *step))
    used = len(pair.b.applier.used)
    with pytest.raises(Refused) as error:
        pair.a.changes.propose(with_routers(raw, *after), "someone", anyway=True)
    assert codes(error) == {"two-steps"}
    assert len(pair.b.applier.used) == used
    confirmed(pair, with_routers(raw, 7, 8))
    confirmed(pair, with_routers(raw, *after))


def renumbered(raw, *names, by=100):
    """by: added to the third octet. Reservations and the like would be in no network any more."""
    networks = {
        name: {**n, "third_octet": n["third_octet"] + by * (name in names)} for name, n in raw["networks"].items()
    }
    return {k: v for k, v in raw.items() if k not in ("reservations", "exceptions", "port_forwards", "dns")} | {
        "networks": networks,
        "port_mapping": {"enabled": False},
    }


def only(raw):
    """One network"""
    return {**renumbered(raw), "networks": {"home": {**raw["networks"]["home"], "can_reach": []}}}


def numbers(pair):
    return {n.name: n.vrrp_id for n in pair.a.changes.site().networks.values()}


def named(pair):
    """The networks whose number is written down"""
    return {name for name, n in pair.a.raw["networks"].items() if "vrrp_id" in n}


def test_networks_keep_their_vrrp_numbers_when_their_addresses_change(pair, raw):
    """With other ones, the idle router would hear nothing and become active too (seen in the lab)."""
    confirmed(pair, renumbered(raw))
    before = numbers(pair)
    confirmed(pair, renumbered(raw, "guest"))
    assert numbers(pair) == before and named(pair) == {"guest"}
    pair.a.changes.undo(pair.a.changes.history.newest().number, "someone")
    pair.a.changes.confirm()
    assert numbers(pair) == before and not named(pair)
    confirmed(pair, renumbered(raw, *raw["networks"]))
    assert numbers(pair) == before and named(pair) == set(before)
    # a new network with the old octet of another one gets a number of its own
    more = pair.a.raw
    more["networks"]["lab"] = {"vlan": 77, "third_octet": raw["networks"]["home"]["third_octet"]}
    confirmed(pair, more)
    assert len({*numbers(pair).values()}) == len(before) + 1 and "lab" in named(pair)
    # a later change has nothing to do with it, so the new network can still be taken back
    number = pair.a.changes.history.newest().number
    confirmed(pair, {**pair.a.raw, "domain": "other.example.com"})
    assert [where for where, *_ in pair.a.changes.differences(number + 1)] == [("domain",)]
    pair.a.changes.undo(number, "someone")
    pair.a.changes.confirm()
    assert "lab" not in numbers(pair)
    # and with the old addresses again, there is nothing special left to say
    confirmed(pair, renumbered(raw))
    assert numbers(pair) == before and not named(pair)


def test_vrrp_numbers_belong_to_the_cards_and_not_to_the_names(pair, raw):
    """keepalived hears the other router by card and number."""
    confirmed(pair, renumbered(raw))
    confirmed(pair, only(raw))
    before = numbers(pair)["home"]
    moved = only(raw)["networks"]["home"] | {"third_octet": 110}
    confirmed(pair, {**only(raw), "networks": {"house": moved}})
    assert numbers(pair) == {"house": before}


def test_two_networks_may_swap_their_third_octets_or_names(pair, raw):
    start = renumbered(raw)
    networks = {name: {**n, "can_reach": []} for name, n in start["networks"].items() if name in ("home", "guest")}
    confirmed(pair, start)
    confirmed(pair, {**start, "networks": networks})
    home, guest = networks["home"], networks["guest"]
    before = numbers(pair)
    octets = {
        "home": {**home, "third_octet": guest["third_octet"]},
        "guest": {**guest, "third_octet": home["third_octet"]},
    }
    confirmed(pair, {**start, "networks": octets})
    assert numbers(pair) == before
    confirmed(pair, {**start, "networks": networks})
    assert numbers(pair) == before and not named(pair)
    confirmed(pair, {**start, "networks": {"home": guest | {"internet": True}, "guest": home}})
    assert numbers(pair) == {"home": before["guest"], "guest": before["home"]} and not named(pair)


@pytest.mark.parametrize("chosen", [False, True])
def test_a_removed_network_comes_back_although_its_vrrp_number_is_taken(pair, raw, chosen):
    confirmed(pair, renumbered(raw))
    old = numbers(pair)["guest"]
    confirmed(pair, renumbered(raw, *raw["networks"]))
    without = pair.a.raw
    del without["networks"]["guest"]
    for n in without["networks"].values():
        n["can_reach"] = [other for other in n.get("can_reach", []) if other != "guest"]
    confirmed(pair, without)
    removal = pair.a.changes.history.newest().number
    lab = {"vlan": 77, "third_octet": old, **({"vrrp_id": old} if chosen else {})}
    without["networks"] = {"lab": lab, **without["networks"]}
    confirmed(pair, without)
    assert numbers(pair)["lab"] == old
    pair.a.changes.undo(removal, "someone")
    pair.a.changes.confirm()
    found = numbers(pair)
    assert "guest" in found and len({*found.values()}) == len(found)
    assert not chosen or found["lab"] == old


def test_a_removed_network_comes_back_with_the_vrrp_number_chosen_for_it(pair, raw):
    with_lab = renumbered(raw)
    confirmed(pair, with_lab)
    with_lab["networks"]["lab"] = {"vlan": 77, "third_octet": 77, "vrrp_id": 200}
    confirmed(pair, with_lab)
    confirmed(pair, renumbered(raw))
    pair.a.changes.undo(pair.a.changes.history.newest().number, "someone")
    pair.a.changes.confirm()
    assert numbers(pair)["lab"] == 200


@pytest.mark.parametrize("taker", ["home", "lab"])
def test_nobody_can_choose_a_vrrp_number_that_is_in_use(pair, raw, taker):
    start = renumbered(raw)
    confirmed(pair, start)
    lab = {"vlan": 77, "third_octet": 77}
    taken = start["networks"].get(taker, lab) | {"vrrp_id": numbers(pair)["guest"]}
    with pytest.raises(settings.SettingsError) as error:
        pair.a.changes.propose({**start, "networks": {**start["networks"], taker: taken}}, "someone")
    assert {p.code for p in error.value.problems} == {"repeated"}


def test_undo_of_a_chosen_vrrp_number_for_the_only_network(pair, raw):
    """It needs the idle router to be off, like the change itself."""
    confirmed(pair, renumbered(raw))
    confirmed(pair, only(raw))
    before = numbers(pair)
    new = only(raw)
    new["networks"]["home"]["vrrp_id"] = 200
    pair.b.up = False
    pair.clock.now += 10
    confirmed(pair, new, anyway=True)
    pair.b.up = True
    pair.b.changes.catch_up()
    pair.beat()
    number = pair.a.changes.history.newest().number
    with pytest.raises(Refused) as error:
        pair.a.changes.undo(number, "someone", anyway=True)
    assert codes(error) == {"all-networks"}
    pair.b.up = False
    pair.clock.now += 10
    pair.a.changes.undo(number, "someone", anyway=True)
    pair.a.changes.confirm()
    assert numbers(pair) == before


@pytest.mark.parametrize("octet", [10, 110])
def test_older_settings_do_not_insist_on_a_vrrp_number(pair, raw, octet):
    """A backup from before a new installation may name another one than the routers use now."""
    confirmed(pair, renumbered(raw))
    confirmed(pair, only(raw))
    before = numbers(pair)
    backup = only(raw)
    backup["networks"]["home"] = {**backup["networks"]["home"], "third_octet": octet, "vrrp_id": 99}
    backup["networks"]["lab"] = {"vlan": 77, "third_octet": 77, "vrrp_id": before["home"]}  # not here now
    pair.a.changes.restore(settings.write(backup), "someone")
    pair.a.changes.confirm()
    assert numbers(pair) == {**before, "lab": 77}
    assert pair.a.raw["networks"]["home"]["third_octet"] == octet


@pytest.mark.parametrize("way", ["undo", "back_to"])
def test_a_chosen_vrrp_number_counts_and_can_be_taken_back(pair, raw, way):
    start = renumbered(raw)
    confirmed(pair, start)
    before = numbers(pair)
    chosen = {**start, "networks": {**start["networks"], "guest": {**start["networks"]["guest"], "vrrp_id": 200}}}
    confirmed(pair, chosen)
    assert numbers(pair) == {**before, "guest": 200}
    # it also stays when every other network has to keep its number
    confirmed(
        pair,
        {
            **chosen,
            "networks": renumbered(raw, *raw["networks"])["networks"]
            | {"guest": {**chosen["networks"]["guest"], "third_octet": 130, "vrrp_id": 201}},
        },
    )
    assert numbers(pair) == {**before, "guest": 201}
    confirmed(pair, chosen)
    number = pair.a.changes.history.newest().number - 2
    confirmed(pair, {**pair.a.raw, "domain": "other.example.com"})
    pair.a.changes.undo(pair.a.changes.history.newest().number, "someone")  # has nothing to do with it
    pair.a.changes.confirm()
    assert numbers(pair) == {**before, "guest": 200}
    getattr(pair.a.changes, way)(number - (way == "back_to"), "someone")
    pair.a.changes.confirm()
    assert numbers(pair) == before


@pytest.mark.parametrize(
    "networks",
    [
        None,
        [],
        {"home": None},
        {"home": {}},
        {"home": {"third_octet": "ten"}},
        {"home": {"vlan": 5, "third_octet": 5, "vrrp_id": [1]}},
    ],
)
def test_mistakes_in_the_networks_are_reported_and_nothing_else(pair, raw, networks):
    with pytest.raises(settings.SettingsError):
        pair.a.changes.propose({**raw, "networks": networks}, "someone")


@pytest.mark.parametrize("change_one", [{"vlan": 99}, {"vrrp_id": 200}])
def test_the_only_network_cannot_change_so_that_the_routers_hear_nothing(pair, raw, change_one):
    alone = only(raw)
    confirmed(pair, renumbered(raw))
    confirmed(pair, alone)
    new = {**alone, "networks": {"home": {**alone["networks"]["home"], **change_one}}}
    with pytest.raises(Refused) as error:
        pair.a.changes.propose(new, "someone", anyway=True)
    assert codes(error) == {"all-networks"}
    pair.b.up = False  # the way that the message names
    pair.clock.now += 10
    confirmed(pair, new, anyway=True)
    pair.b.up = True
    assert pair.b.changes.catch_up() == []
    assert pair.b.site.read_text() == pair.a.site.read_text()


def test_a_single_router_may_take_any_address(pair, raw):
    single = settings.check({**raw, "routers": 1})
    assert change.crossed(single, settings.check({**with_routers(raw, 3, 2), "routers": 1}))
    alone = Router(pair.a.root.parent / "alone", "a", pair.clock)
    alone.site.write_text(settings.write({**raw, "routers": 1}))
    (alone.root / "run/routemox/role").write_text(ACTIVE)
    alone.report("status", {"role": ACTIVE, "failed": []})
    alone.changes.propose({**with_routers(raw, 3, 2), "routers": 1}, "someone")


def test_the_idle_router_tries_it_first(pair, raw):
    pair.b.applier.breaks = "game"
    with pytest.raises(Refused) as error:
        pair.a.changes.propose(with_forward(raw), "someone")
    assert codes(error) == {"failed-there"}
    assert pair.a.applier.used == []
    assert pair.b.raw == raw
    assert pair.b.changes.pending() is None


def test_when_it_fails_on_the_active_router_both_go_back(pair, raw):
    pair.a.applier.breaks = "game"
    with pytest.raises(Refused) as error:
        pair.a.changes.propose(with_forward(raw), "someone")
    assert codes(error) == {"failed-here"}
    for r in (pair.a, pair.b):
        assert r.raw == raw
        assert r.changes.pending() is None
    assert (pair.a.root / "run/routemox-hold").read_text().strip() == "0"


def test_a_crash_while_applying_goes_back(pair, raw):
    original = pair.a.applier.apply

    def crash(before, after, extra=(), carry_on=False):
        pair.a.applier.apply = original
        raise OSError

    pair.a.applier.apply = crash
    with pytest.raises(Refused):
        pair.a.changes.propose(with_forward(raw), "someone")
    assert pair.a.raw == pair.b.raw == raw


@pytest.mark.parametrize("name", ["a", "b"])
def test_a_change_that_makes_a_router_give_up_its_role_goes_back(pair, raw, name):
    """For example, a new network can put keepalived in its fault state on both routers (measured)."""
    router = getattr(pair, name)
    file = router.root / "run/routemox/role"
    before, used = file.read_text(), router.applier.apply

    def fault(old, new, extra=(), carry_on=False):
        file.write_text("FAULT" if "25565" in new else before)
        return used(old, new, extra, carry_on)

    router.applier.apply = fault
    with pytest.raises(Refused):
        pair.a.changes.propose(with_forward(raw), "someone")
    assert file.read_text() == before
    assert pair.a.raw == pair.b.raw == raw


def test_when_neither_router_is_active_settings_can_still_be_repaired(pair, raw):
    for r in (pair.a, pair.b):
        (r.root / "run/routemox/role").write_text("FAULT")
    pair.beat()
    with pytest.raises(Refused) as error:
        pair.a.changes.propose(with_forward(raw), "someone")
    assert [r.final for r in error.value.refusals] == [False]


# ---- nobody confirms


def test_without_a_confirmation_each_router_goes_back_by_itself(pair, raw):
    pair.a.changes.propose(with_forward(raw), "someone")
    pair.a.up = pair.b.up = False  # they cannot even reach each other
    pair.clock.now += change.CONFIRM_SECONDS - 1
    assert pair.a.changes.lapse() is pair.b.changes.lapse() is None
    assert pair.a.raw == with_forward(raw)
    pair.clock.now += 2
    for r in (pair.a, pair.b):
        assert r.changes.lapse() == []
        assert r.raw == raw
        assert r.changes.pending() is None
        assert with_forward(raw) not in [settings.read(e.settings) for e in r.changes.history.entries()]


def test_a_clock_set_back_by_a_year_does_not_keep_it_waiting(pair, raw):
    pair.a.changes.propose(with_forward(raw), "someone")
    pair.clock.now -= 365 * 86400
    assert pair.a.changes.lapse() == []
    assert pair.a.raw == raw


def test_cancel_goes_back_at_once_on_both(pair, raw):
    pair.a.changes.propose(with_forward(raw), "someone")
    assert pair.a.changes.cancel() == []
    assert pair.a.raw == pair.b.raw == raw


def test_the_other_router_can_confirm_after_a_failover(pair, raw):
    entry = pair.a.changes.propose(with_forward(raw), "someone")
    pair.a.up = False
    assert pair.b.changes.confirm() == (entry.number, False)
    pair.a.up = True
    pair.clock.now += change.CONFIRM_SECONDS + 1
    pair.a.changes.lapse()
    assert pair.a.raw == raw
    assert pair.a.changes.catch_up() == []
    assert pair.a.raw == pair.b.raw == with_forward(raw)


def test_confirming_too_late_is_refused(pair, raw):
    pair.a.changes.propose(with_forward(raw), "someone")
    pair.clock.now += change.CONFIRM_SECONDS + 1
    pair.a.changes.lapse()
    with pytest.raises(Refused) as error:
        pair.a.changes.confirm()
    assert codes(error) == {"nothing-waiting"}


# ---- refusals


def test_only_the_active_router_leads(pair, raw):
    with pytest.raises(Refused) as error:
        pair.b.changes.propose(with_forward(raw), "someone", anyway=True)
    assert codes(error) == {"not-active"}


@pytest.mark.parametrize("told", [False, True], ids=["at once", "after the routers told each other"])
def test_one_change_at_a_time(pair, raw, told):
    pair.a.changes.propose(with_forward(raw), "someone")
    if told:
        pair.beat()
    with pytest.raises(Refused) as error:
        pair.a.changes.propose(with_forward(raw, "other", 4), "someone", anyway=True)
    assert codes(error) == {"waiting"}
    assert pair.a.raw == pair.b.raw == with_forward(raw)


def test_a_page_opened_before_someone_elses_change_is_refused(pair, raw):
    seen = pair.a.changes.opened()
    confirmed(pair, with_forward(raw))
    with pytest.raises(Refused) as error:
        pair.a.changes.propose(raw, "someone", base=seen)
    assert codes(error) == {"changed-meanwhile"}


def test_a_page_opened_before_an_update_changed_a_default_is_refused(pair, raw, monkeypatch):
    seen, files = pair.a.changes.opened(), pair.a.changes.version()
    monkeypatch.setitem(settings.DEFAULTS, "port_mapping.lifetime_seconds", [60, 600])
    with pytest.raises(Refused) as error:
        pair.a.changes.propose(with_forward(raw), "someone", base=seen)
    assert codes(error) == {"changed-meanwhile"}
    assert pair.a.changes.version() == files  # the settings themselves are still the same as on the other router
    pair.a.changes.propose(with_forward(raw), "someone", base=pair.a.changes.opened())


def test_the_same_settings_are_not_a_change(pair, raw):
    with pytest.raises(Refused) as error:
        pair.a.changes.propose(raw, "someone")
    assert codes(error) == {"nothing-changed"}


@pytest.mark.parametrize("different", [{"routers": 1}, {"sync_addresses": "10.254.0.0/30"}], ids=["routers", "sync"])
def test_what_the_install_script_decides_cannot_be_changed(pair, raw, different):
    with pytest.raises(Refused) as error:
        pair.a.changes.propose({**raw, **different}, "someone", anyway=True)
    assert codes(error) == {"install-script"}


def test_bad_settings_never_reach_a_router(pair, raw):
    raw["networks"]["guest"]["vlan"] = 9999
    with pytest.raises(settings.SettingsError):
        pair.a.changes.propose(raw, "someone")
    assert pair.a.applier.used == pair.b.applier.used == []


def test_a_silent_partner_needs_an_override_and_catches_up_later(pair, raw):
    pair.b.up = False
    pair.clock.now += 10
    pair.beat()
    with pytest.raises(Refused) as error:
        pair.a.changes.propose(with_forward(raw), "someone")
    assert codes(error) == {"silent"}
    confirmed(pair, with_forward(raw), anyway=True)
    assert pair.b.raw == raw
    pair.b.up = True
    assert pair.b.changes.catch_up() == []
    assert pair.b.raw == with_forward(raw)
    assert pair.a.changes.digest() == pair.b.changes.digest()


def test_every_refusal_has_words():
    used = {"not-active", "waiting", "changed-meanwhile", "nothing-changed", "install-script", "missing-file", "silent"}
    used |= {"failing", "other-settings", "failed-there", "failed-here", "nothing-waiting", "busy", "no-such-change"}
    assert used | {"first-change", "changed-since"} <= set(change.WORDS)


# ---- the history


def test_undo_takes_back_one_change_and_keeps_the_later_one(pair, raw):
    first = confirmed(pair, with_forward(raw))
    confirmed(pair, with_forward(pair.a.raw, "later", 4))
    pair.a.changes.undo(first.number, "someone")
    pair.a.changes.confirm()
    assert pair.a.raw == pair.b.raw
    assert settings.check(pair.a.raw) == settings.check(with_forward(raw, "later", 4))
    newest = pair.b.changes.history.newest()
    assert (newest.kind, newest.of) == ("undo", first.number)


def test_undo_of_something_changed_since_is_refused(pair, raw):
    first = confirmed(pair, with_forward(raw))
    confirmed(pair, with_forward(raw, "game", 4))
    with pytest.raises(Refused) as error:
        pair.a.changes.undo(first.number, "someone")
    assert codes(error) == {"changed-since"}


def with_defaults(raw):
    """The same settings, as someone may write them by hand."""
    new = copy.deepcopy(raw)
    new["web_page"] = {"https": {"enabled": True, "certificate": "built-in"}, "http": {"enabled": False}}
    new["networks"]["guest"] = {**new["networks"]["guest"], "internet": True, "email": False}
    return new


def test_only_what_someone_changed_is_stored(pair, raw):
    confirmed(pair, with_forward(with_defaults(raw)))
    for router in (pair.a, pair.b):
        assert "web_page" not in router.raw
        assert not {"internet", "email"} & set(router.raw["networks"]["guest"])


def test_the_same_settings_written_another_way_are_no_change(pair, raw):
    by_hand = with_defaults(raw)
    for router in (pair.a, pair.b):
        router.applier.site.write_text(settings.write(by_hand))
    main = raw["connections"]["main"]
    turned = {**raw, "connections": {"main": dict(reversed(main.items()))}}
    for same in (by_hand, raw, turned):
        with pytest.raises(Refused) as error:
            pair.a.changes.propose(same, "someone")
        assert "nothing-changed" in codes(error)


def test_what_a_network_must_have_may_be_left_out_by_hand(pair, raw):
    """The page always sends the size and the range."""
    bare = copy.deepcopy(raw)
    for key in ("size", "dhcp_pool"):
        bare["networks"]["guest"].pop(key, None)
    for router in (pair.a, pair.b):
        router.applier.site.write_text(settings.write(bare))
    sent = copy.deepcopy(bare)
    sent["networks"]["guest"] |= {"size": 24, "dhcp_pool": "standard"}
    with pytest.raises(Refused) as error:
        pair.a.changes.propose(sent, "someone")
    assert "nothing-changed" in codes(error)
    sent["networks"]["guest"]["email"] = True
    first = confirmed(pair, sent)
    assert [where for where, *_ in pair.a.changes.differences(first.number)] == [("networks", "guest", "email")]
    sent["networks"]["guest"]["dhcp_pool"] = "large"
    confirmed(pair, sent)
    pair.a.changes.undo(first.number, "someone")
    pair.a.changes.confirm()
    guest = pair.a.raw["networks"]["guest"]
    assert guest["dhcp_pool"] == "large" and "email" not in guest


def test_writing_out_the_usual_domain_is_no_change(pair, raw):
    raw.pop("domain", None)
    with pytest.raises(Refused) as error:
        pair.a.changes.propose({**raw, "domain": settings.DEFAULTS["domain"]}, "someone")
    assert "nothing-changed" in codes(error)


def test_another_order_of_the_networks_is_a_change(pair, raw):
    """The first one is where the routers' names point."""
    turned = {**raw, "networks": dict(reversed(raw["networks"].items()))}
    confirmed(pair, turned)
    assert list(pair.b.raw["networks"]) == list(turned["networks"])


def test_undo_is_not_disturbed_by_defaults_that_were_left_out(pair, raw):
    """The file was written by hand. The first change from the page also leaves out what it repeats."""
    by_hand = with_defaults(raw)
    for router in (pair.a, pair.b):
        router.applier.site.write_text(settings.write(by_hand))
    first = confirmed(pair, with_forward(by_hand))
    assert [where for where, *_ in pair.a.changes.differences(first.number)] == [("port_forwards", "game")]
    later = copy.deepcopy(pair.a.raw)
    later["networks"]["guest"]["email"] = True
    confirmed(pair, later)
    pair.a.changes.undo(first.number, "someone")
    pair.a.changes.confirm()
    assert pair.a.raw["networks"]["guest"]["email"] is True
    assert pair.a.raw["port_forwards"] == raw["port_forwards"]


def test_back_to_an_older_version_is_a_new_change(pair, raw):
    confirmed(pair, with_forward(raw))
    confirmed(pair, with_forward(pair.a.raw, "later", 4))
    entry = pair.a.changes.back_to(1, "someone")
    pair.a.changes.confirm()
    assert entry.number == 4
    assert pair.a.raw == pair.b.raw == raw


@pytest.mark.parametrize(("number", "code"), [(1, "first-change"), (99, "no-such-change")])
def test_what_cannot_be_undone(pair, raw, number, code):
    confirmed(pair, with_forward(raw))
    with pytest.raises(Refused) as error:
        pair.a.changes.undo(number, "someone")
    assert codes(error) == {code}


def test_a_backup_from_a_single_router_fits_a_pair(pair, raw):
    confirmed(pair, with_forward(raw))
    pair.a.changes.restore(settings.write({"routers": 1, "reserved_vlans": [7], **raw}), "someone")
    assert pair.a.raw == pair.b.raw == raw


def test_a_backup_does_not_undo_what_the_install_script_decided(pair, raw):
    for r in (pair.a, pair.b):
        r.site.write_text(settings.write({**raw, "routers": 2, "reserved_vlans": [7]}))
    pair.beat()
    pair.a.changes.restore(settings.write({"reserved_vlans": [8], **with_forward(raw)}), "someone")
    assert (pair.b.raw["routers"], pair.b.raw["reserved_vlans"]) == (2, [7])


# ---- catching up


def test_the_newer_settings_win_whichever_router_has_them(pair, raw):
    confirmed(pair, with_forward(raw))
    # each is changed while the other one is off: router a twice, router b once and later
    for r, names in ((pair.a, ("one", "two")), (pair.b, ("three",))):
        r.other.up = False
        pair.active(r)
        for name in names:
            pair.clock.now += 10
            confirmed(pair, with_forward(r.raw, name, sum(name.encode())), r, anyway=True)
        r.other.up = True
    wanted = pair.a.raw
    for r in (pair.b, pair.a):
        assert r.changes.catch_up() == []
    assert pair.a.raw == pair.b.raw == wanted
    assert pair.a.changes.history.ids() == pair.b.changes.history.ids()


def test_nothing_is_fetched_while_a_change_waits(pair, raw):
    pair.a.changes.propose(with_forward(raw), "someone")
    assert pair.b.changes.catch_up() == []
    assert pair.b.changes.history.ids() == []


def test_settings_that_do_not_work_here_are_not_kept(pair, raw):
    pair.b.up = False
    pair.clock.now += 10
    confirmed(pair, with_forward(raw), anyway=True)
    pair.b.up = True
    pair.b.applier.breaks = "game"
    assert pair.b.changes.catch_up() == ["dns"]
    assert pair.b.raw == raw


# ---- certificates and passwords


CERTIFICATE = {n: base64.b64encode(n.encode()).decode() for n in ("tls/custom.crt", "tls/custom.key")}


def test_a_certificate_goes_to_both_and_stays_out_of_the_history(pair, raw):
    raw["web_page"] = {"https": {"certificate": "custom"}}
    with pytest.raises(Refused) as error:
        pair.a.changes.propose(raw, "someone")
    assert codes(error) == {"missing-file"}
    confirmed(pair, raw, files=CERTIFICATE)
    for r in (pair.a, pair.b):
        key = r.root / "etc/routemox/tls/custom.key"
        assert key.read_text() == "tls/custom.key"
        assert key.stat().st_mode & 0o077 == 0
        kept = "".join(p.read_text() for p in (r.root / "var/lib/routemox/history").iterdir())
        assert CERTIFICATE["tls/custom.key"] not in kept
    assert pair.b.changes.catch_up() == []  # the first entry, made on the active router
    assert pair.a.changes.digest() == pair.b.changes.digest()


@pytest.mark.parametrize("lost", [("crt", "key"), ("key",)])
@pytest.mark.parametrize("active", ["a", "b"])
@pytest.mark.parametrize("new", [True, False])
def test_the_real_certificate_wins_over_what_a_router_starts_with(pair, raw, lost, active, new):
    """Until it hears from the other one, nginx has the built-in certificate in the same place (setup.py). new: did this
    router never have the real one, or has it lost it?"""
    raw["web_page"] = {"https": {"certificate": "custom"}}
    confirmed(pair, raw, files=CERTIFICATE)
    tls = pair.b.root / "etc/routemox/tls"
    if new:
        (pair.b.changes.kept / "private.json").unlink()
    for end in ("crt", "key"):
        (tls / f"built-in.{end}").write_text("built-in")
    for end in lost:
        (tls / f"custom.{end}").unlink()
    setup.certificate(pair.b.changes.site(), pair.b.root, None)
    assert [(tls / f"custom.{end}").read_text() for end in ("crt", "key")] == ["built-in"] * 2
    pair.active(getattr(pair, active))
    for r in (pair.b, pair.a, pair.b):
        assert r.changes.catch_up() == []
    for r in (pair.a, pair.b):
        for end in ("crt", "key"):
            assert (r.root / f"etc/routemox/tls/custom.{end}").read_text() == f"tls/custom.{end}"


def test_an_unconfirmed_certificate_is_put_back(pair, raw):
    for r in (pair.a, pair.b):
        (r.root / "etc/routemox/tls/custom.crt").write_text("old")
    pair.a.changes.propose(raw, "someone", files=CERTIFICATE)
    pair.a.changes.cancel()
    for r in (pair.a, pair.b):
        assert (r.root / "etc/routemox/tls/custom.crt").read_text() == "old"
        assert not (r.root / "etc/routemox/tls/custom.key").exists()


@pytest.mark.parametrize("name", ["../../root/.ssh/authorized_keys", "site.yaml", "link/key"])
def test_only_known_files_can_be_read_or_written(pair, name):
    with pytest.raises(ValueError):
        pair.a.changes.answer("file", {"name": name})
    with pytest.raises(ValueError):
        pair.a.changes.write_private_files({name: ""})


@pytest.mark.parametrize("file", ["tls/built-in.crt", "tls/built-in.key", "ssh/host-key", "ssh/host-key.pub"])
def test_a_new_router_takes_what_browsers_and_ssh_already_trust(pair, file):
    for r in (pair.a, pair.b):
        (r.root / "etc/routemox" / file).parent.mkdir(exist_ok=True)
        (r.root / "etc/routemox" / file).write_text(r.name)
    pair.active(pair.b)
    for r in (pair.b, pair.a):
        assert r.changes.catch_up() == []
    for r in (pair.a, pair.b):
        assert (r.root / "etc/routemox" / file).read_text() == "b"
    assert (pair.a.root / "etc/routemox" / file).stat().st_mode & 0o077 == 0
    assert pair.a.changes.digest() == pair.b.changes.digest()


def without_ssh(raw):
    return {**raw, "ssh": {**raw["ssh"], "enabled": False}}


def write_host_keys(pair):
    for r in (pair.a, pair.b):
        for name in change.HOST_KEY:
            (r.root / "etc/routemox" / name).parent.mkdir(exist_ok=True)
            (r.root / "etc/routemox" / name).write_text(f"{r.name} {name}")


def test_the_host_key_counts_only_while_people_may_sign_in(pair, raw):
    """During an update, the other router may have a version that does not know this file yet."""
    write_host_keys(pair)
    assert set(change.HOST_KEY) <= set(pair.a.changes.private())
    confirmed(pair, without_ssh(raw))
    assert set(change.HOST_KEY).isdisjoint(pair.a.changes.private())
    assert pair.b.changes.catch_up() == []
    assert pair.a.changes.digest() == pair.b.changes.digest()


def test_both_routers_have_the_same_host_key_as_soon_as_ssh_is_on(pair, raw):
    confirmed(pair, without_ssh(raw))
    write_host_keys(pair)
    pair.a.changes.propose(raw, "someone")
    for name in change.HOST_KEY:
        assert (pair.b.root / "etc/routemox" / name).read_text() == f"a {name}"
    pair.a.changes.cancel()
    assert (pair.b.root / "etc/routemox" / change.HOST_KEY[0]).read_text().startswith("b ")


def test_turning_ssh_on_makes_a_host_key_that_is_missing(pair, raw):
    confirmed(pair, without_ssh(raw))
    confirmed(pair, raw)
    files = [(r.root / "etc/routemox" / change.HOST_KEY[1]).read_text() for r in (pair.a, pair.b)]
    assert files[0] == files[1]
    assert public_keys.fingerprint(files[0])


def test_a_private_file_of_a_newer_version_stops_nothing(pair, raw):
    pair.b.up = False
    pair.clock.now += 10
    confirmed(pair, with_forward(raw), anyway=True)
    pair.b.up = True
    ask = pair.b.ask

    def newer(verb, given=None):
        said = ask(verb, given)
        if verb == "history":
            said["files"]["from/the-future"] = {"sha": "x", "at": 5}
        return said

    pair.b.changes.partner = newer
    assert pair.b.changes.catch_up() == []
    assert pair.b.raw == with_forward(raw)


def test_the_link_lets_every_request_through_that_this_program_makes():
    """The other router refuses anything else before `answer` sees it."""
    folder = Path(change.__file__).parent
    asked = {v for f in folder.rglob("*.py") for v in re.findall(r"partner\(\s*\"([a-z-]+)\"", f.read_text())}
    assert {"try", "attackers"} <= asked <= set(link.VERBS)


def public_key(letter, comment):
    blob = b"".join(len(p).to_bytes(4, "big") + p for p in (b"ssh-ed25519", letter * 32))
    return f"ssh-ed25519 {base64.b64encode(blob).decode()} {comment}"


KEYS = [public_key(b"1", "stolen"), public_key(b"2", "mine")]


def with_keys(raw, *keys, **more):
    return {**raw, "ssh": {"enabled": True, "keys": list(keys), **more}}


@pytest.mark.parametrize("way", ["back", "restore"])
def test_older_settings_leave_ssh_as_it_is_now(pair, raw, way):
    """A stolen laptop's key does not come back, and nobody loses the key that is used now."""
    stolen, mine = KEYS
    first = confirmed(pair, with_keys(raw, stolen)).number
    now = with_keys(raw, mine)
    now["networks"] = {**raw["networks"], "guest": {**raw["networks"]["guest"], "ssh": True}}
    now["networks"]["home"] = {**raw["networks"]["home"], "ssh": False}
    confirmed(pair, with_forward(now))
    old = settings.write(with_keys(raw, stolen))
    changes = pair.a.changes
    changes.back_to(first, "someone") if way == "back" else changes.restore(old, "someone")
    changes.confirm()
    site = changes.site()
    assert site.ssh_keys == (mine,)
    assert [n.name for n in site.networks.values() if n.ssh] == ["guest"]
    assert len(pair.a.raw["port_forwards"]) == len(raw["port_forwards"])


def test_ssh_that_is_off_stays_off_with_older_settings(pair, raw):
    first = confirmed(pair, with_keys(raw, KEYS[1])).number
    confirmed(pair, with_forward(with_keys(raw, KEYS[1], enabled=False)))
    pair.a.changes.back_to(first, "someone")
    pair.a.changes.confirm()
    assert pair.a.changes.site().ssh_keys == ()
    assert pair.a.raw["ssh"]["keys"] == [KEYS[1]]


@pytest.mark.parametrize("enabled", [True, False])
def test_settings_from_before_ssh_stay_without_it(pair, raw, enabled):
    """`./install back` restores them for a version that would refuse even the name of the setting."""
    now = with_keys(raw, KEYS[1], enabled=enabled)
    confirmed(pair, now)
    before = {k: v for k, v in with_forward(raw).items() if k != "ssh"}
    before["networks"] = {name: {k: v for k, v in n.items() if k != "ssh"} for name, n in raw["networks"].items()}
    pair.a.changes.restore(settings.write(before), "someone")
    pair.a.changes.confirm()
    for r in (pair.a, pair.b):
        assert "ssh" not in r.raw
        assert not any("ssh" in n for n in r.raw["networks"].values())


@pytest.mark.parametrize("way", ["back", "restore"])
def test_undoing_a_step_back_brings_everything_but_the_keys(pair, raw, way):
    """docs/maintenance.md promises it for `./install back`."""
    without = {k: v for k, v in raw.items() if k != "ssh"}
    first = confirmed(pair, without).number
    confirmed(pair, with_forward(with_keys(raw, *KEYS)))
    changes = pair.a.changes
    changes.back_to(first, "someone") if way == "back" else changes.restore(settings.write(without), "someone")
    changes.confirm()
    changes.undo(changes.history.newest().number, "someone")
    changes.confirm()
    assert pair.a.raw["port_forwards"] == with_forward(raw)["port_forwards"]
    assert changes.site().ssh_keys == ()


def test_ssh_is_off_when_no_network_is_left_that_may_use_it(pair, raw):
    now = with_keys(raw, KEYS[1])
    now["networks"] = {name: {**n, "ssh": False} for name, n in raw["networks"].items()}
    now["networks"]["lab"] = {"vlan": 77, "third_octet": 77, "ssh": True}
    confirmed(pair, now)
    pair.a.changes.restore(settings.write(with_forward(raw)), "someone")
    pair.a.changes.confirm()
    assert pair.a.changes.site().ssh_keys == ()


def test_ssh_stays_on_when_tailscale_is_the_only_way_left(pair, raw):
    now = with_keys(raw, KEYS[1])
    now["networks"] = {name: {**n, "ssh": False} for name, n in raw["networks"].items()}
    now["tailscale"] = {"enabled": True}
    confirmed(pair, now)
    for away, keys in (({"enabled": True}, (KEYS[1],)), ({"enabled": False}, ())):
        pair.a.changes.restore(settings.write({**with_forward(raw), "tailscale": away}), "someone")
        assert pair.a.changes.site().ssh_keys == keys
        pair.a.changes.cancel()


def test_a_backup_from_elsewhere_lets_nobody_in(pair, raw):
    confirmed(pair, {k: v for k, v in raw.items() if k != "ssh"})
    pair.a.changes.restore(settings.write(with_forward(with_keys(raw, *KEYS))), "someone")
    pair.a.changes.confirm()
    assert pair.a.changes.site().ssh_keys == ()
    assert len(pair.a.raw["port_forwards"]) == len(with_forward(raw)["port_forwards"])


def test_a_key_added_by_mistake_can_be_undone_but_a_removal_cannot(pair, raw):
    confirmed(pair, with_keys(raw, KEYS[1]))
    added = confirmed(pair, with_keys(raw, *KEYS)).number
    pair.a.changes.undo(added, "someone")
    pair.a.changes.confirm()
    assert pair.a.raw["ssh"]["keys"] == [KEYS[1]]
    with pytest.raises(Refused) as error:
        pair.a.changes.undo(pair.a.changes.history.newest().number, "someone")
    assert codes(error) == {"removed-key"}


def test_a_new_comment_does_not_make_it_another_key(pair, raw):
    confirmed(pair, with_keys(raw, KEYS[1]))
    renamed = confirmed(pair, with_keys(raw, KEYS[1] + " at home")).number
    pair.a.changes.undo(renamed, "someone")
    pair.a.changes.confirm()
    assert pair.a.raw["ssh"]["keys"] == [KEYS[1]]


@pytest.mark.parametrize("ssh", [None, {}, {"keys": None}, {"enabled": False}])
def test_a_section_left_empty_by_hand_has_no_keys(ssh):
    assert change.people({"ssh": ssh}) == set()


def test_ssh_is_not_turned_on_without_a_host_key(pair, raw):
    confirmed(pair, without_ssh(raw))
    write_host_keys(pair)
    pair.a.changes.run = lambda *command, **more: None  # ssh-keygen fails
    for r in (pair.a, pair.b):
        for name in change.HOST_KEY:
            (r.root / "etc/routemox" / name).unlink()
    with pytest.raises(Refused) as error:
        pair.a.changes.propose(raw, "someone")
    assert codes(error) == {"no-host-key"}
    assert pair.b.applier.used[-1] == pair.b.site.read_text()


def test_a_missing_host_key_comes_from_the_other_router(pair, raw):
    confirmed(pair, without_ssh(raw))
    write_host_keys(pair)
    pair.a.changes.run = lambda *command, **more: None  # none is made
    for name in change.HOST_KEY:
        (pair.a.root / "etc/routemox" / name).unlink()
    confirmed(pair, raw)
    for r in (pair.a, pair.b):
        assert (r.root / "etc/routemox" / change.HOST_KEY[0]).read_text().startswith("b ")


def test_a_second_command_waits_for_the_first_and_then_gives_up(pair, monkeypatch):
    monkeypatch.setattr(change, "LOCK_SECONDS", 0.2)
    started = time.monotonic()
    with pair.a.changes.lock(), pytest.raises(Refused) as error, pair.a.changes.lock():
        pass
    assert codes(error) == {"busy"}
    assert time.monotonic() - started >= 0.2


@pytest.mark.parametrize("asked", ["", "id", "history; id", "history extra", "/usr/lib/openssh/sftp-server"])
def test_the_other_routers_key_gets_nothing_but_answers(pair, monkeypatch, asked):
    monkeypatch.setenv("SSH_ORIGINAL_COMMAND", asked)
    monkeypatch.setattr("sys.stdin", None)  # refused before anything is read
    with pytest.raises(ValueError):
        link.answer(pair.a.changes)


def test_every_question_has_an_answer(pair, raw):
    entry = pair.a.changes.propose(with_forward(raw), "someone")
    given = {"id": entry.id, "ids": [entry.id], "name": "tls/built-in.crt", "seconds": 5, "files": {}}
    given["entry"] = entry.facts
    for verb in link.VERBS:
        try:
            assert isinstance(pair.b.changes.answer(verb, given), dict)
        except Refused:
            assert verb in ("try", "drop")  # one is waiting already, and then it is kept


def test_the_other_router_gets_the_blacklist_over_the_link(pair, monkeypatch):
    names, done = [f"ad{i}.example" for i in range(blocklist.LEAST_NAMES)], []

    def run(*command, seconds):
        done.append(command)
        return type("Done", (), {"returncode": 0})()

    a, b = (Blocklist(r.changes, fetch=lambda: zone(names, 1), run=run) for r in (pair.a, pair.b))
    assert "list" in link.VERBS
    assert a.renew(active=True) is None
    assert b.renew(active=False) is None
    assert (a.names(), a.state()["id"]) == (b.names(), b.state()["id"])
    assert len(done) == 2
    pair.a.up = False
    pair.a.changes.partner, before = None, b.state()
    assert b.renew(active=False) == "no-answer"
    assert b.state()["id"] == before["id"]


# ---- a power cut, a full disk or a clock that is wrong


def test_a_repair_that_ends_the_fault_is_kept(pair, raw):
    """In keepalived's fault state nobody is active. The change that mends it changes the role."""
    pair.active(None)
    for r in (pair.a, pair.b):
        role, used = r.root / "run/routemox/role", r.applier.apply
        role.write_text("FAULT")

        def repair(old, new, extra=(), carry_on=False, role=role, used=used, to=ACTIVE if r is pair.a else IDLE):
            role.write_text(to)
            return used(old, new, extra, carry_on)

        r.applier.apply = repair
    pair.beat()
    pair.a.changes.propose(with_forward(raw), "someone", anyway=True)
    assert pair.a.changes.pending() and pair.b.changes.pending()


def interrupted(router):
    """The power fails after the change is in the history, and before it is off the record of waiting changes."""
    waiting = router.changes.pending()
    router.changes.confirm()
    (router.root / "var/lib/routemox/pending.json").write_text(json.dumps(waiting))


@pytest.mark.parametrize("who", ["a", "b", "ab"])
def test_a_confirmed_change_stays_even_if_the_power_failed_while_confirming(pair, raw, who):
    new = with_forward(raw)
    pair.a.changes.propose(new, "someone")
    waiting = pair.a.changes.pending()
    pair.a.changes.confirm()
    for r in (getattr(pair, name) for name in who):
        (r.root / "var/lib/routemox/pending.json").write_text(json.dumps(waiting))
    pair.clock.now += 1000
    for r in (pair.a, pair.b):
        r.changes.lapse()
        assert r.raw == new
        assert r.changes.pending() is None
    pair.b.changes.catch_up()  # for the very first entry, which only the active router writes
    assert pair.a.changes.digest() == pair.b.changes.digest()


def test_confirming_again_finishes_what_was_cut_short(pair, raw):
    pair.a.changes.propose(with_forward(raw), "someone")
    interrupted(pair.a)
    pair.a.changes.confirm()
    assert pair.a.changes.pending() is None


@pytest.mark.parametrize("silent", [False, True])
def test_a_change_that_could_not_be_fetched_is_tried_again(pair, raw, silent):
    confirmed(pair, raw | {"domain": "one.test"})
    pair.b.up = False
    pair.beat()
    pair.clock.now += 10
    entry = pair.a.changes.propose(with_forward(raw), "someone", anyway=True)
    pair.a.changes.confirm()
    pair.b.up, pair.b.applier.breaks = True, "25565"
    assert pair.b.changes.catch_up()
    # it knows the entry now, and still must not count as being in step
    assert pair.b.changes.history.get(entry.id)
    assert pair.b.changes.behind()
    assert pair.a.changes.digest() != pair.b.changes.digest()
    pair.b.applier.breaks = None
    pair.a.up = not silent
    assert pair.b.changes.catch_up() == []
    assert not pair.b.changes.behind()
    assert pair.a.changes.digest() == pair.b.changes.digest()


@pytest.mark.parametrize("new", "ab")
def test_a_router_made_again_takes_everything_from_the_one_that_was_left(pair, raw, new):
    fresh, left = (pair.a, pair.b) if new == "a" else (pair.b, pair.a)
    pair.active(left)
    confirmed(pair, raw | {"domain": "one.test"}, left)
    entry = confirmed(pair, with_forward(raw), left)
    for file in ("history", "files.json"):  # as in a new container, except for the settings that it was made with
        gone = fresh.root / "var/lib/routemox" / file
        shutil.rmtree(gone) if gone.is_dir() else gone.unlink(missing_ok=True)
    (fresh.root / "etc/routemox/secrets/email-login").write_text("")
    before = left.changes.digest()
    for r in (left, fresh, left):
        assert r.changes.catch_up() == []
    assert left.changes.digest() == before == fresh.changes.digest()
    assert fresh.changes.history.newest().id == entry.id
    assert fresh.raw == left.raw == with_forward(raw)


def test_an_update_does_not_bring_back_the_settings_of_a_router_that_is_behind(pair, raw):
    confirmed(pair, raw | {"domain": "one.test"})
    pair.b.up = False
    pair.beat()
    pair.clock.now += 10
    pair.a.changes.propose(with_forward(raw), "someone", anyway=True)
    pair.a.changes.confirm()
    pair.b.up, pair.b.applier.breaks = True, "25565"
    assert pair.b.changes.catch_up()
    setup.record(pair.b.root)  # what an update does
    assert pair.b.changes.history.ids() == pair.a.changes.history.ids()
    assert pair.b.changes.behind()
    pair.b.applier.breaks = None
    for r in (pair.b, pair.a):
        assert r.changes.catch_up() == []
        assert r.raw == with_forward(raw)


def test_when_going_back_is_impossible_it_is_tried_again(pair, raw):
    pair.a.changes.propose(with_forward(raw), "someone")
    normal = pair.b.applier.apply

    def full(*_):
        raise OSError(28, "No space left on device")

    pair.b.applier.apply = full
    pair.clock.now += change.CONFIRM_SECONDS + 1
    assert pair.b.changes.lapse()
    assert pair.b.changes.pending()
    assert pair.b.changes.lapse() is None  # not at once
    pair.b.applier.apply = normal
    pair.clock.now += change.AGAIN_SECONDS + 1
    pair.b.changes.lapse()
    assert pair.b.raw == raw
    assert pair.b.changes.pending() is None


def test_going_back_does_every_step_even_if_one_fails(pair, raw):
    pair.a.changes.propose(with_forward(raw), "someone")
    pair.b.applier.breaks = "home"  # in the old settings too
    pair.clock.now += change.CONFIRM_SECONDS + 1
    pair.b.changes.lapse()
    assert pair.b.raw == raw
    assert pair.b.changes.pending() is None


def test_settings_only_the_other_version_understands_are_refused_there(pair, raw, monkeypatch):
    load = settings.load

    def older(text):
        if "25565" in text:
            raise settings.SettingsError([settings.Problem("port_forwards", "unknown-setting")])
        return load(text)

    entry = pair.a.changes.history.next(settings.write(with_forward(raw)), "someone", "change")
    monkeypatch.setattr(change.settings, "load", older)
    assert pair.b.changes.try_out(entry, {}, 60)
    assert pair.b.changes.pending() is None


def from_a_newer_version(raw):
    """Settings with one that this version does not know"""
    text = settings.write(raw | {"tomorrow": 1})
    with pytest.raises(settings.SettingsError):
        settings.load(text)
    return text


def test_a_new_router_catches_up_past_a_change_made_with_a_newer_version(pair, raw):
    """Somebody updated, changed the settings, went back to this version, and then replaced router b."""
    a, b = pair.a.changes, pair.b.changes
    now = settings.write(with_forward(raw))
    for text in (settings.write(raw), from_a_newer_version(raw), now):
        a.history.add(a.history.next(text, "someone", "change"))
    pair.a.site.write_text(now)
    a.share(change.accounts.FILE, b"people")
    assert b.catch_up() == []
    assert b.text() == now
    assert b.history.entries() == a.history.entries()
    assert b.private()[change.accounts.FILE] == a.private()[change.accounts.FILE]
    assert a.digest() == b.digest()


def later_facts(entry, **more):
    return change.Entry.read({**entry.facts, "kind": "merge", "approved_by": "kim", **more})


def test_a_pair_works_on_with_entries_that_a_later_version_made(pair, raw):
    """Somebody updated, changed the settings in a new way, and went back to this version."""
    a, b = pair.a.changes, pair.b.changes
    a.history.add(later_facts(a.history.next(settings.write(raw), "someone", "change")))
    pair.a.site.write_text(settings.write(raw))
    assert b.catch_up() == []
    assert b.history.entries() == a.history.entries()
    assert b.text() == a.text()
    assert a.digest() == b.digest()
    pair.beat()
    a.propose(with_forward(raw), "someone")
    a.confirm()
    assert b.history.newest() == a.history.newest()
    assert a.history.newest().number == 2


def test_a_change_from_a_router_with_a_later_version_is_tried_and_kept(pair, raw):
    """While only one router of a pair is updated"""
    a, b = pair.a.changes, pair.b.changes
    entry = later_facts(a.history.next(settings.write(with_forward(raw)), "someone", "change"))
    assert b.answer("try", {"entry": entry.facts, "files": {}, "seconds": 60}) == {"failed": []}
    b.answer("keep", {"id": entry.id})
    assert b.history.newest().facts == entry.facts
    assert b.text() == entry.settings


@pytest.mark.parametrize("empty", [False, True])
@pytest.mark.parametrize("odd", [{}, {"of": "x"}])
def test_what_cannot_be_taken_is_not_asked_for_all_the_time(pair, raw, empty, odd):
    """From a later version. Once it is gone, nothing is left of the trouble."""
    a, b = pair.a.changes, pair.b.changes
    if not empty:
        b.history.add(b.history.next(settings.write(raw), "someone", "change"))
        a.history.receive([e.facts for e in b.history.entries()])
    text = settings.write(raw) if odd else from_a_newer_version(raw)
    entry = change.Entry.read({**a.history.next(text, "someone", "change").facts, **odd})
    answer = b.partner
    b.partner = lambda verb, given=None: (
        {"entries": [entry.facts]} if verb == "entries" else {**answer("history"), "ids": [*a.history.ids(), entry.id]}
    )
    with pytest.raises((settings.SettingsError, ValueError)):
        b.catch_up()
    assert b.trouble()["count"] == 1
    assert not b.may_try(b.trouble()["theirs"])
    assert b.may_try("something new there")
    b.partner = answer
    assert b.catch_up() == []
    assert b.trouble() == {}


def test_a_change_with_a_newer_version_does_not_count_if_this_router_has_a_later_one(pair, raw):
    """Both were changed while they could not reach each other."""
    a, b = pair.a.changes, pair.b.changes
    first = a.history.next(settings.write(raw), "someone", "change")
    a.history.add(first)
    b.history.add(first)
    theirs = a.history.next(from_a_newer_version(raw), "someone", "change")
    a.history.add(theirs)
    now = settings.write(with_forward(raw))
    for text in (settings.write(raw), now):
        b.history.add(b.history.next(text, "someone", "change"))
    pair.b.site.write_text(now)
    assert b.catch_up() == []
    assert b.text() == now
    assert b.history.get(theirs.id) == theirs


@pytest.mark.parametrize("damaged", [False, True])
@pytest.mark.parametrize("apart", [False, True])
def test_nothing_is_fetched_if_only_the_other_version_understands_what_would_count(pair, raw, apart, damaged):
    """With only the older ones of these changes, this router would take its own old settings for a later change once it
    has the newer version too, and both routers would use them.

    apart: this router has an entry with the same number. damaged: the other router's last entry cannot be read."""
    a, b = pair.a.changes, pair.b.changes
    first = a.history.next(settings.write(raw), "someone", "change")
    a.history.add(first)
    b.history.add(first, *([b.history.next(settings.write(with_forward(raw)), "someone", "change")] if apart else []))
    pair.b.site.write_text(b.history.newest().settings)
    for name in ("one.test", "two.test"):
        a.history.add(a.history.next(from_a_newer_version(raw | {"domain": name}), "someone", "change"))
    if damaged:
        last = a.history.next(settings.write(raw), "someone", "change")
        a.history.add(last)
        (a.history.folder / f"{last.id}.json").write_text("{")
    before, had = b.text(), b.history.ids()
    for _ in range(2):
        with pytest.raises(settings.SettingsError):
            b.catch_up()
        setup.record(pair.b.root)  # what an update does
        assert (b.text(), b.history.ids()) == (before, had)


@pytest.mark.parametrize("ours", ["2000-01-01T00:00:00.000Z", "2999-01-01T00:00:00.000Z"])
def test_of_two_changes_with_one_number_the_later_one_decides(pair, raw, ours):
    """Each router was changed once, and this one does not understand the other one's change."""
    a, b = pair.a.changes, pair.b.changes
    theirs = a.history.next(from_a_newer_version(raw), "someone", "change")
    a.history.add(theirs)
    b.history.add(replace(theirs, settings=settings.write(raw), at=ours))
    had = b.history.ids()
    if ours > theirs.at:
        assert b.catch_up() == []
        assert b.history.newest().id == had[0]
        assert theirs.id in b.history.ids()
    else:
        with pytest.raises(settings.SettingsError):
            b.catch_up()
        assert b.history.ids() == had


def test_of_two_changes_with_one_number_only_the_later_one_must_be_understood(pair, raw):
    a, b = pair.a.changes, pair.b.changes
    a.history.add(a.history.next(settings.write(raw), "someone", "change"))
    theirs = a.history.next(from_a_newer_version(raw), "someone", "change")
    later = "2999-01-01T00:00:00.000Z"
    counts = replace(theirs, settings=settings.write(with_forward(raw)), at=later)
    a.history.add(theirs, counts)
    assert b.catch_up() == []
    assert b.text() == counts.settings
    assert b.history.ids() == a.history.ids()


def test_a_power_failure_while_the_history_is_fetched_leaves_the_newest_entry(pair, raw, monkeypatch):
    a, b = pair.a.changes, pair.b.changes
    for name in ("one.test", "two.test", "three.test"):
        a.history.add(a.history.next(settings.write(raw | {"domain": name}), "someone", "change"))
    write, written = history.write_private, []

    def once(*given):
        if written:
            raise OSError(5, "Input/output error")
        written.append(given)
        write(*given)

    monkeypatch.setattr(history, "write_private", once)
    with pytest.raises(OSError):
        b.catch_up()
    assert b.history.entries() == [a.history.newest()]
    monkeypatch.setattr(history, "write_private", write)
    assert b.catch_up() == []
    assert b.history.ids() == a.history.ids()


def test_what_a_router_said_before_it_stopped_no_longer_counts(pair, raw):
    pair.a.changes.propose(with_forward(raw), "someone")
    pair.beat()
    pair.b.up = False
    pair.a.changes.confirm()
    pair.clock.now += 86400
    pair.beat()
    with pytest.raises(Refused) as error:
        pair.a.changes.propose(raw, "someone")
    assert codes(error) == {"silent"}
    pair.a.changes.propose(raw, "someone", anyway=True)


def test_the_link_vlans_belong_to_the_install_script(pair, raw):
    for r in (pair.a, pair.b):
        r.site.write_text(settings.write(raw | {"reserved_vlans": [99]}))
    pair.beat()
    with pytest.raises(Refused) as error:
        pair.a.changes.propose(with_forward(raw), "someone")
    assert codes(error) == {"install-script"}


def test_a_newer_file_wins_even_if_a_clock_was_ahead(pair):
    name = change.accounts.FILE
    pair.clock.now += 3600
    pair.b.changes.share(name, b"with the wrong clock")
    pair.a.changes.catch_up()
    pair.clock.now -= 3600
    pair.a.changes.share(name, b"newest")
    for r in (pair.a, pair.b, pair.a):
        r.changes.catch_up()
    assert (pair.a.root / "etc/routemox" / name).read_bytes() == b"newest"
    assert (pair.b.root / "etc/routemox" / name).read_bytes() == b"newest"


def changed_apart(pair, raw, *steps):
    """steps: (router, name) for each change made while the other router could not be reached"""
    confirmed(pair, raw | {"domain": "one.test"})
    for r in (pair.a, pair.b):
        r.changes.catch_up()
        assert r.changes.apart() == []  # asked before, as the page does
    made = {}
    for i, (r, name) in enumerate(steps):
        other = pair.b if r is pair.a else pair.a
        other.up = False
        pair.active(r)
        pair.clock.now += 10
        made[name] = r.changes.propose(with_forward(r.raw, name, 1000 + i), "kim", anyway=True)
        r.changes.confirm()
        other.up = True
    pair.active(pair.a)
    for r in (pair.a, pair.b):
        r.changes.catch_up()
    pair.beat()  # each router reports its settings to the other one
    return made


def test_after_changes_apart_both_routers_say_which_one_lost(pair, raw):
    made = changed_apart(pair, raw, (pair.a, "one"), (pair.a, "two"), (pair.b, "three"))
    # the line with the higher number counts, although the other change is more recent
    assert {f["name"] for f in pair.a.raw["port_forwards"]} >= {"one", "two"}
    for r in (pair.a, pair.b):
        assert [e.id for e in r.changes.apart()] == [made["three"].id]


def test_only_the_last_change_of_a_line_is_named(pair, raw):
    made = changed_apart(
        pair, raw, (pair.a, "one"), (pair.b, "two"), (pair.b, "three"), (pair.a, "four"), (pair.a, "five")
    )
    assert [e.id for e in pair.a.changes.apart()] == [made["three"].id]


def test_a_line_whose_beginning_is_gone_is_not_named(pair, raw):
    """Such as after 100 changes. Nobody can say where it belongs."""
    made = changed_apart(pair, raw, (pair.a, "one"), (pair.a, "two"), (pair.b, "three"))
    history = pair.a.changes.history
    for id in history.ids():
        if int(id[:6]) < made["three"].number:
            (history.folder / f"{id}.json").unlink()
    assert made["three"].id in history.ids()
    assert pair.a.changes.apart() == []


def test_without_changes_apart_nothing_is_lost(pair, raw):
    for i in range(3):
        confirmed(pair, with_forward(pair.a.raw if i else raw, f"x{i}", 1000 + i))
        pair.b.changes.catch_up()
    pair.a.changes.undo(pair.a.changes.history.newest().number, "kim")
    pair.a.changes.confirm()
    assert pair.a.changes.apart() == pair.b.changes.apart() == []


def test_the_other_settings_can_be_used_and_then_nobody_is_asked_again(pair, raw):
    made = changed_apart(pair, raw, (pair.a, "one"), (pair.a, "two"), (pair.b, "three"))
    lost = made["three"].id
    pair.a.changes.back_to(lost, "kim")
    pair.a.changes.cancel()  # or nobody confirms it: the question stays, also after another change
    pair.beat()
    confirmed(pair, with_forward(pair.a.raw, "other", 5000))
    assert [e.id for e in pair.a.changes.apart()] == [e.id for e in pair.b.changes.apart()] == [lost]
    pair.a.changes.back_to(lost, "kim")
    pair.a.changes.confirm()
    pair.beat()
    assert pair.a.changes.apart() == pair.b.changes.apart() == []
    names = {f["name"] for f in pair.a.raw["port_forwards"]}
    assert "three" in names and not names & {"one", "two"}
    assert pair.a.raw == pair.b.raw
    for _ in range(2):
        pair.a.ask("decided", {"ids": pair.a.changes.decided([lost])})
        assert pair.a.changes.apart() == pair.b.changes.apart() == []


def test_ssh_keys_of_today_do_not_bring_the_question_back(pair, raw):
    """Going back keeps them, so the settings are not quite the same ones."""
    made = changed_apart(pair, raw, (pair.a, "one"), (pair.a, "two"), (pair.b, "three"))
    pair.a.changes.back_to(made["three"].id, "kim")
    pair.a.changes.confirm()
    for r in (pair.a, pair.b):
        assert made["three"].id in json.loads((r.changes.kept / "apart.json").read_text())


def test_the_same_change_on_both_routers_is_no_question(pair, raw):
    changed_apart(pair, raw, (pair.a, "one"), (pair.b, "two"))
    lost = pair.a.changes.apart()
    assert len(lost) == 1
    pair.a.changes.propose(settings.read(lost[0].settings), "kim")  # by hand, or through the history long ago
    pair.a.changes.confirm()
    pair.beat()
    confirmed(pair, with_forward(pair.a.raw, "later", 5000))
    assert pair.a.changes.apart() == []


def test_what_was_changed_apart_before_the_update_is_not_asked_about(pair, raw):
    changed_apart(pair, raw, (pair.a, "one"), (pair.b, "two"))
    assert pair.a.changes.apart()
    pair.a.changes.ask_only_from_now_on()
    assert pair.a.changes.apart() == []
    pair.b.changes.decided([])
    pair.b.changes.ask_only_from_now_on()
    assert pair.b.changes.apart() == []


def test_the_watch_service_sees_to_that_when_it_starts(monkeypatch, capsys):
    asked = []

    def ask_only_from_now_on():
        asked.append(1)
        raise OSError(28, "full")  # it goes on all the same

    def step(now):
        raise SystemExit

    watch = SimpleNamespace(
        router="a", container=1, program="x", open=lambda: None, step=step, say_goodbye=lambda: None
    )
    watch.changes = SimpleNamespace(ask_only_from_now_on=ask_only_from_now_on)
    monkeypatch.setattr(live.signal, "signal", lambda *_: None)
    with pytest.raises(SystemExit):
        live.Watch.forever(watch)
    assert asked == [1]


def test_a_new_router_learns_what_was_decided(pair, raw):
    """It starts with an empty history, so it cannot know that these differences are old."""
    changed_apart(pair, raw, (pair.a, "one"), (pair.b, "two"))
    pair.a.changes.ask_only_from_now_on()
    for file in pair.b.changes.history.folder.iterdir():
        file.unlink()
    pair.b.changes.ask_only_from_now_on()
    pair.b.changes.catch_up()
    assert len(pair.b.changes.history.ids()) == len(pair.a.changes.history.ids())
    assert pair.b.changes.apart() == []


def test_after_the_first_start_a_new_question_stays(pair, raw):
    for r in (pair.a, pair.b):
        r.changes.ask_only_from_now_on()
    changed_apart(pair, raw, (pair.a, "one"), (pair.b, "two"))
    for r in (pair.a, pair.b):
        r.changes.ask_only_from_now_on()
        assert len(r.changes.apart()) == 1


def test_on_the_command_line_an_id_says_which_one_is_meant(pair, raw, monkeypatch, capsys):
    """Both have the same number, and the number alone means the one that counts."""
    made = changed_apart(pair, raw, (pair.a, "one"), (pair.b, "two"))
    monkeypatch.setattr(__main__, "this_router", lambda: "a")
    monkeypatch.setattr(__main__.change, "Changes", lambda router: pair.a.changes)
    [lost] = pair.a.changes.apart()
    [other] = [e for e in made.values() if e.id != lost.id]
    assert lost.number == other.number
    capsys.readouterr()
    assert __main__.main(["history"]) == 0
    listed = capsys.readouterr().out.splitlines()
    assert [line.count("NOT-USED") for line in listed if lost.id in line] == [1]
    assert [line.count("NOT-USED") for line in listed if other.id in line] == [0]
    assert __main__.main(["back", lost.id]) == 0
    assert __main__.main(["confirm"]) == 0
    assert pair.a.raw["port_forwards"] == settings.read(lost.settings)["port_forwards"]
    assert pair.a.changes.apart() == []
    with pytest.raises(SystemExit):
        __main__.main(["back", "nonsense"])


def test_a_time_limit_is_shown_only_when_a_change_can_be_confirmed(pair, monkeypatch, capsys):
    """Before that, the limit is the longest time for trying it, which says nothing to the reader."""
    monkeypatch.setattr(__main__, "this_router", lambda: "a")
    monkeypatch.setattr(__main__.change, "Changes", lambda router: pair.a.changes)
    until = time.mktime((2027, 1, 2, 11, 22, 33, 0, 0, -1))
    for trying in (True, False):
        waiting = {"id": "000009-abc", "until": until, "trying": trying, "entry": {"number": 9}}
        monkeypatch.setattr(pair.a.changes, "pending", lambda waiting=waiting: waiting)
        capsys.readouterr()
        assert __main__.main(["history"]) == 0
        assert (time.strftime("%X", time.localtime(until)) in capsys.readouterr().out) is not trying


def test_a_decision_about_something_unknown_or_damaged_counts_for_nothing(pair, raw):
    made = changed_apart(pair, raw, (pair.a, "one"), (pair.a, "two"), (pair.b, "three"))
    for ids in (["nonsense"], [None], "x", None):
        assert pair.b.changes.answer("decided", {"ids": ids}) == {}
        assert pair.b.changes.decided([]) == []  # and is not kept
        assert [e.id for e in pair.b.changes.apart()] == [made["three"].id]


def test_undo_after_the_routers_were_changed_apart(pair, raw):
    """Both have a number 2. Undoing one must not bring in anything of the other."""
    confirmed(pair, raw | {"domain": "one.test"})
    apart = {}
    for r, name, port in ((pair.a, "one", 1111), (pair.b, "two", 2222)):
        other = pair.b if r is pair.a else pair.a
        other.up = False
        pair.active(r)
        pair.clock.now += 10
        r.changes.history.folder.mkdir(parents=True, exist_ok=True)
        apart[name] = r.changes.propose(with_forward(raw, name, port), "someone", anyway=True)
        r.changes.confirm()
        other.up = True
    assert apart["one"].number == apart["two"].number
    for r in (pair.a, pair.b):
        r.changes.catch_up()
    assert pair.a.raw == pair.b.raw
    pair.active(pair.a)
    newest = pair.a.changes.history.newest()
    pair.a.changes.undo(newest.number, "someone")
    names = {f["name"] for f in pair.a.raw["port_forwards"]}
    assert not names & {"one", "two"}
    # the other one can still be looked at, by its id
    entry, previous = pair.a.changes.find(next(e.id for e in apart.values() if e.id != newest.id))
    assert previous.id == entry.parent


def full(*_):
    raise OSError(28, "No space left on device")


@pytest.mark.parametrize("what", ["settings", "certificate"])
def test_a_try_that_was_cut_short_is_not_forgotten_until_it_is_undone(pair, raw, what):
    """The settings file is written last, so an old one there does not prove that the rest is old too."""
    router, normal = pair.b, pair.b.applier.apply
    text = settings.write(with_forward(raw) if what == "settings" else raw)
    files = {} if what == "settings" else {change.CUSTOM[0]: base64.b64encode(b"new").decode()}
    entry = router.changes.history.next(text, "someone", "change")
    router.applier.apply = full
    assert router.changes.try_out(entry, files, 60)
    assert router.raw == raw
    assert router.changes.pending()
    router.applier.apply = normal
    pair.clock.now += 1000
    router.changes.lapse()
    assert router.changes.pending() is None
    assert not (router.root / "etc/routemox" / change.CUSTOM[0]).exists()


def test_a_change_the_power_cut_short_cannot_be_confirmed(pair, raw):
    entry = pair.a.changes.propose(with_forward(raw), "someone")
    pair.a.site.write_text(settings.write(raw))
    with pytest.raises(Refused):
        pair.a.changes.confirm()
    assert not pair.a.changes.history.get(entry.id)
    assert pair.a.changes.pending() is None


def test_settings_that_keep_failing_are_tried_less_and_less_often(pair, raw):
    pair.b.up = False
    pair.beat()
    pair.clock.now += 10
    pair.a.changes.propose(with_forward(raw), "someone", anyway=True)
    pair.a.changes.confirm()
    pair.b.up, pair.b.applier.breaks = True, "25565"
    attempts = 0
    for _ in range(7200):
        pair.clock.now += 1
        if pair.b.changes.may_try():
            assert pair.b.changes.catch_up()
            attempts += 1
    assert 3 <= attempts <= 7
    assert pair.b.changes.trouble()["failed"]
    # a newer change may well be the repair
    pair.beat()
    pair.a.changes.propose(raw, "someone", anyway=True)
    pair.a.changes.confirm()
    pair.b.changes.catch_up()
    assert not pair.b.changes.trouble()
    assert pair.b.raw == raw


def test_undo_by_id_gives_an_entry_the_other_router_accepts(pair, raw):
    entry = confirmed(pair, with_forward(raw))
    pair.b.up = False
    pair.beat()
    pair.clock.now += 10
    pair.a.changes.undo(entry.id, "someone", anyway=True)
    pair.a.changes.confirm()
    pair.b.up = True
    assert pair.b.changes.catch_up() == []
    assert pair.b.changes.history.newest().of == entry.number


def test_a_damaged_newest_entry_is_fetched_again_and_changes_nothing(pair, raw):
    entry = confirmed(pair, with_forward(raw))
    pair.b.changes.catch_up()
    (pair.b.changes.history.folder / f"{entry.id}.json").write_text("{")
    assert not pair.b.changes.behind()
    assert pair.a.changes.digest() != pair.b.changes.digest()
    pair.a.up = False
    with pytest.raises(Unreachable):
        pair.b.changes.catch_up()
    assert pair.b.raw == with_forward(raw)
    pair.a.up = True
    assert pair.b.changes.catch_up() == []
    assert pair.b.raw == with_forward(raw)
    assert pair.a.changes.digest() == pair.b.changes.digest()


def test_a_repair_made_on_the_other_router_is_fetched_at_once(pair, raw):
    pair.b.up = False
    pair.beat()
    pair.clock.now += 10
    pair.a.changes.propose(with_forward(raw), "someone", anyway=True)
    pair.a.changes.confirm()
    pair.b.up, pair.b.applier.breaks = True, "25565"
    for _ in range(3):
        pair.b.changes.catch_up()
    assert not pair.b.changes.may_try(pair.a.changes.digest())
    pair.b.up = False
    pair.beat()
    pair.clock.now += 10
    pair.a.changes.propose(raw, "someone", anyway=True)
    pair.a.changes.confirm()
    pair.b.up = True
    assert pair.b.changes.may_try(pair.a.changes.digest())


def test_attempts_get_rarer_too_when_the_other_router_cannot_be_asked(pair, raw):
    """Its reports still arrive, but SSH does not work."""
    entry = pair.b.changes.history.next(settings.write(with_forward(raw)), "someone", "change")
    pair.b.changes.history.add(entry)
    pair.b.applier.breaks, pair.a.up = "25565", False
    for _ in range(3):
        assert pair.b.changes.catch_up()
    assert not pair.b.changes.may_try("the digest in its report")


def test_a_backup_with_a_damaged_section_for_tailscale_names_it(pair, raw):
    confirmed(pair, with_forward(raw))
    with pytest.raises(settings.SettingsError) as error:
        pair.a.changes.restore(settings.write({**raw, "tailscale": True}), "someone")
    assert [(p.where, p.code) for p in error.value.problems] == [("tailscale", "not-a-section")]
