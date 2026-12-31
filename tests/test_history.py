"""The ledger of settings, and undoing one change out of several."""

import copy
import json

import pytest
import yaml
from conftest import SITE, load

from routemox import history, settings
from routemox.history import MISSING, Conflict, Entry, History, differences, take_back

TEXT = settings.write(SITE)


@pytest.fixture
def ledger(tmp_path):
    return History(tmp_path / "history")


def add(ledger, text=TEXT, **more):
    entry = ledger.next(text, more.pop("by", "someone"), more.pop("kind", "change"), **more)
    ledger.add(entry)
    return entry


def test_entries_are_numbered_in_order(ledger):
    assert [add(ledger).number for _ in range(3)] == [1, 2, 3]
    assert [e.number for e in ledger.entries()] == [1, 2, 3]
    assert ledger.newest().number == 3


def test_an_entry_comes_back_as_it_was(ledger):
    entry = add(ledger, label="Port 443 to server", kind="undo", of=7)
    assert ledger.get(entry.id) == entry


def test_a_change_waiting_to_be_confirmed_is_not_in_the_ledger(ledger):
    ledger.next(TEXT, "someone", "change")
    assert ledger.entries() == []


def test_a_clock_that_went_back_does_not_change_the_order(ledger, monkeypatch):
    first = add(ledger)
    monkeypatch.setattr(history, "now", lambda: "2001-01-01T00:00:00.000Z")
    second = add(ledger)
    assert second.at >= first.at
    assert ledger.newest() == second


def test_only_the_newest_are_kept(ledger, monkeypatch):
    monkeypatch.setattr(history, "KEEP", 3)
    for _ in range(5):
        add(ledger)
    assert [e.number for e in ledger.entries()] == [3, 4, 5]


def test_entries_are_private(ledger):
    entry = add(ledger)
    assert (ledger.folder / f"{entry.id}.json").stat().st_mode & 0o077 == 0


def test_two_routers_that_exchange_entries_agree(tmp_path):
    a, b = History(tmp_path / "a"), History(tmp_path / "b")
    shared = add(a)
    b.receive([shared.facts])
    # each is changed while the other one is off
    add(a, by="at a")
    add(b, by="at b")
    add(b, by="at b again")
    for here, there in ((a, b), (b, a)):
        here.receive([e.facts for e in there.entries()])
    assert a.ids() == b.ids()
    assert len(a.ids()) == 4
    assert a.newest() == b.newest()
    assert a.newest().number == 3


@pytest.mark.parametrize(
    "bad", [{"kind": "No such kind"}, {"kind": ""}, {"kind": 5}, {"number": 0}, {"settings": "wan: 1\n"}]
)
def test_a_bad_entry_from_the_other_router_is_refused(ledger, bad):
    good = ledger.next(TEXT, "someone", "change").facts
    with pytest.raises((ValueError, settings.SettingsError)):
        ledger.receive([good, {**good, "at": "2999-01-01T00:00:00.000Z", **bad}])
    assert ledger.ids() == []


LATER = {"approved_by": "kim", "tags": ["night", {"n": 1}]}


def test_what_a_later_version_wrote_is_kept_as_it_is(tmp_path):
    """After going back from it, or while only one router has it. Both routers must still agree on every entry."""
    a, b = History(tmp_path / "a"), History(tmp_path / "b")
    first = add(a)
    b.receive([first.facts])
    later = Entry.read({**a.next(TEXT, "someone", "change").facts, "kind": "merge", **LATER})
    a.add(later)
    assert json.loads((a.folder / f"{later.id}.json").read_text()) == later.facts
    b.receive([e.facts for e in a.entries()])
    assert b.ids() == a.ids()
    assert b.get(later.id).facts == later.facts
    assert {k: later.facts[k] for k in LATER} == LATER
    assert later.id != Entry.read({**later.facts, "approved_by": "sam"}).id
    # and it is an entry like any other
    assert b.newest() == later
    assert b.lines() == ([], b.entries())
    assert b.before(2) == (later, first)
    assert later.shown_as in history.KINDS
    assert add(b).parent == later.id


PARENT = {"parent": "000006-0123456789ab"}


@pytest.mark.parametrize(
    "more, name",
    [
        ({"parent": None}, "000007-251e371486c1"),
        ({"of": None}, "000007-e4bb203d0be8"),
        (PARENT, "000007-459129f4f2fc"),
        (PARENT | LATER, "000007-e853a4ce8585"),
    ],
)
def test_the_name_of_an_entry_never_changes(more, name):
    """Every version of Routemox finds the same name for the same entry. If this fails, the code is wrong."""
    facts = {"number": 7, "at": "2026-12-31T12:00:00.000Z", "by": "sam", "kind": "undo", "settings": "a: 1\n"}
    assert Entry.read({**facts, "label": "", "of": 5, **more}).id == name


@pytest.mark.parametrize("id", ["../../etc/passwd", "", "000001-zz", "000001-0123456789ab"])
def test_only_real_entries_can_be_asked_for(ledger, id):
    add(ledger)
    assert ledger.get(id) is None


def test_a_label_is_one_short_line():
    label = history.tidy("a\nb\t\x1b[31m c" + "x" * 500)
    assert label.isprintable()
    assert len(label) == history.LABEL_LENGTH


# ---- comparing


def test_equal_settings_have_no_differences(raw):
    assert differences(raw, copy.deepcopy(raw)) == []


def test_a_new_reservation_is_one_difference(raw):
    after = copy.deepcopy(raw)
    new = {"name": "tv", "mac": "02:00:00:00:00:60", "address": "10.10.10.60"}
    after["reservations"].insert(0, new)
    assert differences(raw, after) == [(("reservations", "tv"), MISSING, new)]
    assert differences(after, raw) == [(("reservations", "tv"), new, MISSING)]


def test_a_changed_value_is_found_by_name(raw):
    after = copy.deepcopy(raw)
    after["reservations"][1]["address"] = "10.10.10.99"
    after["networks"]["guest"]["internet"] = False
    assert {where for where, _, _ in differences(raw, after)} == {
        ("reservations", "printer", "address"),
        ("networks", "guest", "internet"),
    }


def test_the_last_one_removed_is_one_difference():
    assert differences({"list": [{"name": "x"}]}, {"list": []}) == [(("list", "x"), {"name": "x"}, MISSING)]


# ---- undoing one change


def changed(raw, change):
    after = copy.deepcopy(raw)
    change(after)
    return after


def forward(raw):
    raw["port_forwards"].append({"name": "game", "port": 25565, "to": "server"})


def slower(raw):
    raw["connections"]["main"]["shaping"]["upload_kbit"] = 9000


def test_an_older_change_is_undone_and_later_ones_stay(raw):
    first = changed(raw, forward)
    second = changed(first, slower)
    assert take_back(second, first, raw) == changed(raw, slower)
    assert take_back(second, second, first) == first


def test_the_same_thing_changed_again_is_a_conflict(raw):
    first = changed(raw, slower)
    second = changed(first, lambda r: r["connections"]["main"]["shaping"].update(upload_kbit=8000))
    with pytest.raises(Conflict) as error:
        take_back(second, first, raw)
    assert error.value.places == [("connections", "main", "shaping", "upload_kbit")]


def test_undoing_twice_changes_nothing(raw):
    first = changed(raw, forward)
    assert take_back(raw, first, raw) == raw


def test_an_added_one_that_was_changed_since_is_a_conflict(raw):
    first = changed(raw, forward)
    second = changed(first, lambda r: r["port_forwards"][-1].update(port=1234))
    with pytest.raises(Conflict):
        take_back(second, first, raw)


def test_a_section_that_was_not_there_before_does_not_hide_later_changes():
    http = {"web_page": {"http": {"enabled": True}}}
    both = {"web_page": {"http": {"enabled": True}, "https": {"certificate": "custom"}}}
    assert settings.trim(take_back(both, http, {})) == {"web_page": {"https": {"certificate": "custom"}}}


def test_a_network_that_was_changed_since_is_not_left_in_pieces():
    """Unlike a section: without its address, a network is not a network."""
    added = {"networks": {"home": {"third_octet": 1}, "guest": {"third_octet": 3, "internet": False}}}
    later = changed(added, lambda r: r["networks"]["guest"].update(email=True))
    with pytest.raises(Conflict) as error:
        take_back(later, added, {"networks": {"home": {"third_octet": 1}}})
    assert error.value.places == [("networks", "guest")]


def test_a_network_comes_back_in_its_old_place(raw):
    """The first network is where the routers' names point."""
    for name in raw["networks"]:
        without = changed(raw, lambda r, name=name: r["networks"].pop(name))
        later = changed(without, lambda r: next(iter(r["networks"].values())).update(size=24))
        assert list(take_back(later, without, raw)["networks"]) == list(raw["networks"])


def test_something_that_is_still_needed_is_caught_by_the_check(raw):
    """Undoing the reservation would leave a port forward without a device."""
    without = changed(raw, lambda r: r.update(port_forwards=[], port_mapping={}, exceptions=[]))
    without["reservations"] = without["reservations"][1:]
    first = changed(without, lambda r: r["reservations"].insert(0, raw["reservations"][0]))
    second = changed(first, forward)
    undone = take_back(second, first, without)
    with pytest.raises(settings.SettingsError):
        load(undone)


def test_settings_survive_being_written_after_an_undo(raw):
    first = changed(raw, forward)
    undone = take_back(changed(first, slower), first, raw)
    assert yaml.safe_load(settings.write(undone)) == undone


@pytest.mark.parametrize("words", ["[]", "7", '"x"', '{"number": 2}', '{"number": "2", "at": "x"}', "null", "{"])
def test_a_file_that_is_no_entry_counts_as_damaged(ledger, words):
    first = add(ledger)
    (ledger.folder / "000002-0123456789ab.json").write_text(words)
    assert ledger.entries() == [first]
    assert ledger.newest() == first
    assert not ledger.complete()


@pytest.mark.parametrize("part", ["number", "at", "by", "kind", "settings"])
def test_an_entry_that_lacks_something_counts_as_damaged(ledger, part):
    first, facts = add(ledger), ledger.next(TEXT, "someone", "change").facts
    del facts[part]
    (ledger.folder / "000002-0123456789ab.json").write_text(json.dumps(facts))
    assert ledger.entries() == [first]
    with pytest.raises((TypeError, ValueError)):
        ledger.receive([facts])


def test_an_entry_with_a_strange_time_counts_as_damaged(ledger):
    first, facts = add(ledger), ledger.next(TEXT, "someone", "change").facts
    (ledger.folder / "000002-0123456789ab.json").write_text(json.dumps({**facts, "at": 5}))
    assert ledger.entries() == [first]


def test_the_first_of_two_new_ones_can_be_undone():
    """Before the first one there was no list at all."""
    one, two = {"name": "one", "port": 1}, {"name": "two", "port": 2}
    for before in ({}, {"port_forwards": []}):
        after = {"port_forwards": [one]}
        assert history.take_back({"port_forwards": [one, two]}, after, before) == {"port_forwards": [two]}
    # and the last ones to go
    assert history.take_back({"port_forwards": []}, {"port_forwards": [two]}, {"port_forwards": [one, two]}) == {
        "port_forwards": [one]
    }


@pytest.mark.parametrize(
    "bad",
    [{"at": 5}, {"at": "yesterday"}, {"by": None}, {"label": ["x"]}, {"of": "x"}, {"number": 1000000}, {"parent": 3}],
)
def test_an_entry_that_would_break_the_order_is_refused(ledger, raw, bad):
    good = ledger.next(settings.write(raw), "someone", "change").facts
    ledger.receive([good])
    with pytest.raises((ValueError, TypeError)):
        ledger.receive([good | bad])
    assert len(ledger.ids()) == 1


def test_a_damaged_entry_does_not_spoil_the_rest(ledger):
    for text in "abc":
        ledger.add(ledger.next(text, "someone", "change"))
    good, damaged = ledger.ids()[-2:]
    (ledger.folder / f"{damaged}.json").write_text("{")
    assert ledger.newest().id == good
    # its number is not given out again
    assert ledger.next("d", "someone", "change").number == 4
