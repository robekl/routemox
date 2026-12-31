"""The lists of known attackers: what is taken from them, when new ones are used, and what happens if one is no good."""

import contextlib
import ipaddress
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from routemox import attackers, change, settings
from routemox.attackers import DAY, SOURCES, Attackers, Useless
from routemox.link import Unreachable

NOW = 1_800_000_000
V4, V6 = SOURCES["spamhaus"].links
DSHIELD = SOURCES["dshield"].links[0]
OWN = "https://list.example/all.txt"


def nets(count, first="1.0.0.0"):
    start = int(ipaddress.ip_address(first))
    return [f"{ipaddress.ip_address(start + 512 * i)}/24" for i in range(count)]  # with a gap between them


def drop(networks, records=None):
    lines = [json.dumps({"cidr": n, "sblid": "SBL1", "rir": "arin"}) for n in networks]
    about = {"type": "metadata", "timestamp": NOW, "copyright": "(c) made up", "records": records}
    return "\n".join([*lines, json.dumps({**about, "records": len(networks) if records is None else records})]) + "\n"


def block(networks):
    split = (ipaddress.ip_network(n) for n in networks)
    rows = [f"{n[0]}\t{n[-1]}\t{n.prefixlen}\t99\tNAME\tUS\ta@b.example" for n in split]
    return "\n".join(["# made up", "Start\tEnd\tNetblock\tAttacks\tName\tCountry\temail", *rows]) + "\n"


class Place:
    """One router with a made-up internet and firewall."""

    def __init__(self, root, raw):
        self.root, self.raw, self.now = root, raw, NOW
        self.texts = {V4: drop(nets(400)), V6: drop(["2a0a:1::/32"]), DSHIELD: block(nets(20, "5.0.0.0"))}
        self.fetched, self.loaded, self.theirs, self.accepts = [], [], None, True
        self.locked = 0  # so many tries to begin fail, because a change is going on
        changes = SimpleNamespace(root=root, partner=self.partner, site=self.site, lock=self.lock)
        self.lists = Attackers(changes, fetch=self.fetch, run=self.run, clock=lambda: self.now)

    def site(self):
        return settings.check(self.raw)

    def fetch(self, link, largest):
        self.fetched.append(link)
        if isinstance(self.texts[link], Exception):
            raise self.texts[link]
        return self.texts[link]

    def partner(self, verb):
        assert verb == "attackers"
        if self.theirs is None:
            raise Unreachable
        return self.theirs

    @contextlib.contextmanager
    def lock(self):
        if self.locked:
            self.locked -= 1
            raise change.Refused(change.Refusal("busy"))
        yield

    def run(self, *command, **_):
        assert command[0] == "nft"
        if command[1] == "--check":
            return SimpleNamespace(returncode=0 if self.accepts else 1)
        text = Path(command[2]).read_text()
        found = re.findall(r"add element inet routemox (\w+) \{ (.*) \}", text)
        self.loaded.append({name: words.split(", ") for name, words in found})
        return SimpleNamespace(returncode=0)

    def in_order(self):
        """Emptied before it is filled, or networks that left the list would stay"""
        text = (self.root / attackers.ELEMENTS).read_text()
        return re.findall(r"^(flush|add) \w+ inet routemox (\w+)", text, re.M)

    def due(self, active=True, online=True, theirs=None):
        state, tried = attackers.about(self.root, attackers.STATE), attackers.tries(self.root)
        return attackers.due(self.site(), state, tried, self.now, active, online, theirs)

    def known(self):
        return attackers.about(self.root, attackers.STATE)["lists"]

    def problems(self, active=True):
        return attackers.problems(self.site(), attackers.tries(self.root), active)


@pytest.fixture
def place(tmp_path, raw):
    return Place(tmp_path, raw)


def test_each_list_goes_where_it_belongs(place):
    assert place.lists.renew(True) == {}
    sets = place.loaded[-1]
    for name, *_ in attackers.ATTACKERS:
        assert [verb for verb, about in place.in_order() if about == name] == ["flush", "add"]
    assert sets["forbidden4"] == nets(400) and sets["forbidden6"] == ["2a0a:1::/32"]
    assert sets["attackers4"] == nets(400) + nets(20, "5.0.0.0") and sets["attackers6"] == ["2a0a:1::/32"]
    assert place.known()["spamhaus"]["notice"].count("(c) made up, 2027-01-15") == 2


def test_a_network_on_two_lists_is_given_once(place):
    place.texts[DSHIELD] = block([*nets(10), "1.0.2.0/23"])
    assert place.lists.renew(True) == {}
    found = [ipaddress.ip_network(n) for n in place.loaded[-1]["attackers4"]]
    assert not any(a.overlaps(b) for i, a in enumerate(found) for b in found[:i])


@pytest.mark.parametrize(
    "word",
    [
        *("0.0.0.0/0", "::/0", "8.0.0.0/6", "2000::/3", "10.1.0.0/16", "192.168.1.0/24", "127.0.0.1", "224.0.0.0/8"),
        *(
            "fd00::/8",
            "fe80::1",
            "nonsense",
            "1.2.3.4/33",
            "",
            "1.2.3.4; flush ruleset",
            "172.0.0.0/10",
            "192.0.0.0/10",
        ),
        *(
            "2a0a:1::%} ; flush ruleset ; { /32",
            "2c0f:1::%x/32",
            "2a0a:1::%1",
            "4.0.0.0/9",
            "2a00::/18",
            "4000::/20",
            None,
            5,
        ),
    ],
)
def test_no_list_can_cut_off_everybody_or_the_home(place, word):
    assert attackers.usable([word, "1.2.3.4"], place.site()) == ["1.2.3.4/32"]


def test_the_own_networks_are_never_attackers():
    """Some people use public addresses inside."""
    site = SimpleNamespace(inside=ipaddress.ip_network("100.0.0.0/16"), sync=ipaddress.ip_network("10.255.255.0/30"))
    assert attackers.usable(["100.0.5.0/24", "100.0.0.0/10", "100.1.0.0/16"], site) == ["100.1.0.0/16"]


@pytest.mark.parametrize(
    ("link", "text", "name", "code"),
    [
        (V4, drop(nets(400), records=401), "spamhaus", "cut-off"),
        (V4, drop(nets(400))[:-50], "spamhaus", "not-readable"),
        (V4, drop(nets(400)).rsplit("\n", 2)[0], "spamhaus", "cut-off"),  # without the last line
        (V4, drop(nets(20)), "spamhaus", "too-small"),
        (V4, "<html>no</html>", "spamhaus", "not-readable"),
        (
            V4,
            drop(nets(400)).replace(str(NOW), str(NOW * 1000)),
            "spamhaus",
            "not-readable",
        ),  # a date in the year 59009
        (
            V4,
            drop([f"{n}.{m}.0.0/10" for n in (3, 4, 5, 6, 7, 8) for m in (0, 64, 128, 192)] + nets(400)),
            "spamhaus",
            "too-wide",
        ),
        (DSHIELD, block([f"{n}.0.0.0/8" for n in range(20, 40)]), "dshield", "too-small"),
        (DSHIELD, ValueError("made up"), "dshield", "not-readable"),
        (V4, Useless("no-answer"), "spamhaus", "no-answer"),
        (DSHIELD, "", "dshield", "too-small"),
        (DSHIELD, block(nets(2000)), "dshield", "too-large"),
        (DSHIELD, block(nets(8)), "dshield", "shrunk"),
    ],
)
def test_a_bad_list_changes_nothing(place, link, text, name, code):
    assert place.lists.renew(True) == {}
    before = place.loaded[-1]
    place.now += DAY
    good, place.texts[link] = place.texts[link], text
    assert place.lists.renew(True) == {name: code}
    assert place.loaded[-1] == before and place.problems() == {name: code}
    assert place.known()["dshield" if name == "spamhaus" else "spamhaus"]["at"] == place.now  # the others go on
    place.texts[link] = good
    place.now += attackers.RETRY_SECONDS
    assert place.lists.renew(True) == {} == place.problems()


def test_a_much_shorter_list_is_believed_later(place):
    place.lists.renew(True)
    place.now += attackers.BELIEVE_SECONDS
    place.texts[DSHIELD] = block(nets(8))
    assert place.lists.renew(True) == {}


def test_nobody_is_asked_more_often_than_they_allow(place):
    assert not place.due(online=False)
    assert place.due()
    place.lists.renew(True)
    asked = list(place.fetched)
    place.now += DAY - 1
    assert not place.due()
    place.lists.renew(True)  # also not when somebody asks for it
    assert place.fetched == asked
    place.now += 1
    assert place.due()
    place.texts[DSHIELD] = Useless("no-answer")
    place.lists.renew(True)
    place.now += attackers.RETRY_SECONDS - 1
    assert not place.due()
    place.lists.renew(True)
    place.now += 1
    assert place.due()
    place.lists.renew(True)
    assert place.fetched.count(V4) == 2 and place.fetched.count(DSHIELD) == 3


@pytest.mark.parametrize("why", ["full", "error", "refused"])
def test_whatever_goes_wrong_nobody_is_asked_twice_in_an_hour(place, monkeypatch, why):
    """Without any list yet, and a look every minute"""
    place.raw["attackers"] = {"link": OWN}
    place.texts[OWN] = ValueError("a link that is none") if why == "error" else "6.6.6.6"
    place.accepts = why != "refused"
    if why == "full":
        real = attackers.write

        def write(path, data):
            if "var/lib" in str(path):
                raise OSError("no space")
            real(path, data)

        monkeypatch.setattr(attackers, "write", write)
    for _ in range(60):
        if place.due():
            place.lists.renew(True)
        place.now += 60
    assert {place.fetched.count(link) for link in (V4, V6, DSHIELD, OWN)} == {1}
    assert set(place.problems()) == ({"link"} if why == "error" else {"spamhaus", "dshield", "link"})


def test_a_list_that_was_just_turned_on_comes_at_once(place):
    place.lists.renew(True)
    place.now += 1
    place.raw["attackers"] = {"link": OWN}
    place.texts[OWN] = "# mine\n6.6.6.6 ; bad\n7.7.7.0/24\n"
    assert place.due()
    assert place.lists.renew(True) == {}
    assert place.loaded[-1]["attackers4"][-2:] == ["6.6.6.6/32", "7.7.7.0/24"]
    assert "6.6.6.6/32" not in place.loaded[-1]["forbidden4"]
    # another link: the old list no longer counts
    place.raw["attackers"] = {"link": f"{OWN}2"}
    attackers.load(place.site(), place.root, place.run)
    assert "6.6.6.6/32" not in place.loaded[-1]["attackers4"]
    assert place.due()
    # what went wrong with the old link says nothing about the new one
    place.texts[f"{OWN}2"] = ""
    assert place.lists.renew(True) == {"link": "too-small"} == place.problems()
    place.raw["attackers"] = {"link": OWN}
    assert place.problems() == {} and not place.due()  # this one is still here


def test_a_list_that_is_turned_off_is_gone_at_once(place):
    place.lists.renew(True)
    place.raw["attackers"] = {"spamhaus": False}
    attackers.load(place.site(), place.root, place.run)
    assert place.loaded[-1] == {"attackers4": nets(20, "5.0.0.0")}
    place.raw["attackers"] = {"spamhaus": False, "dshield": False}
    attackers.load(place.site(), place.root, place.run)
    assert place.loaded[-1] == {}
    place.now += 2 * DAY
    assert not place.due()


def test_the_idle_router_copies_them(place, tmp_path, raw):
    place.lists.renew(True)
    idle = Place(tmp_path / "b", raw)
    theirs = attackers.there(place.site(), place.root)
    assert not idle.due(active=False) and idle.due(active=False, theirs=theirs)
    assert idle.lists.renew(False) == {"copy": "no-answer"} == idle.problems(active=False)
    assert idle.problems() == {}  # once it is active, that no longer matters
    idle.now += attackers.COPY_SECONDS - 1
    assert not idle.due(active=False, theirs=theirs)
    idle.now -= attackers.COPY_SECONDS - 1
    idle.now += attackers.COPY_SECONDS
    idle.theirs = json.loads(json.dumps(place.lists.give()))
    assert idle.lists.renew(False) == {} and idle.fetched == []
    assert idle.loaded[-1] == place.loaded[-1]
    idle.now += attackers.COPY_SECONDS
    assert not idle.due(active=False, theirs=theirs)
    # after a failover, it goes on where the other one stopped
    assert not idle.due() and idle.known()["spamhaus"]["at"] == NOW
    # the same lists, confirmed again a day later: that is news too, or the next active router would ask again
    place.now += DAY
    place.lists.renew(True)
    assert idle.due(active=False, theirs=attackers.there(place.site(), place.root))


@pytest.mark.parametrize(
    "theirs",
    [
        {},
        [],
        {"lists": {"dshield": {}}},
        {"lists": {"dshield": {"links": [DSHIELD]}}},
        {
            "lists": {"dshield": {"links": [DSHIELD], "at": float("inf"), "notice": ""}},
            "networks": {"dshield": nets(20)},
        },
    ],
)
def test_a_damaged_copy_is_not_used(place, theirs):
    place.lists.renew(True)
    before = place.loaded[-1]
    place.theirs = theirs
    done = place.lists.renew(False)
    assert place.loaded[-1] == before and done == {"copy": "damaged"}


def test_a_router_that_only_has_more_copies_nothing(place, tmp_path, raw):
    """The other one was installed again, and the server of one list does not answer it."""
    place.raw["attackers"] = {"link": OWN}
    place.texts[OWN] = "6.6.6.6"
    place.lists.renew(True)
    less = {name: known for name, known in place.known().items() if name != "link"}
    assert not place.due(active=False, theirs=attackers.identity(less))
    assert place.due(active=False, theirs=attackers.identity({**less, "dshield": {"id": "new", "at": NOW}}))


def test_a_list_that_was_off_is_back_at_once(place):
    place.lists.renew(True)
    place.raw["attackers"] = {"spamhaus": False}
    place.now += DAY
    assert place.lists.renew(True) == {}  # saves only the other one
    assert set(place.loaded[-1]) == {"attackers4"}
    place.raw["attackers"] = {}
    attackers.load(place.site(), place.root, place.run)
    assert place.loaded[-1]["forbidden4"] == nets(400)
    assert set(place.lists.give()["lists"]) == set(place.lists.give()["networks"]) == {"spamhaus", "dshield"}


def test_a_restart_does_not_shorten_the_pause(place):
    place.texts[DSHIELD] = Useless("no-answer")
    place.lists.renew(True)
    (place.root / attackers.TRIED).unlink()
    place.now += 60
    assert not place.due() and place.problems() == {"dshield": "no-answer"}


def test_what_the_firewall_refuses_does_not_replace_the_last_good_lists(place):
    place.lists.renew(True)
    before = {f: (place.root / f).read_text() for f in (attackers.STATE, attackers.NETWORKS, attackers.ELEMENTS)}
    place.now += DAY
    place.accepts = False
    assert place.lists.renew(True) == {"spamhaus": "not-loaded", "dshield": "not-loaded"}
    assert {f: (place.root / f).read_text() for f in before} == before


def test_a_change_of_settings_during_a_download_counts(place):
    real = place.lists.fetch

    def fetch(link, largest):
        if link == DSHIELD:
            place.raw["attackers"] = {"spamhaus": False}
        return real(link, largest)

    place.lists.fetch = fetch
    assert place.lists.renew(True) == {}
    assert set(place.loaded[-1]) == {"attackers4"}
    assert place.loaded[-1]["attackers4"] == nets(20, "5.0.0.0")


@pytest.mark.parametrize(("tries", "problem"), [(1, {}), (99, {"dshield": "busy"})])
def test_it_waits_while_settings_change(place, tries, problem):
    place.raw["attackers"] = {"spamhaus": False}
    place.locked = tries
    assert place.lists.renew(True) == problem


HERE = {"id": "x", "count": 20, "links": [DSHIELD], "at": NOW, "notice": ""}


@pytest.mark.parametrize(
    "text",
    [
        *("null", "[]", "{", '{"lists": null}', '{"lists": {"dshield": 5}}'),
        *(json.dumps({"lists": {"dshield": {k: v for k, v in HERE.items() if k != left}}}) for left in HERE),
        json.dumps({"lists": {"dshield": {**HERE, "at": "yesterday"}}}),
    ],
)
def test_damaged_files_count_as_empty(place, text):
    (place.root / attackers.STATE).parent.mkdir(parents=True, exist_ok=True)
    (place.root / attackers.STATE).write_text(text)
    odd = {"dshield": {"at": "yesterday", "links": [DSHIELD]}, "spamhaus": 5}
    (place.root / attackers.TRIED_KEPT).write_text(json.dumps(odd) if "lists" in text else text)
    assert attackers.there(place.site(), place.root) is None and place.due()
    assert place.lists.renew(True) == {}


def test_what_the_firewall_noted_survives_a_new_table():
    noted = {
        "suspects": [(["02:00:00:00:00:01"], 100, 7), (["02:00:00:00:00:02"], 50, 2)],
        "reached4": [(["02:00:00:00:00:01", "203.0.113.9"], 100, 7)],
        "reached6": [],
    }
    asked = {}

    def run(*command, **_):
        name = command[-1]
        elem = [
            {
                "elem": {
                    "val": {"concat": words} if len(words) > 1 else words[0],
                    "expires": attackers.REMEMBER - ago,
                    "counter": {"packets": n},
                }
            }
            for words, ago, n in noted[name]
        ]
        asked[name] = True
        return SimpleNamespace(returncode=0, stdout=json.dumps({"nftables": [{"set": {"elem": elem}}]}))

    commands = attackers.memory(run)
    assert len(commands) == 2 and set(asked) == set(noted)
    assert "02:00:00:00:00:01 . 203.0.113.9 expires 86300s" in commands[1]
    assert attackers.reached(run) == [
        {"mac": "02:00:00:00:00:02", "ago": 50, "times": 2, "to": []},
        {"mac": "02:00:00:00:00:01", "ago": 100, "times": 7, "to": [{"address": "203.0.113.9", "times": 7}]},
    ]
    long = "2001:db8:1111:2222:3333:4444:5555"
    noted["reached6"] = [(["02:00:00:00:00:01", f"{long}:{i:x}"], 1, 10**9) for i in range(attackers.MOST_REACHED)]
    assert max(map(len, attackers.memory(run))) < 64_000  # half of what one argument of a command can have (execve(2))
    assert attackers.reached(lambda *_, **__: SimpleNamespace(returncode=0, stdout="nonsense")) == []


@pytest.mark.parametrize(
    ("given", "where", "code"),
    [
        ({"link": "http://list.example/a"}, "attackers.link", "bad-format"),
        ({"link": "https://list.example/a b"}, "attackers.link", "bad-format"),
        ({"allow": ["1.2.3.4/20"]}, "attackers.allow", "bad-network"),
        ({"allow": [5]}, "attackers.allow", "wrong-type"),
        ({"allow": ["1.2.3.4", "1.2.3.4/32"]}, "attackers.allow", "named-twice"),
        ({"cins": True}, "attackers.cins", "unknown-setting"),
    ],
)
def test_mistakes_in_the_settings(raw, given, where, code):
    with pytest.raises(settings.SettingsError) as error:
        settings.check({**raw, "attackers": given})
    assert {(p.where, p.code) for p in error.value.problems} == {(where, code)}


def test_what_is_on_after_the_installation(raw):
    raw.pop("attackers", None)
    a = settings.check(raw).attackers
    assert (a.spamhaus, a.dshield, a.link, a.allow) == (True, True, None, ())
