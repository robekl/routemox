"""One router is in maintenance: who says so, what then does not happen by itself, and how it is written down."""

import json
import threading
import time
from types import SimpleNamespace

import pytest
from test_handover import MINE, PARTNER, upkeep
from test_handover import NOW as HANDOVER_NOW
from test_timeline import quiet, watch  # noqa: F401 - a fixture

from routemox import __main__, control, handover, live, maintenance
from routemox.timeline import Timeline

NOW = 1_800_000_000
HAND_OVER = live.hand_over


@pytest.fixture
def folders(tmp_path):
    return tmp_path / "a", tmp_path / "b"


def change(router, folder, on="a", at=NOW, by="kim", **more):
    return maintenance.change(router, by, on, folder, lambda: at, **more)


def known(folder):
    """What this router knows, without the note about where it was changed."""
    return {k: v for k, v in maintenance.read(folder).items() if k != "here"}


def test_both_routers_know_and_the_newer_word_counts(folders):
    a, b = folders
    assert maintenance.read(a)["router"] is None
    assert change("b", a)
    maintenance.hear(maintenance.read(a), b)
    assert known(b) == known(a)
    assert {"router": "b", "by": "kim", "at": NOW * 1000}.items() <= maintenance.read(b).items()
    assert change(None, b, on="b", at=NOW - 9999)  # its clock is behind
    maintenance.hear(maintenance.read(a), b)  # still on its way
    assert maintenance.read(b)["router"] is None
    maintenance.hear(maintenance.read(b), a)
    assert maintenance.read(a)["router"] is None


def test_the_same_again_is_nothing_new(folders):
    a, _ = folders
    assert not change(None, a)
    assert change("b", a)
    before = maintenance.read(a)
    assert not change("b", a, at=NOW + 5, by="sam")
    assert maintenance.read(a) == before


def test_changed_on_both_while_apart_they_agree_in_the_end(folders):
    a, b = folders
    change("a", a, on="a")
    change("b", b, on="b")  # at the same moment
    meet(a, b)
    assert known(a) == known(b)
    assert known(a)["router"] in ("a", "b")


def meet(a, b):
    """They hear each other again."""
    for _ in range(2):
        said = maintenance.read(a), maintenance.read(b)
        maintenance.hear(said[1], a)
        maintenance.hear(said[0], b)


@pytest.mark.parametrize("last", ["a", "b"])
def test_changed_on_both_while_apart_the_last_change_counts(folders, last):
    """Not the router with more changes."""
    a, b = folders
    early, late = (a, b) if last == "b" else (b, a)
    for at, router in enumerate(("a", None, "a", None)):
        change(router, early, on="b" if last == "a" else "a", at=NOW + at)
    change("b", late, on=last, at=NOW + 60)
    meet(a, b)
    assert known(a) == known(b)
    assert known(a)["router"] == "b"


def test_two_at_the_same_moment_are_never_both_told_yes(folders):
    a, _ = folders
    said, ready = [], threading.Barrier(8)

    def ask(router):
        ready.wait()
        try:
            said.append((router, change(router, a)))
        except maintenance.Changed:
            said.append((router, None))

    threads = [threading.Thread(target=ask, args=("ab"[i % 2],)) for i in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    first = known(a)["router"]
    assert sorted(str(s) for r, s in said if r == first) == ["False"] * 3 + ["True"]
    assert [s for r, s in said if r != first] == [None] * 4


def test_only_the_maintenance_that_the_person_saw_ends(folders):
    a, _ = folders
    assert not change(None, a, ending="a")  # it has ended already
    change("b", a)
    with pytest.raises(maintenance.Changed):
        change(None, a, ending="a")
    assert known(a)["router"] == "b"
    assert change(None, a, ending="b")
    assert (known(a)["router"], known(a)["ended"]) == (None, "b")


@pytest.mark.parametrize(
    "said",
    [
        None,
        "b",
        {},
        {"n": 5},
        *(
            {"n": NOW * 9999, "at": 1, "router": "b", "ended": None, "by": "x", "on": "b", **wrong}
            for wrong in (
                {"router": "c"},
                {"n": True},
                {"by": 7},
                {"on": None},
                {"router": ["b"]},
                {"router": None},  # it does not say whose maintenance ended
                {"ended": "a"},
            )
        ),
    ],
)
def test_what_an_older_or_broken_program_says_changes_nothing(folders, said):
    a, _ = folders
    change("b", a)
    before = maintenance.read(a)
    maintenance.hear(said, a)
    assert maintenance.read(a) == before
    (a / "maintenance.json").write_text(json.dumps(said))
    assert maintenance.read(a)["router"] is None


# ---- starting and ending it


@pytest.fixture
def router(tmp_path, monkeypatch, site):
    """Router a. `moves`: what a handover does."""
    for name in ("RUN", "KEPT"):
        (tmp_path / name).mkdir()
        monkeypatch.setattr(live, name, tmp_path / name)
    here = SimpleNamespace(site=site, asked=[], moves=("MOVED", []))

    def hand_over(router, site, anyway, by, careful):
        here.asked.append((router, anyway, by))
        assert careful
        return here.moves

    monkeypatch.setattr(live, "hand_over", hand_over)
    here.role = lambda role: (live.RUN / "role").write_text(role)
    here.maintain = lambda which, **more: live.maintain("a", site, which, by="kim", **more)
    here.known = lambda: maintenance.read(live.KEPT)["router"]
    here.role(handover.ACTIVE)
    now = lambda: time.time()  # noqa: E731 - like the reports: always fresh
    here.report = lambda **more: live.write_json(live.RUN / "status.json", {"at": now(), "internet": True, **more})
    here.partner = lambda **more: live.write_json(live.RUN / "partner.json", {"at": now(), "role": "MASTER", **more})
    return here


def words(answer):
    return answer[0], [r.code for r in answer[1]]


def test_the_other_router_needs_no_handover(router):
    assert words(router.maintain("b")) == ("SET", [])
    assert (router.known(), router.asked) == ("b", [])
    assert words(router.maintain(None)) == ("SET", [])
    assert router.known() is None


def test_the_active_one_hands_over_first(router):
    assert words(router.maintain("a", anyway=True)) == ("SET", [])
    assert (router.known(), router.asked) == ("a", [("a", True, "kim")])
    router.role(handover.IDLE)
    assert words(router.maintain("a")) == ("SET", [])
    assert len(router.asked) == 1
    # it took over because the other one stopped, and that one is back: whoever asks again wants to turn it off
    router.role(handover.ACTIVE)
    assert words(router.maintain("a")) == ("SET", [])
    assert len(router.asked) == 2


# ---- the other router turns out to have no internet


@pytest.fixture
def quickly(router, monkeypatch):
    """The real handover, from a router that has internet, to one that says `then`."""
    monkeypatch.setattr(live, "ONLINE_SECONDS", 0.4)
    monkeypatch.setattr(live, "BACK_SECONDS", 0.8)
    monkeypatch.setattr(live, "hand_over", HAND_OVER)
    monkeypatch.setattr(live.handover, "refusals", lambda *_: [])
    router.report()
    router.then, over = {"internet": False}, threading.Event()

    def others():
        """Both watch services."""
        while not over.wait(0.02):
            if (live.RUN / "asked").exists():
                router.role(handover.IDLE)
                router.partner(**router.then)
                (live.RUN / "asked").unlink()

    working = threading.Thread(target=others)
    working.start()
    router.wanted = lambda: live.wants_back(time.time())
    yield router
    over.set()
    working.join()


@pytest.fixture(params=["maintenance", "handover"])
def leaving(request, quickly):
    """Both ways to turn off a router: maintenance, and a handover while it is in maintenance already."""
    if request.param == "maintenance":
        quickly.leave, quickly.good, quickly.before = lambda: quickly.maintain("a"), "SET", None
    else:
        change("a", live.KEPT)
        quickly.leave, quickly.good, quickly.before = lambda: live.hand_over("a", quickly.site), "MOVED", "a"
    return quickly


def soon(seconds, act):
    timer = threading.Timer(seconds, act)
    timer.start()
    return timer


def test_it_is_done_when_the_other_router_has_internet(leaving):
    seen = []
    timer = soon(0.35, lambda: (seen.append((leaving.known(), leaving.wanted())), leaving.partner(internet=True)))
    assert words(leaving.leave()) == (leaving.good, [])
    timer.join()
    assert seen == [(leaving.before, False)]  # not before, and the role was not asked for
    assert leaving.known() == "a"


def test_without_internet_there_the_role_comes_back(leaving):
    asked = []

    def give():
        """The other router, once it is asked."""
        end = time.monotonic() + 5
        while not leaving.wanted() and time.monotonic() < end:
            time.sleep(0.02)
        asked.append(leaving.wanted())
        leaving.role(handover.ACTIVE)

    giving = threading.Thread(target=give)
    giving.start()
    assert words(leaving.leave()) == ("REFUSED", ["no-internet-there"])
    giving.join()
    assert asked == [True]
    assert (leaving.known(), leaving.wanted()) == (leaving.before, False)


def test_someone_hands_back_before_anything_is_known(leaving, monkeypatch):
    monkeypatch.setattr(live, "ONLINE_SECONDS", 3)
    timer = soon(0.5, lambda: leaving.role(handover.ACTIVE))
    assert words(leaving.leave()) == ("REFUSED", ["came-back"])
    timer.join()
    assert leaving.known() == leaving.before


@pytest.mark.parametrize("internet", [True, False])
def test_an_ordinary_handover_does_not_wait_for_the_internet(quickly, internet):
    quickly.report(internet=internet)
    assert words(live.hand_over("a", quickly.site)) == ("MOVED", [])
    change("b", live.KEPT)  # the other one is in maintenance, and this was overridden
    quickly.role(handover.ACTIVE)
    assert words(live.hand_over("a", quickly.site, anyway=True)) == ("MOVED", [])


@pytest.mark.parametrize("then", [{"internet": False}, {"internet": True, "at": 5}])
def test_nothing_is_said_to_work_while_nobody_knows_it(leaving, then):
    leaving.then = then
    assert words(leaving.leave()) == ("REFUSED", ["not-returned"])
    assert (leaving.known(), leaving.wanted()) == (leaving.before, False)


def test_without_internet_before_there_is_nothing_to_compare(quickly):
    quickly.report(internet=False)
    assert words(quickly.maintain("a")) == ("SET", [])


def test_the_request_for_the_role_does_not_last(router):
    assert not live.wants_back(time.time())
    (live.RUN / "back").touch()  # whoever wrote it was stopped
    assert live.wants_back(time.time() + 1)
    assert not live.wants_back(time.time() + live.BACK_SECONDS + 1)


# ---- clicks that come too late


@pytest.mark.parametrize("which", ["a", "b"])
def test_not_during_a_handover(router, which):
    router.partner(leaving={"why": "asked"})
    assert words(router.maintain(which)) == ("REFUSED", ["moving"])
    router.partner(leaving={"why": "asked"}, at=time.time() - 60)  # that was long ago
    router.report(leaving={"why": "asked"})
    assert words(router.maintain(which)) == ("REFUSED", ["moving"])
    router.report(leaving=None, internet=False)
    (live.RUN / "asked").touch()
    assert words(router.maintain(which)) == ("REFUSED", ["moving"])
    assert (router.known(), router.asked) == (None, [])
    (live.RUN / "asked").unlink()
    assert words(router.maintain(which)) == ("SET", [])


def test_a_router_that_has_become_active_meanwhile_does_not_hand_over(router):
    assert words(router.maintain("a", active=False)) == ("REFUSED", ["moved-meanwhile"])
    assert (router.known(), router.asked) == (None, [])
    assert words(router.maintain("a", active=True)) == ("SET", [])


def test_a_maintenance_that_someone_else_started_meanwhile_goes_on(router):
    router.maintain("b")
    assert words(router.maintain(None, ending="a")) == ("REFUSED", ["moved-meanwhile"])
    assert router.known() == "b"
    assert words(router.maintain(None, ending="b")) == ("SET", [])


def test_someone_else_starts_the_other_one_during_the_handover(router, monkeypatch):
    monkeypatch.setattr(live, "hand_over", lambda *_, **__: (change("b", live.KEPT), ("MOVED", []))[1])
    assert words(router.maintain("a")) == ("REFUSED", ["one-in-maintenance", "moved"])
    assert router.known() == "b"


def test_a_full_disk_is_an_answer(router, monkeypatch):
    monkeypatch.setattr(maintenance, "write", full)
    assert words(router.maintain("b")) == ("REFUSED", ["not-saved"])
    assert words(router.maintain("a")) == ("REFUSED", ["not-saved", "moved"])
    monkeypatch.undo()


def test_what_is_only_in_memory_counts_before_anything_moves(router):
    maintenance.change("b", "kim", "b", live.RUN)  # as if there had been no room for it
    assert words(router.maintain("a")) == ("REFUSED", ["one-in-maintenance"])
    assert router.asked == []


def full(*_):
    raise OSError(28, "No space left on device")


def test_every_refusal_has_words():
    for code in ("moving", "moved-meanwhile", "no-internet-there", "came-back", "not-returned", "not-saved", "moved"):
        assert handover.text(handover.Refusal(code), "a")


@pytest.mark.parametrize("moves", [("REFUSED", [handover.Refusal("silent")]), ("TAKEN-BACK", [])])
def test_without_a_handover_there_is_no_maintenance(router, moves):
    router.moves = moves
    assert router.maintain("a") == moves
    assert router.known() is None


def test_an_idle_router_may_only_name_itself(router):
    router.role(handover.IDLE)
    assert words(router.maintain("b")) == ("REFUSED", ["not-here"])
    assert words(router.maintain("a")) == ("SET", [])
    assert router.asked == []


def test_never_both(router):
    router.maintain("b")
    assert words(router.maintain("a")) == ("REFUSED", ["one-in-maintenance"])
    assert (router.known(), router.asked) == ("b", [])


def test_a_single_router_has_none(raw):
    from conftest import load

    assert words(live.maintain("a", load({**raw, "routers": 1}), "a")) == ("REFUSED", ["no-other-router"])


@pytest.mark.parametrize(("which", "code"), [(["b"], 0), (["off"], 0), ([], 0), (["a"], 1)])
def test_the_command_says_which_one(router, monkeypatch, tmp_path, raw, capsys, which, code):
    from routemox import settings

    (tmp_path / "site.yaml").write_text(settings.write(raw))
    monkeypatch.setattr(__main__, "SITE", tmp_path / "site.yaml")
    monkeypatch.setattr(__main__, "this_router", lambda: "a")
    router.moves = ("REFUSED", [handover.Refusal("silent")])
    assert __main__.main(["maintenance", *which]) == code
    assert router.known() == ("b" if which == ["b"] else None)
    assert capsys.readouterr().out


# ---- what does not happen meanwhile


def test_no_automatic_updates_while_one_router_is_in_maintenance(router, monkeypatch):
    monkeypatch.setattr(live.health, "partner", lambda: {"role": "BACKUP", "at": NOW, "failed": []})
    assert live.safe_to_update(router.site, NOW)
    router.maintain("b")
    assert not live.safe_to_update(router.site, NOW)
    # but not for ever, as when the other router is off
    monkeypatch.setattr(live.health, "partner", lambda: {"role": "BACKUP", "at": NOW + 15 * 86400, "failed": []})
    assert live.safe_to_update(router.site, NOW + 15 * 86400)


def test_each_maintenance_waits_anew(router, monkeypatch):
    """Also if one ended and another began between two nights, so that no night saw neither."""
    day = 86400
    monkeypatch.setattr(live.health, "partner", lambda: {})
    monkeypatch.setattr(live.health, "well", lambda *_: True)
    router.maintain("b")
    assert not live.safe_to_update(router.site, NOW)
    router.maintain(None)
    router.maintain("b")
    assert not live.safe_to_update(router.site, NOW + 15 * day)
    assert live.safe_to_update(router.site, NOW + 29 * day)


def test_the_wait_for_updates_is_one_wait(router, monkeypatch):
    """Whatever the reasons are, and however often the other router is on in between."""
    well = [False]
    monkeypatch.setattr(live.health, "partner", lambda: {})
    monkeypatch.setattr(live.health, "well", lambda *_: well[0])
    safe = lambda day: live.safe_to_update(router.site, NOW + day * 86400)  # noqa: E731
    assert not safe(0)
    router.maintain("b")
    assert not safe(10)  # another maintenance: from here
    for day in range(12, 24):
        well[0] = day % 2 == 0
        assert not safe(day)
    assert safe(24)
    router.maintain(None)
    well[0] = False
    assert safe(25)  # still the same nights without a good one
    well[0] = True
    assert safe(26)
    well[0] = False
    assert not safe(27)


# ---- the timeline


class Logs:
    """The timelines of both routers, each with its folder."""

    def __init__(self, path, site):
        self.path, self.site, self.logs = path, site, {}
        for r in "ab":
            self.begin(r)

    def folder(self, r):
        return self.path / r

    def begin(self, r):
        """The router starts."""
        (self.path / r / "run").mkdir(parents=True, exist_ok=True)
        self.logs[r] = Timeline(
            r, self.site, self.path / r / "run", self.folder(r), list, lambda *_: SimpleNamespace(returncode=1)
        )
        self.logs[r].state = {}

    def look(self):
        """What each of them writes down now."""
        found = []
        for r, log in self.logs.items():
            events = log.maintenance(maintenance.read(self.folder(r)))
            log.note(NOW, events)
            found += [(r, kind, details["which"], details["by"]) for _, kind, details in events]
        return found


@pytest.fixture
def logs(tmp_path, site):
    return Logs(tmp_path, site)


def test_the_router_where_it_was_changed_writes_it_down(logs, folders):
    a, b = folders
    assert logs.look() == []
    change("b", a, on="a")
    meet(a, b)
    assert logs.look() == [("a", "maintenance-on", "b", "kim")]
    assert logs.look() == []
    change(None, b, on="b")
    meet(a, b)
    assert logs.look() == [("b", "maintenance-off", "b", "kim")]
    assert logs.look() == []


def test_it_is_written_down_once_also_around_a_restart(logs, folders):
    a, _ = folders
    change("b", a, on="a")
    logs.begin("a")  # it was turned off before it could write it down
    assert logs.look() == [("a", "maintenance-on", "b", "kim")]
    logs.begin("a")
    assert logs.look() == []


def test_a_router_that_was_made_again_does_not_repeat_what_it_hears(logs, folders):
    a, b = folders
    change("b", b, on="b")
    change(None, b, on="b")
    maintenance.hear(maintenance.read(b), a)
    (b / "maintenance.json").unlink()
    logs.begin("b")
    assert logs.look() == []
    maintenance.hear(maintenance.read(a), b)
    assert known(b) == known(a)
    assert logs.look() == []


def test_started_and_ended_at_once_it_still_says_which(logs, folders):
    a, _ = folders
    change("b", a, on="a")
    change(None, a, on="a")
    assert logs.look() == [("a", "maintenance-off", "b", "kim")]


# ---- the parts together


def test_the_routers_tell_each_other_every_second(watch, monkeypatch):  # noqa: F811
    w, arrives, sent = watch()
    quiet(w, monkeypatch)
    change("b", live.KEPT)
    w.step(NOW)
    assert (sent[-1]["maintenance"]["router"], sent[-1]["held"]) == ("b", False)
    arrives({"role": "BACKUP", "failed": [], "have": 0, **upkeep("a", n=NOW * 1001)})
    w.step(NOW + 1)
    w.step(NOW + 2)
    assert maintenance.read(live.KEPT)["router"] == "a"
    reports = [m for m in sent if "events" not in m]
    assert (reports[-1]["maintenance"]["router"], reports[-1]["held"]) == ("a", True)


@pytest.mark.parametrize(
    ("held", "before", "times"),
    [
        (True, [], 0),  # after a power cut, say
        (True, ["there"], 1),
        (True, ["there", "here"], 0),
        (True, ["there without"], 0),
        (False, [], 1),
    ],
)
def test_the_one_try_leaves_a_router_in_maintenance_alone(monkeypatch, tmp_path, held, before, times):
    """But not if it was active with internet, and this router took over and had none since."""
    for name in ("RUN", "KEPT"):
        monkeypatch.setattr(live, name, tmp_path)
    for where in before:
        if where == "here":
            leaves(monkeypatch, 0, internet=True)
        else:
            other = {"role": "MASTER", "internet": where == "there"}
            leaves(monkeypatch, 0, mine={"role": "BACKUP"}, partner=other)
    assert leaves(monkeypatch, 60, mine=upkeep("b") if held else {}) == times


@pytest.mark.parametrize(
    ("first", "cables", "off", "moves"),
    [
        ("a", "a", (10, 70), ["b", "a"]),  # b has no way to the internet, and a tries it
        ("b", "b", (0, 70), []),  # a power cut, and someone works on a
        ("b", "ab", (0, 70), []),
        ("b", "ab", (0, 10_000), []),
        ("a", "ab", (10, 10_000), ["b", "a"]),
    ],
)
def test_two_routers_and_a_modem_that_is_off(monkeypatch, tmp_path, first, cables, off, moves):
    """a is in maintenance. first: the active one. cables: which routers have one to the modem."""
    now, active, seen = [0], [first], []
    monkeypatch.setattr(live.reach, "modem_answers", lambda _: False)
    routers, tried, fact = {}, {}, upkeep("a")

    def online(r):
        return active[0] == r and r in cables and not off[0] <= now[0] < off[1]

    for r in "ab":
        (tmp_path / r).mkdir()
        w = routers[r] = live.Watch.__new__(live.Watch)
        w.aside_since = w.silent_since = w.decided = w.leaving = None
        w.troubles = set()
        w.pings = SimpleNamespace(there=lambda r=r: online(r))

        def leave(mine, why, at, r=r):
            tried[r] = mine.get("tried")
            active[0] = "b" if r == "a" else "a"
            seen.append(active[0])

        w.leave = leave
    for now[0] in range(live.handover.RETRY_SECONDS + 120):
        at = HANDOVER_NOW + now[0]
        for r, other in ("ab", "ba"):
            role = {one: "MASTER" if active[0] == one else "BACKUP" for one in "ab"}
            for name in ("RUN", "KEPT"):
                monkeypatch.setattr(live, name, tmp_path / r)
            about = {
                "router": other,
                "role": role[other],
                "tried": tried.get(other),
                "at": at,
                "internet": online(other),
            }
            routers[r].heard = {**PARTNER, **fact, **about}
            routers[r].look_after_role({**MINE, **fact, "router": r, "role": role[r], "tried": tried.get(r)}, at)
    assert seen == moves


def leaves(monkeypatch, silent, mine=(), partner=(), internet=False, modem=False):
    """How often the active router steps aside in one second, after so many seconds without internet."""
    w = live.Watch.__new__(live.Watch)
    w.heard, w.aside_since, w.decided = {**PARTNER, **dict(partner)}, None, None
    w.silent_since, w.troubles = HANDOVER_NOW - silent, set()
    w.pings, left = SimpleNamespace(there=lambda: internet), []
    monkeypatch.setattr(live.reach, "modem_answers", lambda addresses: modem)
    monkeypatch.setattr(w, "leave", lambda *given: left.append(given))
    w.look_after_role({**MINE, "tried": None, **dict(mine)}, HANDOVER_NOW)
    return len(left)


@pytest.mark.parametrize(
    ("seen", "times"),
    [
        ({"partner": {"back": True}}, 1),
        ({"partner": {"back": False}}, 0),
        ({"partner": {"back": True}, "internet": True}, 0),
        ({"partner": {"back": True}, "modem": True}, 1),  # the other router did have internet
        ({"partner": {"back": True}, "mine": {"tried": HANDOVER_NOW - 60}}, 1),
        ({"partner": {"back": True, **upkeep("b")}}, 1),  # the maintenance that it was in already
        ({"partner": {"back": True, "failed": ["dns"]}}, 0),
        ({"partner": {"back": True, "at": HANDOVER_NOW - 10}}, 0),
    ],
)
def test_a_router_without_internet_gives_the_role_back_when_asked(monkeypatch, tmp_path, seen, times):
    for name in ("RUN", "KEPT"):
        monkeypatch.setattr(live, name, tmp_path)
    assert leaves(monkeypatch, 5, **seen) == times


def test_the_request_for_the_role_reaches_the_other_router(watch, monkeypatch):  # noqa: F811
    w, _, sent = watch()
    quiet(w, monkeypatch)
    now = time.time()
    w.step(now)
    (live.RUN / "back").touch()
    w.step(now + 1)
    assert [m["back"] for m in sent if "events" not in m] == [False, True]


def test_the_routers_tell_each_other_whether_alerts_can_be_sent(watch, monkeypatch):  # noqa: F811
    w, _, sent = watch()
    quiet(w, monkeypatch)
    w.step(NOW)
    w.alerts.alerts.problem = "login-refused"
    w.step(NOW + 1)
    assert [m["alerts"] for m in sent if "events" not in m] == [None, "login-refused"]


def shown(monkeypatch, site, changes):
    """The router in maintenance on the page."""
    page = control.Control.__new__(control.Control)
    for name in ("pending", "opened", "version"):
        setattr(changes, name, lambda: None)
    changes.site, changes.root = lambda: site, live.RUN
    changes.history, changes.apart = SimpleNamespace(ids=list), list
    page.router, page.clock, page.changes, page.running, page.job = "a", lambda: NOW, changes, changes.running, {}
    monkeypatch.setattr(control, "role", lambda root: "BACKUP")
    monkeypatch.setattr(control, "gateway", lambda *_: "")
    return page.state({}, {"name": "x", "role": "viewer", "once": False, "second": False, "address": None})[
        "maintenance"
    ]["router"]


def test_what_a_full_disk_did_not_take_is_saved_later(folders, monkeypatch):
    a, b = folders
    change("b", b, on="b")
    said, memory = maintenance.read(b), a / "memory"
    with monkeypatch.context() as now:
        real = maintenance.write
        now.setattr(maintenance, "write", lambda path, data: real(path, data) if memory in path.parents else full())
        with pytest.raises(OSError):
            maintenance.hear(said, a, memory)
    assert (maintenance.read(a)["router"], maintenance.read(a, memory)["router"]) == (None, "b")
    maintenance.hear(said, a, memory)
    assert known(a) == known(b)


@pytest.mark.parametrize("what", ["gateway", "tried", "prefixes"])
def test_the_watch_service_goes_on_whatever_a_full_disk_does_not_take(watch, monkeypatch, what):  # noqa: F811
    w, arrives, sent = watch()
    real, internet = live.write, live.Watch.internet
    quiet(w, monkeypatch)
    monkeypatch.setattr(live, "write", lambda path, *more: full() if live.KEPT in path.parents else real(path, *more))
    monkeypatch.setattr(live, "step_aside", lambda yes: None)
    if what == "gateway":
        via = SimpleNamespace(stdout="default via 192.0.2.1 dev wan", stderr="", returncode=0)
        monkeypatch.setattr(live, "run", lambda *_, **__: via)
        monkeypatch.setattr(w, "internet", lambda active, now: internet(w, active, now))
    if what == "tried":
        monkeypatch.setattr(live.handover, "one_try", lambda _, seen, now: (now, "tried" if seen["tried"] else "try"))
    if what == "prefixes":
        (live.RUN / "role").write_text("BACKUP")
    for second in range(12):
        arrives({"role": "MASTER", "failed": [], "have": 0, "prefixes": {"home": {"2001:db8::/64": None}}})
        w.step(NOW + second)
    reports = [m for m in sent if "events" not in m]
    assert live.read_json(live.RUN / "partner.json", {})["at"] == NOW + 11
    assert live.recall({"prefixes": "prefixes.json"}.get(what, what))
    if what == "tried":
        assert {m["tried"] for m in reports} == {None, NOW}  # once, and never again
    monkeypatch.setattr(live, "write", real)
    w.step(NOW + 12)
    assert list((live.RUN / live.UNSAVED).iterdir()) == []  # there is room again


def test_a_handover_can_be_seen_all_the_time(watch, monkeypatch):  # noqa: F811
    """Between the request and the next report too."""
    w, _, _ = watch()
    quiet(w, monkeypatch)
    now = time.time()
    seen, write = [], live.write_json
    monkeypatch.setattr(live, "step_aside", lambda yes: seen.append(live.moving()))
    monkeypatch.setattr(live, "write_json", lambda *to: (seen.append(live.moving()), write(*to)))
    w.step(now)
    assert not live.moving()
    (live.RUN / "asked").touch()
    seen.clear()
    w.step(now + 1)
    assert not (live.RUN / "asked").exists()
    assert live.moving()
    assert len(seen) >= 3
    assert all(seen)


def test_a_full_disk_does_not_stop_the_watch_service(watch, monkeypatch, capsys):  # noqa: F811
    w, arrives, sent = watch()
    quiet(w, monkeypatch)
    real = maintenance.write
    monkeypatch.setattr(
        maintenance, "write", lambda path, data: real(path, data) if live.RUN in path.parents else full()
    )
    said = []
    for second in range(4):
        arrives({"role": "BACKUP", "failed": [], "have": 0, **upkeep("a")})
        w.step(NOW + second)
        said.append(bool(capsys.readouterr().out))
    assert live.read_json(live.RUN / "partner.json", {})["at"] == NOW + 3
    assert maintenance.read(live.KEPT) == maintenance.NOTHING
    # the page, and whoever asks whether updates may be installed, are other programs
    assert maintenance.read(live.KEPT, live.RUN)["router"] == "a"
    monkeypatch.setattr(live.health, "partner", lambda: {})
    monkeypatch.setattr(live.health, "well", lambda *_: True)
    assert not live.safe_to_update(w.site, NOW + 3)
    changes = SimpleNamespace(kept=live.KEPT, running=live.RUN)
    assert shown(monkeypatch, w.site, changes) == "a"
    assert [m["held"] for m in sent if "events" not in m] == [False, True, True, True]  # it knows all the same
    assert said == [True, False, False, False]  # and does not fill the log
