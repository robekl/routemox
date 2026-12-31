"""When the active role may move, and when it must not."""

import pytest
from test_live import calls  # noqa: F401 - a fixture

from routemox import handover, live, reach

NOW = 1000.0
MINE = {
    "router": "a",
    "role": "MASTER",
    "failed": [],
    "settings": "s1",
    "unconfirmed": False,
    "connections": 200,
    "copied": 0,
    "leases": "hot-standby",
}
PARTNER = {**MINE, "router": "b", "role": "BACKUP", "connections": 1, "copied": 195, "at": NOW - 1}


def upkeep(router, n=5):
    """What a router says about maintenance mode."""
    ended = None if router else "b"
    return {"maintenance": {"n": n, "at": 1, "router": router, "ended": ended, "by": "kim", "on": "a"}}


def codes(mine=(), partner=()):
    found = handover.refusals({**MINE, **dict(mine)}, {**PARTNER, **dict(partner)}, NOW)
    return {r.code: r.final for r in found}


def test_a_healthy_idle_router_may_take_over():
    assert codes() == {}


@pytest.mark.parametrize(
    "mine, partner, code, final",
    [
        ({"role": "BACKUP"}, {}, "not-active", True),
        ({}, {"at": NOW - 10}, "silent", True),
        ({}, {"role": "FAULT"}, "not-ready", True),
        ({}, {"role": "MASTER"}, "not-ready", True),
        ({}, {"failed": ["dns"]}, "failing", True),
        ({}, upkeep("b"), "in-maintenance", False),
        (upkeep("b"), {}, "in-maintenance", False),  # one that was off, or an older version, does not say so
        (upkeep("b"), upkeep(None, n=4), "in-maintenance", False),
        (upkeep("b"), upkeep("b", n=6), "in-maintenance", False),
        ({"unconfirmed": True}, {}, "unconfirmed", False),
        ({}, {"settings": "s0"}, "other-settings", False),
        ({}, {"copied": 10}, "connections-not-copied", False),
        ({}, {"copied": None}, "connections-not-copied", False),
        ({}, {"leases": "partner-down"}, "leases-not-copied", False),
        ({"leases": None}, {}, "leases-not-copied", False),
    ],
)
def test_each_reason_to_refuse(mine, partner, code, final):
    assert codes(mine, partner) == {code: final}


@pytest.mark.parametrize(
    ("mine", "partner"), [(upkeep("a"), upkeep("a")), (upkeep("b"), upkeep(None, n=6)), (upkeep(None), upkeep(None))]
)
def test_only_maintenance_of_the_other_router_counts_and_only_until_it_ends(mine, partner):
    assert codes(mine, partner) == {}


def test_nothing_is_known_about_the_other_router():
    assert [r.code for r in handover.refusals(MINE, {}, NOW)] == ["silent"]


def test_every_refusal_has_words():
    assert {"not-active", "silent", "not-ready", "failing", "unconfirmed"} <= set(handover.WORDS)


@pytest.fixture
def asking(calls, monkeypatch):  # noqa: F811
    """Ask for a handover; nothing ever takes over."""

    def ask(anyway=False, **partner):
        monkeypatch.setattr(live.time, "time", lambda: NOW)
        live.write_json(live.RUN / "status.json", MINE)
        live.write_json(live.RUN / "partner.json", {**PARTNER, **partner})
        (live.RUN / "role").write_text("MASTER")
        result, _ = live.hand_over("a", SITE, anyway, wait=0.3)
        return result, (live.RUN / "asked").exists()

    return ask


class SITE:
    pair = True


def test_a_refusal_asks_for_nothing(asking):
    assert asking(failed=["dns"]) == ("REFUSED", False)
    assert asking(settings="other") == ("REFUSED", False)


def test_some_refusals_can_be_overridden_and_others_cannot(asking):
    assert asking(anyway=True, failed=["dns"]) == ("REFUSED", False)
    # nothing took over, and nothing may do so after this answer
    assert asking(anyway=True, settings="other") == ("TAKEN-BACK", False)


def test_nothing_happens_later_when_whoever_asked_gives_up(asking, monkeypatch):
    def gives_up(_):
        assert (live.RUN / "asked").exists()
        raise KeyboardInterrupt

    monkeypatch.setattr(live.time, "sleep", gives_up)
    with pytest.raises(KeyboardInterrupt):
        asking()
    assert not (live.RUN / "asked").exists()


# ---- the one try

LOST = {"active": True, "internet": False, "modem": False, "ready": True, "tried": None}


def decide(seconds_silent, **seen):
    return handover.one_try(NOW - seconds_silent, {**LOST, **seen}, NOW)[1]


@pytest.mark.parametrize(
    "seconds, seen, decision",
    [
        (60, {}, "try"),
        (5, {}, "waiting"),
        (60, {"modem": True}, "provider"),
        (60, {"internet": True}, "ok"),
        (60, {"ready": False}, "not-ready"),
        (60, {"active": False}, "idle"),
        (60, {"tried": NOW - 60}, "tried"),
        (60, {"tried": NOW - 29 * 60}, "tried"),
        (60, {"tried": NOW - 31 * 60}, "try"),
        (60, {"tried": NOW + 9999}, "try"),  # the clock was set back
    ],
)
def test_the_other_router_is_tried_once(seconds, seen, decision):
    assert decide(seconds, **seen) == decision


def test_the_wait_starts_again_after_the_internet_was_there():
    since, _ = handover.one_try(NOW - 60, {**LOST, "internet": True}, NOW)
    assert handover.one_try(since, LOST, NOW + 1)[1] == "waiting"


def watch(monkeypatch, partner):
    w = live.Watch.__new__(live.Watch)
    w.heard, w.aside_since, w.silent_since, w.decided = partner, NOW, None, None
    wrote = []
    monkeypatch.setattr(live, "step_aside", wrote.append)
    return w, wrote


@pytest.mark.parametrize(
    "partner, later, back",
    [
        ({"role": "MASTER", "at": NOW + 1}, 1, True),  # it took over: this one may be idle normally again
        ({"role": "MASTER", "at": NOW - 5}, 1, False),  # an old message says nothing about now
        ({"role": "BACKUP", "at": NOW + 1}, 1, False),
        ({"role": "BACKUP", "at": NOW + 9}, 9, True),  # it did not: take everything back
        (None, 9, True),
    ],
)
def test_stepping_aside_ends_when_it_worked_or_takes_too_long(monkeypatch, partner, later, back):
    w, wrote = watch(monkeypatch, partner)
    w.look_after_role({**MINE, "tried": None}, NOW + later)
    assert wrote == ([False] if back else [])


# ---- packets


def test_a_request_is_answered_only_by_its_own_reply():
    asked = reach.echo(77, 5)
    assert reach.checksum(asked) == 0
    ip = bytes([0x45]) + bytes(19)
    reply = b"\0" + asked[1:]
    assert reach.answered(ip + reply, 77) == 5
    assert reach.answered(ip + reply, 78) is None
    assert reach.answered(ip + asked, 77) is None


def test_only_the_modem_itself_counts():
    question = reach.arp_question(b"\2" * 6, "192.168.100.1")
    assert not reach.arp_answer(question, ["192.168.100.1"])
    reply = question[:20] + b"\0\2" + b"\4" * 6 + bytes([192, 168, 100, 1]) + b"\2" * 6 + bytes(4)
    assert reach.arp_answer(reply, ["192.168.100.1"])
    assert not reach.arp_answer(reply, ["192.168.100.2"])


def test_counting_copied_connections():
    text = "cache internal:\ncurrent active connections:\t 35\n\ncache external:\ncurrent active connections:\t 4\n"
    assert live.connection_counts(text) == (35, 4)
    assert live.connection_counts("") == (None, None)
