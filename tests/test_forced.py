"""Someone wants the other router to be active although it has a fault, or does not answer."""

import json
import threading
import time
from types import SimpleNamespace

import pytest
from test_change import Pair
from test_control import Service, codes
from test_handover import MINE, PARTNER

from routemox import handover, health, link, live
from routemox.handover import ACTIVE, IDLE

FAULT = {"role": "FAULT", "failed": ["dns"]}


def found(**partner):
    now = time.time()
    return {r.code: (r.final, r.forceable) for r in handover.refusals(MINE, {**PARTNER, "at": now, **partner}, now)}


def test_what_somebody_may_insist_on():
    """It stays final, because the routers themselves must never do that."""
    assert found(**FAULT) == {"not-ready": (True, True), "failing": (True, True)}
    assert found(at=0) == {"silent": (True, True)}
    for failed in (["firewall"], ["inside-network"], ["dns", "firewall"]):
        assert found(role="FAULT", failed=failed) == {"not-ready": (True, False), "failing": (True, False)}
    assert found(role="FAULT", failed=[]) == {"not-ready": (True, False)}  # nobody knows why
    assert found(settings="other") == {"other-settings": (False, False)}


@pytest.fixture
def pair(tmp_path, monkeypatch):
    """Router a, active. `other`: what the other router says. The watch service does what `asked` wants."""
    monkeypatch.setattr(live, "RUN", tmp_path)
    monkeypatch.setattr(live, "KEPT", tmp_path)
    monkeypatch.setattr(handover, "FORCE_SECONDS", 0.6)
    here = SimpleNamespace(asked=[], accepts=True, takes_over=True, over=False, said={**PARTNER, **FAULT})
    (tmp_path / "role").write_text(ACTIVE)

    def report():
        now = time.time()
        live.write_json(tmp_path / "status.json", {**MINE, "at": now})  # at once: it is read meanwhile
        if here.said:
            live.write_json(tmp_path / "partner.json", {**here.said, "at": now})

    def ask(router, site, verb, given):
        here.asked.append((verb, given["on"]))
        if not here.accepts:
            raise link.Unreachable
        if here.said and given["on"]:
            here.said = {**here.said, "role": IDLE}
        return {}

    def watch():
        while not here.over:
            if (tmp_path / "asked").exists() and here.takes_over:
                (tmp_path / "role").write_text(IDLE)
                if here.said:
                    here.said = {**here.said, "role": ACTIVE}
            report()
            time.sleep(0.02)

    report()
    monkeypatch.setattr(link, "ask", ask)
    watching = threading.Thread(target=watch)
    watching.start()
    here.hand_over = lambda **more: live.hand_over("a", SimpleNamespace(pair=True), wait=0.6, **more)
    here.silent = lambda: (setattr(here, "said", None), (tmp_path / "partner.json").unlink())
    yield here
    here.over = True
    watching.join()


def words(answer):
    return answer[0], [r.code for r in answer[1]]


def test_without_insisting_it_is_refused(pair):
    for anyway in (False, True):
        assert words(pair.hand_over(anyway=anyway)) == ("REFUSED", ["not-ready", "failing"])
    assert pair.asked == []


def test_a_router_with_a_fault_is_told_that_it_was_chosen_and_then_takes_over(pair):
    assert words(pair.hand_over(force=True)) == ("MOVED", [])
    assert pair.asked == [("force", True)]


def test_one_that_does_not_accept_that_is_left_alone(pair):
    """An older version does not know the question."""
    pair.accepts = False
    assert words(pair.hand_over(force=True)) == ("REFUSED", ["not-forced"])
    assert (live.RUN / "role").read_text() == ACTIVE and not (live.RUN / "asked").exists()


def test_one_that_does_not_take_over_all_the_same_counts_as_before(pair):
    pair.takes_over = False
    assert words(pair.hand_over(force=True)) == ("TAKEN-BACK", [])
    assert pair.asked == [("force", True), ("force", False)]


def test_this_router_leaves_only_once_the_other_one_is_ready(pair, monkeypatch):
    """That one's health check looks twice before it overlooks the fault."""
    said, seen = pair.said, []

    def ask(router, site, verb, given):
        threading.Timer(0.3, lambda: setattr(pair, "said", {**said, "role": IDLE})).start()
        seen.append(time.monotonic())

    real = live.write  # at once: the reports are read meanwhile

    def write(file, data):
        if file.name == "asked":  # from now on, this router steps aside
            seen.append(time.monotonic())
        real(file, data)

    monkeypatch.setattr(link, "ask", ask)
    monkeypatch.setattr(live, "write", write)
    assert words(pair.hand_over(force=True)) == ("MOVED", [])
    assert seen[1] - seen[0] >= 0.3


def test_nobody_can_insist_on_a_router_without_a_firewall(pair):
    pair.said = {**PARTNER, "role": "FAULT", "failed": ["firewall"]}
    time.sleep(0.1)
    assert words(pair.hand_over(force=True)) == ("REFUSED", ["not-ready", "failing"])
    assert pair.asked == []


@pytest.mark.parametrize(
    "takes_over, returns, answers, here, result",
    [
        (True, False, True, False, ("MOVED", [])),
        (True, True, False, False, ("TAKEN-BACK", [])),
        (True, True, True, True, ("TAKEN-BACK", [])),  # it answers itself, and its role is written only after that
        (True, False, False, False, ("REFUSED", ["nobody-active"])),
        (False, False, True, False, ("TAKEN-BACK", [])),  # this router never stepped aside
    ],
)
def test_a_silent_router_is_active_only_if_the_gateway_answers(
    pair, monkeypatch, takes_over, returns, answers, here, result
):
    pair.takes_over = takes_over
    monkeypatch.setattr(live, "gateway_answers", lambda site: answers)
    monkeypatch.setattr(live, "gateway_here", lambda site: here)

    def come_back():
        while returns and (live.RUN / "role").read_text() == ACTIVE:
            time.sleep(0.01)
        time.sleep(0.4)
        if returns:
            pair.takes_over = False
            (live.RUN / "role").write_text(ACTIVE)

    pair.silent()
    time.sleep(0.1)
    if live.read_json(live.RUN / "partner.json", {}):  # written once more meanwhile
        (live.RUN / "partner.json").unlink()
    assert words(pair.hand_over(anyway=True)) == ("REFUSED", ["silent"])
    back = threading.Thread(target=come_back)
    back.start()
    assert words(pair.hand_over(force=True)) == result
    back.join()
    assert pair.asked == []  # it could not be told


def test_smaller_doubts_need_no_second_word(pair):
    pair.said = {**PARTNER, "settings": "other"}
    time.sleep(0.1)
    assert words(pair.hand_over()) == ("REFUSED", ["other-settings"])
    assert words(pair.hand_over(force=True)) == ("MOVED", [])
    assert pair.asked == []


# ---- the router that was chosen


@pytest.mark.parametrize(
    "forced, failed, code", [(False, "dns", 1), (True, "dns", 0), (True, "firewall", 1), (True, "", 0)]
)
def test_its_health_check_overlooks_the_fault_but_never_a_missing_firewall(tmp_path, monkeypatch, forced, failed, code):
    facts = tmp_path / "live.json"
    facts.write_text(json.dumps({"name": "x"}))
    monkeypatch.setattr(health, "FACTS", facts)
    monkeypatch.setattr(health, "FORCED", tmp_path / "forced")
    monkeypatch.setattr(health, "failures", lambda checks: [failed] if failed else [])
    monkeypatch.setattr(health, "partner", lambda: {"at": time.time(), "role": "MASTER", "failed": []})
    if forced:
        (tmp_path / "forced").touch()
    assert health.main() == code


def test_the_other_router_writes_it_down(tmp_path, raw):
    pair = Pair(tmp_path, raw)
    file = pair.b.changes.running / "forced"
    for on in (True, True, False, False):  # asked twice, it is the same
        assert pair.a.ask("force", {"on": on}) == {}
        assert file.exists() is on


def test_it_ends_with_the_role_or_with_the_fault(tmp_path, monkeypatch):
    file = tmp_path / "forced"
    monkeypatch.setattr(health, "FORCED", file)
    watch = SimpleNamespace(good_since=None)

    def chosen(role, age, good=None):
        file.touch()
        now = file.stat().st_mtime + age
        watch.good_since = None if good is None else now - good
        return live.Watch.chosen(watch, role, now), file.exists()

    later = live.CHOSEN_SECONDS
    assert live.Watch.chosen(watch, ACTIVE, 0) is False
    assert chosen(IDLE, 1) == (False, True)  # it is about to take over
    assert chosen(ACTIVE, later) == (True, True)
    assert chosen(ACTIVE, later, good=5) == (True, True)  # a fault may come and go
    assert chosen(ACTIVE, later, good=later) == (True, False)
    assert chosen(IDLE, later) == (False, False)
    assert chosen(IDLE, -60) == (False, False)  # the clock went back
    assert chosen(ACTIVE, -60, good=later) == (True, False)


# ---- the page and the command


def test_on_the_page(tmp_path, raw, monkeypatch):
    service, asked = Service(Pair(tmp_path, raw)), []

    def hand_over(router, site, anyway, by, force=False):
        asked.append((anyway, force))
        return "MOVED", []

    monkeypatch.setattr(live, "hand_over", hand_over)
    assert codes(service.ask("hand-over", "viewer", to="b", force=True)) == {"not-allowed"}
    for given, wanted in (({}, (False, False)), ({"force": True}, (False, True)), ({"force": "yes"}, (False, False))):
        service.ask("hand-over", to="b", **given)
        for _ in range(100):
            if not service.control.job.get("running"):
                break
            time.sleep(0.01)
        assert asked[-1] == wanted
