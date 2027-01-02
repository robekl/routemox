"""What the web page may ask for, and who may ask."""

import argparse
import contextlib
import copy
import io
import json
import os
import socket
import subprocess
import sys
import threading
import time
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

import example
import pytest
from test_change import Pair, public_key, with_forward

from routemox import (
    __main__,
    accounts,
    attackers,
    blocklist,
    certificate,
    change,
    control,
    keys,
    monitor,
    ondemand,
    public_keys,
    settings,
    timeline,
    web,
)
from routemox.change import EMAIL_LOGIN, Refused
from routemox.generate import services

PASSWORD, WRONG = "correct horse battery", "wrong"


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(accounts, "SCRYPT", {"n": 2, "r": 1, "p": 1})


class Service:
    def __init__(self, pair):
        self.pair, self.changes = pair, pair.a.changes
        for r in (pair.a, pair.b):
            (r.root / "etc/routemox/secrets/session-key").write_bytes(b"the same on both")
        self.control = control.Control("a", self.changes, pair.clock)
        self.tokens = {}
        for name in ("admin", "viewer"):
            account = {"role": name, "once": False, **accounts.hashed(PASSWORD)}
            self.changes.share(accounts.FILE, self.control.accounts.edit(lambda e, new={name: account}: e.update(new)))
        for name in ("admin", "viewer"):
            self.tokens[name] = self.ask("sign-in", None, name=name, password=PASSWORD)["token"]

    def ask(self, action, who="admin", https=True, address="10.10.10.9", at=None, **given):
        """at: the router asked, if it is not a."""
        if action in ("confirm", "cancel") and "id" not in given:
            given["id"] = (self.changes.pending() or {}).get("id")
        if action in ("add-person", "new-password"):
            given.setdefault("password", PASSWORD)
        request = {"action": action, "token": self.tokens.get(who, who), "https": https, "address": address}
        return (at or self.control).answer({**request, "given": given})

    @property
    def b(self):
        return control.Control("b", self.pair.b.changes, self.pair.clock)

    def wait(self):
        end = time.monotonic() + 5
        while self.control.job.get("running") and time.monotonic() < end:
            time.sleep(0.01)
        self.pair.beat()
        return self.control.job


@pytest.fixture
def service(tmp_path, raw):
    return Service(Pair(tmp_path, raw))


def codes(answer):
    return {r["code"] for r in answer["refused"]}


# ---- who may do what


@pytest.mark.parametrize("token", [None, "", "a.b", "nonsense", 7, ["x"]])
@pytest.mark.parametrize("action", control.ACTIONS)
def test_nothing_works_without_signing_in(service, action, token):
    assert codes(service.control.answer({"action": action, "token": token, "https": True})) == {"sign-in"}


def test_a_viewer_can_change_nothing(service):
    for action, (needed, _) in control.ACTIONS.items():
        if needed == accounts.ADMIN:
            assert codes(service.ask(action, "viewer", number=1, name="admin", role="admin")) == {"not-allowed"}
    assert service.pair.a.applier.used == []


def test_everything_that_changes_something_needs_an_admin():
    viewers = {name for name, (needed, _) in control.ACTIONS.items() if needed == accounts.VIEWER}
    looking = {"state", "settings", "traffic", "devices", "history", "show", "timeline", "look-up", "attempts"}
    second = {"second-new", "second-on", "second-off", "second-codes"}  # their own
    assert viewers == {*looking, "own-password", "sign-out", *second}


def test_an_unknown_action_is_refused(service):
    assert codes(service.ask("__class__")) == {"failed"}


def test_a_changed_token_is_worthless(service):
    text, signature = service.tokens["viewer"].split(".")
    other = service.tokens["admin"].split(".")[0]
    for token in (f"{other}.{signature}", f"{text}.{signature[:-1]}0", text, f"{text}."):
        if token != service.tokens["viewer"]:
            assert codes(service.ask("state", token)) == {"sign-in"}


def test_a_session_ends_and_is_renewed_while_in_use(service):
    assert "token" not in service.ask("state")
    service.pair.clock.now += accounts.RENEW_SECONDS + 1
    service.tokens["later"] = service.ask("state")["token"]
    service.pair.clock.now += accounts.SESSION_SECONDS - 100
    assert "ok" in service.ask("state", "later")
    assert codes(service.ask("state")) == {"sign-in"}


def test_a_session_ends_after_a_week_however_much_it_is_used(service):
    for hour in range(0, accounts.LONGEST_SECONDS // 3600 + 1, 6):
        answer = service.ask("state")
        assert ("ok" in answer) == (hour * 3600 < accounts.LONGEST_SECONDS)
        service.tokens["admin"] = answer.get("token", service.tokens["admin"])
        service.pair.clock.now += 6 * 3600


def test_signing_out_ends_the_session_on_both_routers(service):
    second = service.ask("sign-in", name="viewer", password=PASSWORD)["token"]
    assert "ok" in service.ask("sign-out", "viewer")
    for token in ("viewer", second):
        assert codes(service.ask("state", token)) == {"sign-in"}
        assert codes(service.ask("state", token, at=service.b)) == {"sign-in"}
    assert "ok" in service.ask("state", "admin")


def test_a_request_during_signing_out_does_not_renew_the_session(service, monkeypatch):
    service.pair.clock.now += accounts.RENEW_SECONDS + 1

    def slow(self, given, asker):
        assert "ok" in service.ask("sign-out", "viewer")

    monkeypatch.setitem(control.ACTIONS, "traffic", (accounts.VIEWER, slow))
    token = service.ask("traffic", "viewer")["token"]
    assert codes(service.ask("state", token)) == {"sign-in"}


def test_the_other_router_accepts_the_same_session(service):
    assert "ok" in service.ask("history", "viewer", at=service.b)


def test_a_new_password_signs_everyone_else_out(service):
    answer = service.ask("own-password", "viewer", old=PASSWORD, new="another good password")
    assert codes(service.ask("state", "viewer")) == {"sign-in"}
    assert "ok" in service.ask("state", answer["token"])
    assert "ok" in service.ask("state", "admin")


def test_guessing_is_slowed_down(service):
    for _ in range(accounts.Tries.LIMIT):
        assert codes(service.ask("sign-in", name="admin", password=WRONG)) == {"wrong-password"}
    assert codes(service.ask("sign-in", name="admin", password=PASSWORD)) == {"too-many"}
    assert "token" in service.ask("sign-in", name="viewer", password=PASSWORD)
    service.pair.clock.now += accounts.Tries.SECONDS + 1
    assert "token" in service.ask("sign-in", name="admin", password=PASSWORD)


def test_one_device_cannot_lock_out_another(service):
    for _ in range(accounts.Tries.LIMIT):
        service.ask("sign-in", name="admin", password=WRONG, address="2001:db8::1")
    assert codes(service.ask("sign-in", name="admin", password=PASSWORD, address="2001:db8::2")) == {"too-many"}
    assert "token" in service.ask("sign-in", name="admin", password=PASSWORD, address="10.10.10.8")


def told(service):
    """All but the sign-ins"""
    found = [n for n in accounts.notes(service.changes.running) if n["kind"] != "signed-in"]
    return [(n["kind"], n["name"], n.get("by"), n.get("times")) for n in found]


def test_many_wrong_passwords_are_told_and_lock_nobody_out(service):
    """From many devices, so that none of them is slowed down."""
    first = accounts.Guesses.FIRST
    for n in range(first * 10 + 5):
        if n % 7 == 0:  # it ends when nobody uses the page, and starts again
            service.control = control.Control("a", service.changes, service.pair.clock)
        service.ask("sign-in", name="admin", password=WRONG, address=f"10.10.{n // 200}.{n % 200}")
        service.ask("sign-in", name="nobody", password=WRONG, address=f"10.10.{n // 200}.{n % 200}")
        service.pair.clock.now += 1
    assert [(kind, name, times) for kind, name, _, times in told(service)] == [
        ("wrong-passwords", "admin", first),
        ("wrong-passwords", "admin", first * 10),
    ]
    assert set(json.loads((service.changes.running / accounts.Guesses.FILE).read_text())) == {"admin"}
    assert told(service)[0][2] is None
    assert "token" in service.ask("sign-in", name="admin", password=PASSWORD, address="10.10.10.9")


def test_the_right_password_ends_the_row(service):
    for n in range(accounts.Guesses.FIRST * 2 - 2):
        if n == accounts.Guesses.FIRST - 1:
            assert "token" in service.ask("sign-in", name="admin", password=PASSWORD, address="10.10.10.9")
        service.ask("sign-in", name="admin", password=WRONG, address=f"10.10.11.{n}")
    assert told(service) == []


@pytest.mark.parametrize("way", ["right", "quiet"])
def test_a_row_of_wrong_passwords_ends(way, tmp_path):
    now = [100_000]
    guesses = accounts.Guesses(tmp_path, lambda: now[0])
    for _ in range(guesses.FIRST - 1):
        assert guesses.wrong("admin") is None
    if way == "right":
        guesses.right("admin")
    else:
        now[0] += guesses.QUIET_SECONDS
    assert guesses.wrong("admin") is None
    assert [guesses.wrong("admin") for _ in range(guesses.FIRST - 1)][-1] == guesses.FIRST


def test_who_knows_a_password_cannot_fill_the_timeline(tmp_path):
    now = [100_000]
    guesses, told = accounts.Guesses(tmp_path, lambda: now[0]), 0
    for _ in range(36):  # three hours
        told += sum(guesses.wrong("viewer") is not None for _ in range(guesses.FIRST))
        guesses.right("viewer")
        now[0] += 300
    assert told == 3


ODD_ROW = '{"admin": {"count": 1, "last": "x", "told": 0, "at": 0}}'


@pytest.mark.parametrize(
    "words", ["{", "[]", "7", '{"admin": 5}', '{"admin": {"count": 1}}', '{"at": 1}', "[5]", "[{}]", ODD_ROW]
)
def test_a_damaged_file_keeps_nobody_from_anything(tmp_path, words):
    for name in (accounts.NOTES, accounts.Guesses.FILE):
        (tmp_path / name).write_text(words)
    accounts.note(tmp_path, 100_000, "account-new", name="sam")
    assert [n["name"] for n in accounts.notes(tmp_path)] == ["sam"]
    guesses = accounts.Guesses(tmp_path, lambda: 100_000)
    guesses.right("admin")
    assert [guesses.wrong("admin") for _ in range(guesses.FIRST)][-1] == guesses.FIRST
    assert {(tmp_path / n).stat().st_mode & 0o777 for n in (accounts.NOTES, guesses.FILE)} == {0o600}


def test_who_changes_accounts_is_written_down(service):
    service.ask("add-person", name="sam", role="viewer", mine=PASSWORD)
    service.ask("new-password", name="sam", mine=PASSWORD)
    service.ask("remove-person", name="sam", mine=PASSWORD)
    service.ask("remove-person", name="nobody", mine=PASSWORD)
    assert told(service) == [(k, "sam", "admin", None) for k in ("account-new", "account-password", "account-gone")]
    service.control.give_password("kim", "viewer")
    kind, name, by, _ = told(service)[-1]
    assert (kind, name) == ("account-new", "kim")
    assert by != "admin"


def test_every_sign_in_is_written_down_and_nothing_else_is_one(service):
    def those():
        return [(n["name"], n["address"]) for n in accounts.notes(service.control.running) if n["kind"] == "signed-in"]

    before = len(those())
    service.ask("sign-in", None, name="admin", password=PASSWORD[:-1])
    service.ask("sign-in", None, name="nobody", password=PASSWORD)
    service.ask("state")
    assert len(those()) == before
    service.ask("sign-in", None, address="2001:db8::9", name="admin", password=PASSWORD)
    service.ask("sign-in", None, name="viewer", password=PASSWORD)
    assert those()[before:] == [("admin", "2001:db8::9"), ("viewer", "10.10.10.9")]


def test_only_admins_see_who_signed_in(service):
    private = ("signed-in", "own-password", "recovery-used", "recovery-new")  # each tells that somebody signed in
    log = timeline.Log(service.changes.kept / "events/a.jsonl")
    log.add(*({"n": n, "at": n, "kind": k, "name": "sam"} for n, k in enumerate((*private, "account-new"), 1)))
    kinds = {who: {e["kind"] for e in service.ask("timeline", who)["ok"]["events"]} for who in ("admin", "viewer")}
    assert kinds["admin"] >= set(private)
    assert kinds["viewer"] == kinds["admin"] - set(private)


@pytest.mark.parametrize(("few", "many"), [("account-new", "signed-in"), ("signed-in", "wrong-passwords")])
def test_sign_ins_and_other_notes_do_not_push_each_other_out(tmp_path, few, many):
    for n in range(accounts.MOST_NOTES + 9):
        accounts.note(tmp_path, n, many, name=f"n{n}")
    accounts.note(tmp_path, 1000, few, name="sam")
    for n in range(accounts.MOST_NOTES + 9):
        accounts.note(tmp_path, 2000 + n, many, name=f"m{n}")
    kept = accounts.notes(tmp_path)
    assert [n["name"] for n in kept if n["kind"] == few] == ["sam"]
    assert [n["at"] for n in kept if n["kind"] == many] == [2009 + n for n in range(accounts.MOST_NOTES)]


def test_notes_have_different_times_and_an_end(tmp_path):
    for n in range(accounts.MOST_NOTES + 5):
        accounts.note(tmp_path, 1000 - n % 2, "account-new", name=f"n{n}")  # the clock goes back now and then
    kept = accounts.notes(tmp_path)
    assert [n["name"] for n in kept] == [f"n{n}" for n in range(5, accounts.MOST_NOTES + 5)]
    times = [n["at"] for n in kept]
    assert sorted(set(times)) == times


def test_a_password_can_be_changed_when_nothing_can_be_noted(tmp_path):
    (tmp_path / "run").write_text("no folder")
    accounts.note(tmp_path / "run", 1000, "account-new", name="sam")
    assert accounts.notes(tmp_path / "run") == []


def test_names_nobody_can_have_are_not_remembered(service):
    for name in ("x" * 900_000, "\U0001f600" * 1000, "Admin"):
        assert codes(service.ask("sign-in", name=name, password=WRONG)) == {"wrong-password"}
    assert service.control.tries.wrong == {}


def test_only_so_many_failures_are_remembered():
    tries = accounts.Tries(lambda: 0)
    for n in range(accounts.Tries.MOST + 50):
        tries.failed((f"n{n}", None))
    assert len(tries.wrong) == accounts.Tries.MOST


def test_few_passwords_are_checked_at_the_same_time(monkeypatch):
    now, most, lock = 0, 0, threading.Lock()

    def scrypt(*_, **__):
        nonlocal now, most
        with lock:
            now += 1
            most = max(most, now)
        time.sleep(0.02)
        with lock:
            now -= 1
        return b""

    monkeypatch.setattr(accounts.hashlib, "scrypt", scrypt)
    together(*[lambda: accounts.digest("x", "00")] * 6)
    assert most == 2


def test_nobody_waits_behind_many_password_checks(service, monkeypatch):
    go_on, checked = threading.Event(), threading.Semaphore(0)

    def scrypt(*_, **__):
        checked.release()
        go_on.wait(5)
        return b""

    monkeypatch.setattr(accounts.hashlib, "scrypt", scrypt)
    guess = {"password": WRONG, "address": None}
    waiting = [
        threading.Thread(target=service.ask, args=("sign-in",), kwargs={"name": f"n{n}", **guess}) for n in range(6)
    ]
    for t in waiting:
        t.start()
    checked.acquire(timeout=5)
    end = time.monotonic() + 5
    while accounts.ROOM._value and time.monotonic() < end:
        time.sleep(0.01)
    try:
        assert codes(service.ask("sign-in", name="admin", password=PASSWORD)) == {"too-many"}
        assert "ok" in service.ask("state")  # everything else goes on
    finally:
        go_on.set()
        for t in waiting:
            t.join()
    monkeypatch.undo()
    monkeypatch.setattr(accounts, "SCRYPT", {"n": 2, "r": 1, "p": 1})
    assert "token" in service.ask("sign-in", name="admin", password=PASSWORD)


def together(*jobs):
    """Run these at the same moment. Returns their answers."""
    answers, gate = [None] * len(jobs), threading.Barrier(len(jobs))

    def run(i, job):
        gate.wait()
        answers[i] = job()

    threads = [threading.Thread(target=run, args=each) for each in enumerate(jobs)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    return answers


def test_guessing_ones_own_password_is_slowed_down_too(service):
    for _ in range(accounts.Tries.LIMIT):
        assert codes(service.ask("own-password", old=WRONG, new="another good password")) == {"not-your-password"}
    assert codes(service.ask("own-password", old=PASSWORD, new="another good password")) == {"too-many"}


@pytest.mark.parametrize("name", ["nobody", "", None, 5])
def test_an_unknown_name_looks_like_a_wrong_password(service, name):
    assert codes(service.ask("sign-in", name=name, password=PASSWORD)) == {"wrong-password"}


# ---- accounts


def test_a_one_time_password_only_leads_to_a_new_one(service):
    password = service.ask("add-person", name="sam", role="admin")["ok"]
    service.tokens["sam"] = service.ask("sign-in", name="sam", password=password)["token"]
    assert service.ask("state", "sam")["ok"]["account"]["once"]
    assert codes(service.ask("change", "sam", settings={})) == {"new-password-first"}
    for no_password in ("", None, 5, "x" * 1001):
        assert codes(service.ask("own-password", "sam", old=password, new=no_password)) == {"bad-password"}
    # there are no rules for it: one character is enough
    shortest = "x"
    service.tokens["sam"] = service.ask("own-password", "sam", old=password, new=shortest)["token"]
    assert "ok" in service.ask("people", "sam")
    assert "ok" in service.ask("sign-in", name="sam", password=shortest)


def test_the_last_admin_stays(service):
    assert codes(service.ask("remove-person", name="admin")) == {"last-admin"}
    with pytest.raises(Refused):
        service.control.give_password("admin", accounts.VIEWER)
    service.ask("add-person", name="sam", role="admin")
    assert "ok" in service.ask("remove-person", name="admin")
    assert codes(service.ask("state")) == {"sign-in"}


@pytest.mark.parametrize("name", ["", "Sam", "../x", "a b", None, "x" * 40])
def test_bad_names_are_refused(service, name):
    assert codes(service.ask("add-person", name=name, role="viewer")) == {"bad-name"}


def test_adding_someone_does_not_change_an_account_that_is_there(service):
    before = service.control.accounts.all()
    assert codes(service.ask("add-person", name="viewer", role="admin")) == {"repeated-name"}
    assert codes(service.ask("new-password", name="nobody")) == {"no-such-account"}
    assert service.control.accounts.all() == before


def test_a_new_password_keeps_the_role(service):
    password = service.ask("new-password", name="viewer")["ok"]
    assert service.control.accounts.all()["viewer"]["role"] == accounts.VIEWER
    assert codes(service.ask("state", "viewer")) == {"sign-in"}
    assert "token" in service.ask("sign-in", name="viewer", password=password)


def test_someone_removed_in_the_middle_of_a_change_stays_removed(service, monkeypatch):
    made = accounts.hashed

    def slow(password):
        assert "ok" in service.ask("remove-person", name="viewer")
        return made(password)

    monkeypatch.setattr(accounts, "hashed", slow)
    assert codes(service.ask("own-password", "viewer", old=PASSWORD, new="another good password")) == {"sign-in"}
    assert set(service.control.accounts.all()) == {"admin"}


def test_two_admins_at_the_same_moment_lose_nothing(service):
    names = [f"p{n}" for n in range(6)]
    answers = together(*[lambda n=n: service.ask("add-person", name=n, role="viewer") for n in names])
    assert all("ok" in a for a in answers)
    assert set(service.control.accounts.all()) == {"admin", "viewer", *names}


def test_someone_removed_is_gone_from_the_other_router_at_once(service):
    service.ask("add-person", name="sam", role="admin")
    service.ask("remove-person", name="sam")
    assert set(service.b.accounts.all()) == {"admin", "viewer"}
    assert service.pair.a.changes.digest() == service.pair.b.changes.digest()


# ---- keys for monitoring systems


def key_file(router):
    return router.root / "etc/routemox" / keys.FILE


def may(router, key):
    return keys.whose(keys.read(key_file(router)), f"Bearer {key}")


def test_a_new_key_counts_on_both_routers_and_only_its_hash_is_kept(service):
    key = service.ask("key-new", name=" Home  Assistant ", devices=True, password=PASSWORD)["ok"]
    for router in (service.pair.a, service.pair.b):
        assert may(router, key)["reads"] == [keys.STATUS, keys.DEVICES]
        assert key not in key_file(router).read_text()
        assert key_file(router).stat().st_mode & 0o777 == 0o644  # monitor.py has no rights
    assert service.pair.a.changes.digest() == service.pair.b.changes.digest()
    [shown] = service.ask("keys")["ok"]
    assert (shown["name"], shown["by"], shown["used"]) == ("Home Assistant", "admin", None)
    assert key not in json.dumps(shown) and keys.hashed(key) not in json.dumps(shown)


@pytest.mark.parametrize("more", [False, None, "true", 1])
def test_a_key_reads_more_only_if_that_was_asked_for(service, more):
    key = service.ask("key-new", name="x", devices=more, connections=more, password=PASSWORD)["ok"]
    assert may(service.pair.a, key)["reads"] == [keys.STATUS]
    key = service.ask("key-new", name="y", connections=True, password=PASSWORD)["ok"]
    assert may(service.pair.a, key)["reads"] == [keys.STATUS, keys.CONNECTIONS]


def test_a_key_needs_https_the_password_and_the_active_router(service):
    """A browser that was left signed in must not be enough for somebody to go on reading for good."""
    assert codes(service.ask("key-new", name="x")) == {"password-first"}
    assert codes(service.ask("key-new", name="x", password=WRONG)) == {"not-your-password"}
    assert codes(service.ask("key-new", https=False, name="x", password=PASSWORD)) == {"https-for-keys"}
    assert codes(service.ask("key-new", at=service.b, name="x", password=PASSWORD)) == {"not-active"}
    assert codes(service.ask("key-remove", at=service.b, name="x")) == {"not-active"}
    assert not key_file(service.pair.a).exists()


@pytest.mark.parametrize("name", [None, "", "  ", 5, ["x"], "x" * (keys.LONGEST_NAME + 1)])
def test_a_key_needs_a_name(service, name):
    assert codes(service.ask("key-new", name=name, password=PASSWORD)) == {"bad-key-name"}


def test_two_keys_cannot_have_one_name_and_there_is_a_limit(service):
    first = service.ask("key-new", name="0", password=PASSWORD)["ok"]
    assert codes(service.ask("key-new", name="0", password=PASSWORD)) == {"repeated-key"}
    assert may(service.pair.a, first)
    for n in range(1, keys.MOST):
        assert "ok" in service.ask("key-new", name=str(n), password=PASSWORD)
    assert codes(service.ask("key-new", name="more", password=PASSWORD)) == {"too-many-keys"}


def test_a_removed_key_is_gone_on_both_routers(service):
    key, other = (service.ask("key-new", name=n, password=PASSWORD)["ok"] for n in ("x", "y"))
    assert "ok" in service.ask("key-remove", name="x")
    assert codes(service.ask("key-remove", name="x")) == {"no-such-key"}  # asked twice
    for router in (service.pair.a, service.pair.b):
        assert not may(router, key) and may(router, other)


def test_a_key_removed_while_the_other_router_is_off_does_not_come_back(service):
    key, pair = service.ask("key-new", name="x", password=PASSWORD)["ok"], service.pair
    pair.b.up = False
    pair.clock.now += 60
    assert "ok" in service.ask("key-remove", name="x")
    assert may(pair.b, key)
    pair.b.up = True
    pair.beat()
    assert pair.b.changes.catch_up() == []
    assert not may(pair.b, key)


def test_an_older_router_does_not_try_to_catch_up_for_ever(service):
    """It cannot keep the file, so the two would never be the same."""
    pair = service.pair
    older = dict(json.loads((pair.a.root / "run/routemox/partner.json").read_text()))
    del older["knows"]
    pair.a.report("partner", older)
    before = pair.a.changes.digest()
    assert "ok" in service.ask("key-new", name="x", password=PASSWORD)
    pair.a.report("partner", older)
    assert pair.a.changes.digest() == before
    pair.beat()  # it was updated, and says that it knows the file
    assert pair.a.changes.digest() != before


def test_the_last_use_is_that_of_either_router(service):
    key = service.ask("key-new", name="x", password=PASSWORD)["ok"]
    for router, at in ((service.pair.a, 5), (service.pair.b, 9)):
        file = router.root / services.MONITOR_STATE / monitor.USED
        file.parent.mkdir(parents=True)
        file.write_text(json.dumps({keys.hashed(key): at, "gone": 99}))
    assert service.ask("keys")["ok"][0]["used"] == 9
    service.pair.b.up = False
    assert service.ask("keys")["ok"][0]["used"] == 5


def test_who_made_and_removed_a_key_is_written_down(service):
    service.ask("key-new", name="x", password=PASSWORD)
    service.ask("key-remove", name="x")
    service.ask("key-remove", name="x")
    told = [(n["kind"], n["name"], n["by"]) for n in accounts.notes(service.changes.running) if "key" in n["kind"]]
    assert told == [("key-new", "x", "admin"), ("key-gone", "x", "admin")]


def test_accounts_are_changed_on_the_active_router(service):
    given = {"name": "sam", "role": "admin"}
    assert codes(service.ask("add-person", at=service.b, **given)) == {"not-active"}
    assert codes(service.ask("new-password", at=service.b, name="viewer")) == {"not-active"}
    assert codes(service.ask("remove-person", at=service.b, name="viewer")) == {"not-active"}
    new = {"old": PASSWORD, "new": "another good password"}
    assert codes(service.ask("own-password", at=service.b, **new)) == {"not-active"}
    service.pair.clock.now += 60  # also when nothing was heard from the active one since
    assert codes(service.ask("add-person", at=service.b, **given)) == {"not-active"}
    service.pair.active(service.pair.b)
    assert "ok" in service.ask("add-person", at=service.b, **given)


def test_someone_removed_does_not_come_back_with_a_router_that_was_off(service):
    b, link = service.pair.b, service.pair.a.ask
    b.up, service.changes.partner = False, link
    assert "ok" in service.ask("remove-person", name="viewer")
    b.up = True
    (b.root / "run/routemox/partner.json").unlink()  # it has just started, and heard nothing yet
    assert codes(service.ask("own-password", "viewer", at=service.b, old=PASSWORD, new="x" * 20)) == {"not-active"}
    assert b.changes.catch_up() == []
    assert set(service.b.accounts.all()) == set(service.control.accounts.all()) == {"admin"}


def test_ones_own_password_is_not_replaced_by_a_one_time_one(service):
    """It would end the session before the new one could be read."""
    assert codes(service.ask("new-password", name="admin")) == {"own-account"}
    assert "ok" in service.ask("state")


def test_signing_out_says_whether_it_ended_every_session(service):
    assert service.ask("sign-out", "viewer", at=service.b)["ok"] is False
    assert "ok" in service.ask("state", "viewer")
    assert service.ask("sign-out", "viewer")["ok"] is True


def test_an_older_or_other_file_is_not_taken_from_the_other_router(service):
    old = service.pair.b.changes.read_private(accounts.FILE)
    at = service.pair.b.changes.private()[accounts.FILE]["at"]
    service.ask("remove-person", name="viewer")
    service.changes.partner("file", {"name": accounts.FILE, "data": old, "at": at})
    assert set(service.b.accounts.all()) == {"admin"}
    with pytest.raises(ValueError, match=accounts.KEY):
        service.pair.b.changes.answer("file", {"name": accounts.KEY, "data": old, "at": at + 10**9})


def test_passwords_never_leave(service):
    seen = json.dumps([service.ask(a) for a in ("state", "settings", "people", "backup", "history")])
    file = json.loads((service.changes.folder / accounts.FILE).read_text())
    for account in file.values():
        assert account["hash"] not in seen
        assert account["salt"] not in seen
    assert PASSWORD not in json.dumps(file)


# ---- changing settings


def test_a_viewer_can_look_up_who_blocks_a_name(service, raw, monkeypatch):
    raw["dns"]["blocking"] = {"block": ["ads.example"]}
    (service.changes.folder / "site.yaml").write_text(settings.write(raw))
    said = {"www.ads.example": 3, "fine.example": 0, "alias.example": 3}
    spent = []
    monkeypatch.setattr(control.health, "code", lambda name: spent.append(name) or said.get(name))
    here = {"fine.example": (True, "what it says"), "x.example": (None, "signed")}
    monkeypatch.setattr(control.time, "monotonic", lambda: 1000 + 5 * len(spent))

    def hidden(_, name, found, end):
        assert found is here[name][0]
        before = 5 * (len(spent) - 1)  # the question to the router's own DNS server takes time too, and it counts
        assert end == 1000 + before + control.LOOK_UP_SECONDS
        return here[name][1]

    monkeypatch.setattr(control, "hidden", hidden)
    answer = service.ask("look-up", "viewer", name=" WWW.Ads.Example. ")["ok"]
    expected = {"asked": "www.ads.example", "found": False, "private": None, "by": "block", "name": "ads.example"}
    assert answer == expected
    found = {name: service.ask("look-up", name=name)["ok"] for name in ("fine.example", "alias.example", "x.example")}
    assert {a["by"] for a in found.values()} == {None}
    assert [a["found"] for a in found.values()] == [True, False, None]  # the last one: no answer
    assert [a["private"] for a in found.values()] == ["what it says", None, "signed"]


def test_nobody_outside_is_asked_about_what_is_decided_here(service, raw, monkeypatch):
    raw["dns"] |= {
        "names": [{"name": "nas.fine.example", "address": "10.10.10.9"}],
        "blocking": {"block": ["ads.example"]},
    }
    (service.changes.folder / "site.yaml").write_text(settings.write(raw))
    monkeypatch.setattr(control.health, "code", lambda _: 0)
    monkeypatch.setattr(control, "hidden", mock.Mock(side_effect=AssertionError))
    assert {service.ask("look-up", name=n)["ok"]["by"] for n in ("nas.fine.example", "ads.example")} == {
        "record",
        "block",
    }
    for bad in (None, "", "a b", "../x", "x" * 300, "10.0.0.1"):
        [problem] = service.ask("look-up", name=bad)["problems"]
        assert problem["where"] == "name"


def test_the_page_says_how_old_the_blacklist_is(service):
    assert service.ask("settings")["ok"]["blocklist"] == {"loaded": False}
    state = {"id": "x", "names": 5, "at": 7, "asked": 9, "problem": "shrunk"}
    (service.changes.root / blocklist.STATE).write_text(json.dumps(state))
    assert service.ask("settings")["ok"]["blocklist"] == {"loaded": True, "names": 5, "at": 7, "problem": "shrunk"}
    (service.changes.root / blocklist.STATE).write_text(json.dumps({**state, "id": None}))
    assert service.ask("settings")["ok"]["blocklist"]["loaded"] is False


def test_the_page_gets_the_defaults_and_the_version_it_must_send_back(service):
    opened = service.ask("settings")["ok"]
    assert opened["defaults"] == settings.DEFAULTS
    assert opened["version"] == service.ask("state")["ok"]["version"]


def test_the_page_knows_whether_a_change_is_still_being_tried(service, raw):
    """Nobody can confirm it before both routers use it, and only then do the 2 minutes begin."""
    entry = service.changes.history.next(settings.write(with_forward(raw)), "admin", "change", "Game", None)
    assert service.changes.try_out(entry, {}, change.TRY_SECONDS) == []
    assert service.ask("state")["ok"]["waiting"]["trying"] is True
    service.changes.wait(entry.id, change.CONFIRM_SECONDS)
    waiting = service.ask("state")["ok"]["waiting"]
    assert (waiting["trying"], waiting["seconds"]) == (False, change.CONFIRM_SECONDS)


def test_a_change_runs_in_the_background_and_waits_for_a_yes(service, raw):
    answer = service.ask(
        "change", settings=with_forward(raw), label="Game", version=service.ask("settings")["ok"]["version"]
    )
    assert answer["ok"] == 2
    assert service.wait()["refused"] == []
    state = service.ask("state")["ok"]
    waiting = state["waiting"]
    assert (waiting["number"], waiting["by"], waiting["label"]) == (2, "admin", "Game")
    assert service.ask("confirm")["ok"] == {"number": 2, "told": True}
    kept = service.ask("state")["ok"]
    assert kept["waiting"] is None
    assert (kept["version"], kept["newest"]) == (state["version"], waiting["id"])
    assert state["newest"] != waiting["id"]
    assert service.pair.b.raw == with_forward(raw)
    shown = service.ask("show", "viewer", number=2)["ok"]
    assert [(s["where"], s["before"]) for s in shown] == [(["port_forwards", "game"], None)]


def test_problems_name_the_setting(service, raw):
    raw["networks"]["guest"]["vlan"] = 9999
    problems = service.ask("change", settings=raw)["problems"]
    assert [(p["where"], p["code"]) for p in problems] == [("networks.guest.vlan", "out-of-range")]


def test_a_refusal_in_the_background_is_told(service, raw):
    service.pair.b.applier.breaks = "game"
    assert "ok" in service.ask("change", settings=with_forward(raw))
    assert [r["code"] for r in service.wait()["refused"]] == ["failed-there"]


def test_a_page_with_old_settings_is_refused(service, raw):
    assert codes(service.ask("change", settings=with_forward(raw), version="old")) == {"changed-meanwhile"}


def test_two_people_at_the_same_moment(service, raw):
    """The first one goes on undisturbed, and the second one is told."""
    go_on = threading.Event()
    apply = service.pair.b.applier.apply

    def slow(*given):
        go_on.wait(5)
        return apply(*given)

    service.pair.b.applier.apply = slow
    assert "ok" in service.ask("change", settings=with_forward(raw))
    assert codes(service.ask("change", settings=with_forward(raw, "other", 4))) == {"busy"}
    go_on.set()
    assert service.wait()["refused"] == []
    assert service.pair.a.raw == with_forward(raw)


def test_two_changes_at_the_same_moment(service, raw, monkeypatch):
    """Only one is accepted, however close they are."""
    service.changes.begin()
    check, all_checked = service.changes.refusals, threading.Barrier(3)

    def slow(*given):
        found = check(*given)
        with contextlib.suppress(threading.BrokenBarrierError):  # they never meet if they go one at a time
            all_checked.wait(0.5)
        return found

    monkeypatch.setattr(service.changes, "refusals", slow)
    jobs = [lambda n=n: service.ask("change", settings=with_forward(raw, f"game-{n}", 4000 + n)) for n in range(3)]
    answers = together(*jobs)
    assert sum("ok" in a for a in answers) == 1
    assert all(codes(a) <= {"busy", "waiting"} for a in answers if "ok" not in a)
    assert service.wait()["refused"] == []


def test_only_the_change_someone_saw_is_kept_or_undone(service, raw):
    service.ask("change", settings=with_forward(raw))
    service.wait()
    seen = service.ask("state")["ok"]["waiting"]["id"]
    for action in ("confirm", "cancel"):
        for other in ("000002-0123456789ab", None):
            assert codes(service.ask(action, id=other)) == {"changed-meanwhile"}
        with pytest.raises(Refused):
            getattr(service.changes, action)("000002-0123456789ab")
    assert "ok" in service.ask("confirm", id=seen)


def test_the_page_shows_a_change_that_a_later_version_made(service, raw):
    ledger = service.changes.history
    facts = ledger.next(control.settings.write(raw), "sam", "change").facts
    ledger.add(change.Entry.read({**facts, "kind": "merge", "approved_by": "kim"}))
    newest = service.ask("history")["ok"][0]
    assert (newest["number"], newest["kind"]) == (facts["number"], "change")
    texts = [e["text"] for e in service.ask("timeline")["ok"]["events"] if e.get("kind") == "settings"]
    assert texts
    assert "settings" not in texts  # what stands there if an event has no words


def test_going_back_that_fails_is_told(service, raw):
    service.ask("change", settings=with_forward(raw))
    service.wait()
    service.pair.a.applier.breaks = "networks"
    assert "ok" in service.ask("cancel")
    assert [r["code"] for r in service.wait()["refused"]] == ["not-undone"]


def test_who_may_sign_in_over_ssh_needs_the_password_again(service, raw):
    """A browser that someone left signed in must not be enough."""

    def ssh(networks=("home",), **news):
        about = {name: {**n, "ssh": name in networks} for name, n in raw["networks"].items()}
        return {**raw, "networks": about, "ssh": {**raw["ssh"], **news}}

    def do(action, password=None, **given):
        answer = service.ask(action, password=password, **given)
        if "refused" in answer:
            return codes(answer)
        assert service.wait()["refused"] == []
        service.ask("confirm")
        service.pair.beat()
        return answer["ok"]

    before, added = service.pair.a.raw, ssh(keys=[*raw["ssh"]["keys"], public_key(b"x", "x")])
    for new in (added, ssh(keys=[public_key(b"x", "x")]), ssh(networks=("home", "devices")), ssh(enabled=False)):
        assert do("change", settings=new, anyway=True) == {"password-first"}
        for wrong in (WRONG, 5, ""):
            assert do("change", wrong, settings=new, anyway=True) == {"not-your-password"}
        service.pair.clock.now += 100  # after so many wrong ones, a wait
        service.pair.beat()
    assert service.pair.a.raw == before
    number = do("change", PASSWORD, settings=added)
    assert len(service.changes.site().ssh_keys) == 2
    # nothing else needs it
    assert isinstance(do("change", settings={**added, "domain": "other.example.com"}), int)
    assert do("undo", number=number) == {"password-first"}
    # settings that do not work are refused before anybody enters a password
    assert do("undo", number=9999) == {"no-such-change"}
    assert do("change", settings=ssh(enabled=False), version="an old one") == {"changed-meanwhile"}
    assert isinstance(do("undo", PASSWORD, number=number), int)
    assert len(service.changes.site().ssh_keys) == 1


def test_tailscale_needs_the_password_again(service, raw):
    """Whoever is at the browser could sign the routers in to an account of their own."""
    on = {**raw, "tailscale": {"enabled": True}}
    assert codes(service.ask("change", settings=on)) == {"password-first"}
    assert "ok" in service.ask("change", settings=on, password=PASSWORD)
    service.wait()
    service.ask("confirm")
    service.pair.beat()
    for other in (raw, {**raw, "tailscale": {"enabled": True, "name": "house"}}):
        assert codes(service.ask("change", settings=other)) == {"password-first"}
    assert "ok" in service.ask("change", settings={**on, "domain": "other.example.com"})
    service.wait()


def test_how_far_tailscale_is_on_both_routers(service, raw, monkeypatch):
    def state(site, root, run):
        return {"step": "sign-in", "link": root.name} if site.tailscale.enabled else {"step": "off"}

    monkeypatch.setattr(control.tailscale, "state", state)
    assert service.ask("tailscale") == {"ok": {}}
    service.changes.propose({**raw, "tailscale": {"enabled": True}}, "someone")
    links = {r.name: {"step": "sign-in", "link": r.root.name} for r in (service.pair.a, service.pair.b)}
    assert service.ask("tailscale") == {"ok": links} and len({v["link"] for v in links.values()}) == 2
    service.pair.b.up = False
    assert service.ask("tailscale")["ok"] == {**links, "b": {"step": "silent"}}
    assert codes(service.ask("tailscale", "viewer")) == {"not-allowed"}  # the link decides whose account it is


@pytest.mark.parametrize("way", ["back", "restore"])
def test_older_settings_that_change_ssh_need_the_password(service, raw, way):
    """They keep today's keys, but SSH can go on or off with the networks in them."""
    assert "ok" in service.ask("change", settings={**raw, "ssh": {}}, password=PASSWORD)
    service.wait()
    service.ask("confirm")
    service.pair.beat()
    seen = []
    service.changes.keep_ssh = lambda older: seen.append(1) or older  # so that something about SSH differs
    given = {"number": 1} if way == "back" else {"text": settings.write(raw)}
    assert codes(service.ask(way, **given)) == {"password-first"} and seen
    assert "ok" in service.ask(way, password=PASSWORD, **given)
    service.wait()


def test_another_vlan_under_the_same_name_is_another_network(raw):
    was = settings.write(settings.trim(raw))
    names = [n for n in raw["networks"] if n != "home"][:2]
    raw["networks"][names[0]]["ssh"] = True
    now = copy.deepcopy(raw)
    now["networks"] |= {
        names[0]: raw["networks"][names[1]] | {"ssh": True},
        names[1]: {**raw["networks"][names[0]], "ssh": False},
    }
    before, after = (settings.write(settings.trim(r)) for r in (raw, now))
    assert change.ssh_access(after) != change.ssh_access(before, after)
    assert change.ssh_access(before) != change.ssh_access(was, before)
    without = {**raw, "networks": {k: {**n, "ssh": False} for k, n in raw["networks"].items()}}
    said, unsaid = (
        {k: v for k, v in without.items() if k != "ssh"} | more
        for more in ({"ssh": {"enabled": False, "keys": []}}, {})
    )
    assert change.ssh_access(settings.write(said)) == change.ssh_access(settings.write(unsaid))
    # the same, only with everything written out or under another name
    renamed = {**raw, "networks": {f"{k}-x": v for k, v in raw["networks"].items()}}
    for same in (settings.write({**raw, "ssh": {**raw["ssh"], "enabled": True}}), settings.write(renamed)):
        assert change.ssh_access(same) == change.ssh_access(before, same)


def test_removing_a_network_needs_no_password(service, raw):
    raw["networks"]["lab"] = {"vlan": 77, "third_octet": 77, "ssh": True}
    assert "ok" in service.ask("change", settings=raw, password=PASSWORD)
    assert service.wait()["refused"] == []
    service.ask("confirm")
    service.pair.beat()
    del raw["networks"]["lab"]
    assert "ok" in service.ask("change", settings=raw)


def test_a_signed_in_browser_alone_makes_no_account(service):
    """It would come with a password, and that one would be enough for everything else."""
    before = service.control.accounts.all()
    for action, given in (("add-person", {"name": "sam", "role": "admin"}), ("new-password", {"name": "viewer"})):
        assert codes(service.ask(action, password=None, **given)) == {"password-first"}
        assert codes(service.ask(action, password=WRONG, **given)) == {"not-your-password"}
    # what cannot work is said before anybody enters a password
    assert codes(service.ask("add-person", password=None, name="viewer", role="admin")) == {"repeated-name"}
    assert service.control.accounts.all() == before


def test_undo_back_restore_and_cancel(service, raw):
    service.ask("change", settings=with_forward(raw))
    service.wait()
    service.ask("confirm")
    service.pair.beat()
    for action, given in (
        ("undo", {"number": 2}),
        ("back", {"number": 1}),
        ("restore", {"text": backup(service, raw)}),
    ):
        assert service.ask(action, **given).get("ok") == 3, action
        assert service.wait()["refused"] == []
        assert settings.check(service.pair.a.raw) == settings.check(raw)
        service.ask("cancel")
        service.wait()
        assert service.pair.a.raw == with_forward(raw)


def backup(service, raw):
    text = service.ask("backup")["ok"]
    assert control.settings.read(text) == with_forward(raw)
    return control.settings.write(raw)


# ---- email login


def test_a_new_provider_needs_its_own_login(service, raw):
    raw["email"]["provider"] = "smtp.example.net:465"
    assert codes(service.ask("change", settings=raw)) == {"other-login"}
    login = {"user": "me@example.net", "password": "pass word:with#signs"}
    assert "ok" in service.ask("change", settings=raw, email_login=login)
    service.wait()
    for r in (service.pair.a, service.pair.b):
        assert (r.root / "etc/routemox" / EMAIL_LOGIN).read_text().count("\n") == 1


def test_the_login_for_email_is_taken_only_over_https(service, raw):
    raw["email"]["provider"] = "smtp.example.net:465"
    login = {"user": "me", "password": "word"}
    assert codes(service.ask("change", settings=raw, email_login=login, https=False)) == {"https-for-login"}


def test_going_back_to_another_provider_needs_its_login(service, raw):
    before = control.settings.write(raw)
    raw["email"]["provider"] = "smtp.example.net:465"
    service.ask("change", settings=raw, email_login={"user": "me", "password": "word"})
    service.wait()
    service.ask("confirm")
    service.pair.beat()
    for action, given in (("undo", {"number": 2}), ("back", {"number": 1}), ("restore", {"text": before})):
        assert codes(service.ask(action, **given)) == {"other-login"}, action
    raw["email"] = {"enabled": False}
    assert "ok" in service.ask("change", settings=raw)


def test_alerts_need_a_login_too(service, raw):
    raw["email"] = {"provider": "smtp.example.net:465", "alerts": {"enabled": True, "to": ["me@example.net"]}}
    assert codes(service.ask("change", settings=raw)) == {"other-login"}
    assert "ok" in service.ask("change", settings=raw, email_login={"user": "me", "password": "word"})


def test_alerts_without_any_login_are_refused(service, raw):
    for r in (service.pair.a, service.pair.b):
        (r.root / "etc/routemox" / EMAIL_LOGIN).unlink()
    raw["email"] = {"provider": "smtp.example.com:587", "alerts": {"enabled": True, "to": ["me@example.net"]}}
    assert codes(service.ask("change", settings=raw)) == {"missing-file"}


def test_the_page_hears_which_router_cannot_send(service):
    now = service.pair.clock()
    for name, problem in (("status", None), ("partner", "login-refused")):
        path = service.changes.running / f"{name}.json"
        path.write_text(json.dumps({**json.loads(path.read_text()), "alerts": problem, "at": now}))
    assert {n: r["alerts"] for n, r in service.ask("state")["ok"]["routers"].items()} == {
        "a": None,
        "b": "login-refused",
    }


def test_a_test_message(service, raw, monkeypatch):
    assert codes(service.ask("test-alert")) == {"no-alerts"}
    raw["email"]["alerts"] = {"enabled": True, "to": ["me@example.com"]}
    monkeypatch.setattr(service.changes, "site", lambda: control.settings.check(raw))
    sent = []
    monkeypatch.setattr(
        control.alerts, "test", lambda site, router, folder: sent.append((site.alerts.to, router)) or []
    )
    assert service.ask("test-alert")["ok"] == {"to": ["me@example.com"], "missing": []}
    assert sent == [(("me@example.com",), "a")]

    def fails(*_):
        assert codes(service.ask("test-alert")) == {"test-running"}  # one at a time
        raise control.alerts.Trouble("login-refused", "535 no")

    monkeypatch.setattr(control.alerts, "test", fails)
    assert set(service.ask("test-alert")["ok"]) == {"refused"}
    assert "535 no" in service.ask("test-alert")["ok"]["refused"]  # the provider's own words
    monkeypatch.setattr(control.alerts, "test", lambda *_: ["me@example.com"])  # the one before has ended
    assert service.ask("test-alert")["ok"] == {"to": [], "missing": ["me@example.com"]}


@pytest.mark.parametrize(
    ("user", "password"),
    [("a", ""), ("", "b"), ("a", "b\n[evil]:1 c:d"), ("a b", "c"), ("a:b", "c"), ("ä", "c"), ("a", "ß")],
)
def test_a_login_cannot_add_lines(service, raw, user, password):
    assert codes(service.ask("change", settings=raw, email_login={"user": user, "password": password})) == {"bad-login"}


# ---- certificates


def openssl(folder, *command):
    subprocess.run(("openssl", *command), cwd=folder, check=True, capture_output=True)  # noqa: S603, S607


@pytest.fixture(scope="module")
def pem(tmp_path_factory):
    folder = tmp_path_factory.mktemp("tls")
    key = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes")
    ca = ("-addext", "basicConstraints=critical,CA:TRUE")
    openssl(folder, "req", "-x509", *key, "-days", "30", "-subj", "/CN=ca", *ca, "-keyout", "ca.key", "-out", "ca.crt")
    openssl(folder, "req", *key, "-subj", "/CN=router", "-keyout", "own.key", "-out", "own.csr")
    (folder / "names").write_text("subjectAltName=DNS:router.example,IP:10.10.10.1\n")
    signed = ("-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "20", "-extfile", "names")
    openssl(folder, "x509", "-req", "-in", "own.csr", *signed, "-out", "own.crt")
    for name, password in (("locked", "secret"), ("blank", "")):
        locked = ("-aes256", "-passout", f"pass:{password}", "-out", f"{name}.key")
        openssl(folder, "pkcs8", "-topk8", "-v2", "aes256", "-in", "own.key", *locked[1:])
    for name, kind in (("short", "rsa:1024"), ("long", "rsa:2048")):
        made = ("-keyout", f"{name}.key", "-out", f"{name}.crt")
        openssl(folder, "req", "-x509", "-newkey", kind, "-nodes", "-days", "30", "-subj", "/CN=x", *made)
    return {p.name: p.read_text() for p in folder.iterdir()}


def test_a_good_certificate_is_described(pem):
    found = certificate.check(pem["own.crt"] + pem["ca.crt"], pem["own.key"], time.time())
    assert set(found["names"]) == {"router.example", "10.10.10.1"}
    assert 19 * 86400 < found["until"] - time.time() <= 20 * 86400


def test_an_rsa_certificate_of_the_usual_size_is_fine(pem):
    assert certificate.check(pem["long.crt"], pem["long.key"], time.time())


@pytest.mark.parametrize(
    ("chain", "key", "days", "code"),
    [
        (["own.crt"], "ca.key", 0, "key-does-not-fit"),
        (["ca.crt", "own.crt"], "ca.key", 0, "wrong-order"),
        (["own.crt"], "own.key", 21, "expired"),
        (["own.crt"], "own.key", -2, "not-valid-yet"),
        (["own.key"], "own.key", 0, "not-a-certificate"),
        (["own.crt"], "own.crt", 0, "not-a-key"),
        (["own.crt"], "locked.key", 0, "not-a-key"),
        (["own.crt"], "blank.key", 0, "not-a-key"),
        (["short.crt"], "short.key", 0, "too-weak"),
    ],
)
def test_a_bad_certificate_is_refused(pem, chain, key, days, code):
    with pytest.raises(certificate.BadCertificate) as error:
        certificate.check("".join(pem[c] for c in chain), pem[key], time.time() + days * 86400)
    assert error.value.code == code


def test_a_certificate_is_taken_only_over_https(service, raw, pem):
    service.pair.clock.now = time.time()
    service.pair.beat()
    service.tokens["admin"] = service.ask("sign-in", name="admin", password=PASSWORD)["token"]
    raw["web_page"] = {"https": {"certificate": "custom"}}
    given = {"settings": raw, "certificate": pem["own.crt"], "key": pem["own.key"]}
    assert codes(service.ask("change", https=False, **given)) == {"https-only"}
    assert "ok" in service.ask("change", **given)
    service.wait()
    assert (service.pair.b.root / "etc/routemox/tls/custom.key").read_text() == pem["own.key"]
    assert set(service.ask("settings")["ok"]["certificate"]["names"]) == {"router.example", "10.10.10.1"}
    assert pem["own.key"].splitlines()[1] not in json.dumps([service.ask(a) for a in ("settings", "backup", "state")])


def test_every_refusal_has_words(service):
    for code in ("not-a-certificate", "expired", "bad-login", "sign-in", "failed", "too-large"):
        assert control.WORDS[code]


# ---- devices


def test_a_silent_dhcp_server_is_not_an_empty_list(service, monkeypatch):
    def silent(command):
        raise ConnectionRefusedError

    for kea in (silent, lambda command: {"result": 1, "text": "x"}):
        monkeypatch.setattr(control.health, "kea", kea)
        assert codes(service.ask("devices")) == {"dhcp-silent"}
    monkeypatch.setattr(control.health, "kea", lambda command: {"result": 3, "arguments": {"leases": []}})
    assert "ok" in service.ask("devices")


def test_each_device_has_the_dns_name_it_really_has(service, monkeypatch):
    lease = {"cltt": int(service.pair.clock()), "valid-lft": 3600, "subnet-id": 4095, "state": 0}
    leases = [
        {**lease, "hw-address": f"02:00:00:00:99:0{i}", "ip-address": f"10.10.10.12{i}", "hostname": name}
        for i, name in enumerate(("TV.", "routemox", "", "server"))
    ]
    monkeypatch.setattr(control.health, "kea", lambda command: {"result": 0, "arguments": {"leases": leases}})
    found = {d["mac"][-2:]: d["dns"] for d in service.ask("devices")["ok"]}
    assert [found[f"0{i}"] for i in range(4)] == ["tv.home.arpa", None, None, None]
    assert found["50"] == "server.home.arpa"  # reserved


@pytest.mark.parametrize(
    ("address", "gateway"),
    [
        ("10.10.21.7", "10.10.20.1"),
        ("10.10.10.9", "10.10.10.1"),
        ("10.10.30.9", "10.10.10.1"),
        ("fd00::9", "10.10.10.1"),
    ],
)
def test_the_link_to_the_active_router_works_from_this_network(raw, address, gateway):
    raw["networks"]["devices"]["web_page"] = True
    assert control.gateway(control.settings.check(raw), control.place(address)) == gateway


BOTH = [("linux", "ff:0a"), ("windows", "ff:0b")]


def test_leases_and_reservations_are_one_list(site):
    now = 1000
    lease = {"hw-address": "02:00:00:00:00:51", "ip-address": "10.10.10.77", "hostname": "p.home.arpa", "cltt": 900}
    lease |= {"valid-lft": 3600, "subnet-id": 4095, "state": 0}
    other = {**lease, "hw-address": "02:00:00:00:00:99", "ip-address": "10.10.30.20", "subnet-id": 300}
    old = {**other, "hw-address": "02:00:00:00:00:98", "cltt": -9000}
    declined = {**other, "hw-address": "02:00:00:00:00:97", "state": 1}
    found = {d["mac"][-2:]: d for d in control.devices(site, [lease, other, old, declined], now)}
    assert set(found) == {"50", "51", "52", "99"}
    assert (found["51"]["address"], found["51"]["reserved"], found["51"]["network"]) == (
        "10.10.10.77",
        "printer",
        "home",
    )
    assert (found["99"]["reserved"], found["99"]["network"]) == (None, "guest")
    assert found["50"]["seen"] is None


def test_a_reservation_is_found_by_mac_address_or_client_id(raw):
    raw["exceptions"], raw["port_forwards"], raw["port_mapping"] = [], [], {}
    raw["reservations"] = [
        {"name": "by-id", "client_id": "ff:01", "network": "home", "note": "Kim"},
        {"name": "by-mac", "mac": "02:00:00:00:00:98", "address": "10.10.10.98"},
        {"name": "elsewhere", "mac": "02:00:00:00:00:97", "network": "guest"},
        {"name": "away", "client_id": "ff:09", "network": "guest"},
    ]
    site = control.settings.check(raw)
    one = {"hostname": "x", "valid-lft": 3600, "state": 0, "subnet-id": 4095, "cltt": 900}
    leases = [
        {**one, "hw-address": f"02:00:00:00:00:{mac}", "client-id": sent, "ip-address": f"10.10.10.{n}"}
        for n, (mac, sent) in enumerate([("99", "FF:01"), ("98", "ff:01"), ("97", "ff:01"), ("96", "ff:02")], 90)
    ]
    found = control.devices(site, leases, 1000)
    assert {d["reserved"] for d in found if not d["seen"]} == {"elsewhere", "away"}
    assert {d["mac"]: (d["reserved"], d["note"]) for d in found if d["seen"]} == {
        "02:00:00:00:00:99": ("by-id", "Kim"),
        "02:00:00:00:00:98": ("by-mac", ""),  # as in the DHCP server, the MAC address first
        "02:00:00:00:00:97": ("by-id", "Kim"),  # and only what counts in this network
        "02:00:00:00:00:96": (None, ""),
    }
    [away] = [d for d in found if d["reserved"] == "away"]
    assert (away["address"], away["client_id"], away["network"], away["seen"]) == (None, "ff:09", "guest", None)


def test_two_systems_with_one_mac_address_are_told_apart_by_client_id(raw):
    raw["reservations"] += [{"name": name, "client_id": sent, "network": "home"} for name, sent in BOTH]
    site = control.settings.check(raw)
    one = {"hw-address": "02:00:00:00:00:99", "hostname": "x", "valid-lft": 3600, "state": 0, "subnet-id": 4095}
    leases = [
        {**one, "client-id": sent, "ip-address": f"10.10.10.{n}", "cltt": n} for n, (_, sent) in enumerate(BOTH, 90)
    ]
    names = [d["reserved"] for d in control.devices(site, leases, 1000) if d["seen"]]
    assert sorted(names) == ["linux", "windows"]
    # one that is a guest too keeps its place at home, and there its name
    guest = {**leases[1], "subnet-id": 300, "ip-address": "10.10.30.9", "cltt": 95}
    seen = {(d["network"], d["reserved"]) for d in control.devices(site, [leases[1], guest], 1000) if d["seen"]}
    assert seen == {("home", "windows"), ("guest", None)}
    both = {**leases[1], "hw-address": "02:00:00:00:00:50", "cltt": 96}  # that fits by its MAC address too
    other = {**both, "client-id": "ff:0c", "ip-address": "10.10.10.50"}
    assert [d["reserved"] for d in control.devices(site, [both, other], 1000) if d["seen"]] == ["server"]
    # client IDs that nobody reserved do not count
    others = [{**lease, "client-id": f"01:0{n}"} for n, lease in enumerate(leases)]
    assert [d["address"] for d in control.devices(site, others, 1000) if d["seen"]] == ["10.10.10.91"]


def test_a_copied_client_id_gets_no_reserved_name_in_another_network(raw):
    raw["reservations"].append({"name": "phone", "client_id": "ff:01", "network": "home"})
    site = control.settings.check(raw)
    lease = {"hw-address": "02:00:00:00:00:99", "client-id": "ff:01", "hostname": "x", "ip-address": "10.10.30.9"}
    lease |= {"valid-lft": 3600, "state": 0, "subnet-id": 300, "cltt": 900}
    assert [d["reserved"] for d in control.devices(site, [lease], 1000) if d["seen"]] == [None]
    lease |= {"hw-address": "02:00:00:00:00:50"}  # but its own MAC address says who it is, also as a guest
    assert [d["reserved"] for d in control.devices(site, [lease], 1000) if d["seen"]] == ["server"]


def test_a_reserved_name_is_shown_only_while_dns_has_it(service, raw, monkeypatch):
    raw["reservations"] += [
        {"name": "phone", "mac": "02:00:00:00:99:01", "network": "home"},
        {"name": "away", "mac": "02:00:00:00:99:02", "network": "home"},
    ]
    monkeypatch.setattr(service.changes, "site", lambda: control.settings.check(raw))
    lease = {"cltt": int(service.pair.clock()), "valid-lft": 3600, "subnet-id": 4095, "state": 0, "hostname": "x"}
    lease |= {"hw-address": "02:00:00:00:99:01", "ip-address": "10.10.10.121"}
    monkeypatch.setattr(control.health, "kea", lambda command: {"result": 0, "arguments": {"leases": [lease]}})
    found = {d["reserved"]: d["dns"] for d in service.ask("devices")["ok"]}
    assert (found["phone"], found["away"], found["server"]) == ("phone.home.arpa", None, "server.home.arpa")


def test_a_device_in_two_networks_is_shown_where_it_was_last(site):
    lease = {"hw-address": "02:00:00:00:00:99", "hostname": "p", "valid-lft": 3600, "state": 0}
    home = {**lease, "ip-address": "10.10.10.77", "subnet-id": 4095, "cltt": 900}
    guest = {**lease, "ip-address": "10.10.30.77", "subnet-id": 300, "cltt": 500}
    for both in ([home, guest], [guest, home]):
        [found] = [d for d in control.devices(site, both, 1000) if d["mac"].endswith("99")]
        assert found["network"] == "home"


# ---- the web program


@pytest.fixture
def page():
    asked = []

    def ask(request):
        if request["action"] == "facts":
            return control.Control.answer(None, request)
        asked.append(request)
        return {"ok": 1, "token": "T"}

    app = web.make(ask)
    return lambda *given, **headers: call(app, *given, **headers)[:2], asked


def call(app, method, path, body=b"", **headers):
    state = {}
    environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "CONTENT_LENGTH": str(len(body)), "SCRIPT_NAME": ""}
    environ |= {"CONTENT_TYPE": "application/json", "wsgi.input": io.BytesIO(body), "SERVER_NAME": "x"}
    environ |= {"SERVER_PORT": "80", "wsgi.url_scheme": "http", "wsgi.errors": None, "QUERY_STRING": ""}
    environ |= {"REMOTE_ADDR": "10.10.10.9", **headers}
    parts = app(environ, lambda status, given, *_: state.update(status=int(status[:3]), headers=given))
    return state["status"], state["headers"], b"".join(parts)


OURS = {"HTTP_X_ROUTEMOX": "1"}


def listening(path):
    """A socket as systemd opens it."""
    s = socket.socket(socket.AF_UNIX)
    s.bind(path)
    s.listen(32)
    return s


def test_another_site_cannot_use_a_signed_in_browser(page):
    go, asked = page
    assert go("POST", "/api/confirm", b"{}")[0] == 403
    assert go("GET", "/api/confirm", **OURS)[0] in (404, 405)
    assert asked == []


@pytest.fixture
def server():
    """The page behind the real server, set up as on a router, on a socket of its own. Returns what it asks."""
    path, asked = f"/tmp/routemox-web-{time.monotonic_ns()}.sock", []  # noqa: S108

    def ask(request):
        asked.append(request)
        return {"ok": 1, "token": "T"}

    quiet = ondemand.Quiet(seconds=0.05)
    quiet.over = lambda: stop.is_set()
    stop = threading.Event()
    thread = threading.Thread(target=web.serve, args=(web.make(ask), listening(path), quiet), daemon=True)
    thread.start()

    def go(action, body=b"{}", **headers):
        lines = [f"POST /api/{action} HTTP/1.0", "X-Routemox: 1", "Content-Type: application/json"]
        lines += [f"Content-Length: {len(body)}", *(f"{k.replace('_', '-')}: {v}" for k, v in headers.items())]
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(path)
            s.sendall("\r\n".join(lines).encode() + b"\r\n\r\n" + body)
            answer = b""
            while part := s.recv(65536):
                answer += part
        head = answer.split(b"\r\n\r\n")[0].decode().split("\r\n")
        return int(head[0].split()[1]), [h.partition(": ")[2] for h in head if h.lower().startswith("set-cookie:")]

    yield go, asked
    stop.set()
    thread.join()
    Path(path).unlink()


@pytest.mark.parametrize("proto", ["http", "https"])
def test_the_real_server_knows_how_the_browser_came(server, proto):
    """What nginx says about the connection arrives: the server drops it unless it is told to trust it."""
    go, asked = server
    status, cookies = go("state", X_Forwarded_Proto=proto, X_Forwarded_For="10.10.10.9")
    assert status == 200
    assert (asked[0]["https"], asked[0]["address"]) == (proto == "https", "10.10.10.9")
    assert cookies[0].startswith(web.cookie(True) + "=") == (proto == "https")


def test_signing_out_forgets_the_cookie_whatever_happens(tmp_path):
    def broken(request):
        raise ConnectionRefusedError

    cases = [(broken, False)]
    for answer, everywhere in (
        ({"refused": [{"code": "busy"}]}, False),
        ({"refused": [{"code": "sign-in"}]}, True),  # the session was over already
        ({"ok": False}, False),
        ({"ok": True}, True),
    ):
        cases.append((lambda request, answer=answer: dict(answer), everywhere))
    for ask, everywhere in cases:
        status, headers, body = call(web.make(ask), "POST", "/api/sign-out", b"{}", **OURS)
        assert (status, json.loads(body)["ok"]["everywhere"]) == (200, everywhere)
        assert any(k == "Set-Cookie" and "routemox=" in v for k, v in headers)


def test_the_cookie_is_kept_from_scripts_and_other_sites(page):
    go, _ = page
    for proto in ("http", "https"):
        _, headers = go("POST", "/api/sign-in", b"{}", HTTP_X_FORWARDED_PROTO=proto, **OURS)
        cookie = next(v for k, v in headers if k == "Set-Cookie").lower()
        assert {"httponly", "samesite=strict", "path=/"} <= {p.strip() for p in cookie.split(";")}
        assert ("secure" in cookie) == cookie.startswith("__host-") == (proto == "https")


def test_the_token_is_not_given_to_scripts(page):
    go, asked = page
    go("POST", "/api/state", b"{}", HTTP_COOKIE="routemox=abc", **OURS)
    assert asked[0]["token"] == "abc"  # noqa: S105
    assert asked[0]["https"] is False


@pytest.mark.parametrize("path", ["/static/../__init__.py", "/static/..%2f__init__.py", "/static/nothing.js"])
def test_only_our_files_are_served(page, path):
    assert page[0]("GET", path)[0] in (403, 404)


def test_an_update_reaches_a_browser_that_was_here_before(page):
    """Every file on a router has the same date, whatever version it is of."""
    status, headers = page[0]("GET", "/static/app.js")
    seen = {k.lower(): v for k, v in headers}
    again = {"HTTP_IF_MODIFIED_SINCE": "Fri, 01 Jan 2100 00:00:00 GMT", "HTTP_IF_NONE_MATCH": seen.get("etag", '"x"')}
    assert (status, page[0]("GET", "/static/app.js", **again)[0]) == (200, 200)


class Facts(HTMLParser):
    """What the browser finds in the element that facts.js reads."""

    text, inside = "", False

    def handle_starttag(self, tag, attrs):
        self.inside = dict(attrs).get("id") == "facts"

    def handle_endtag(self, tag):
        self.inside = False

    def handle_data(self, data):
        self.text += data if self.inside else ""


def test_the_page_gets_what_it_must_know_about_the_program(monkeypatch):
    monkeypatch.setitem(control.FACTS, "line_types", ["</script><b>&amp;"])  # nothing may end the element early
    _, _, body = call(web.make(lambda request: control.Control.answer(None, request)), "GET", "/")
    found = Facts()
    found.feed(body.decode())
    assert json.loads(found.text) == json.loads(json.dumps(control.FACTS))


def test_times_on_the_page_are_whole_numbers_of_their_unit():
    found = {
        "confirm_minutes": (change.CONFIRM_SECONDS, 60),
        "session_days": (accounts.LONGEST_SECONDS, 86400),
    }
    assert {k: control.FACTS[k] * unit for k, (_, unit) in found.items()} == {k: s for k, (s, _) in found.items()}


def test_every_page_has_the_safety_headers(page):
    status, headers = page[0]("GET", "/devices")
    assert status == 200
    assert {"Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy"} <= {k.title() for k, _ in headers}


class Clock:
    now = 0

    def __call__(self):
        return self.now


@pytest.fixture
def opened():
    """A socket that is open already, and its path. A path may have about 100 characters."""
    path = f"/tmp/routemox-test-{time.monotonic_ns()}.sock"  # noqa: S108
    s = listening(path)
    yield s, path
    s.close()
    Path(path).unlink()


def test_the_control_program_ends_when_nobody_uses_the_page(service, opened):
    """But never while something goes on, and a request at the last moment is still in the socket for the next start."""
    clock, held = Clock(), threading.Event()
    server = control.Server(service.control, opened[0], ondemand.Quiet(clock=clock))
    running = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
    running.start()
    assert "ok" in web.ask({"action": "facts"}, opened[1])
    clock.now += ondemand.IDLE_SECONDS - 1
    running.join(0.1)
    assert running.is_alive()
    service.control.job = {"running": True}
    running.join(0.1)
    clock.now += 5 * ondemand.IDLE_SECONDS
    running.join(0.1)
    assert running.is_alive()  # a change is being tried
    service.control.job = {"running": False}
    real, service.control.answer = service.control.answer, lambda request: held.wait(5) and real(request)
    asking = threading.Thread(target=web.ask, args=({"action": "facts"}, opened[1]))
    asking.start()
    time.sleep(0.1)
    clock.now += 5 * ondemand.IDLE_SECONDS
    running.join(0.1)
    assert running.is_alive()  # it still has to answer
    held.set()
    asking.join()
    running.join(0.1)
    clock.now += ondemand.IDLE_SECONDS
    running.join(2)
    assert not running.is_alive()
    with socket.socket(socket.AF_UNIX) as late:
        late.connect(opened[1])
        opened[0].settimeout(1)
        opened[0].accept()[0].close()


def test_the_web_program_ends_when_nobody_uses_the_page(opened):
    clock = Clock()
    quiet = ondemand.Quiet(seconds=0.05, clock=clock)
    running = threading.Thread(target=web.serve, args=(web.make(lambda _: {"ok": {}}), opened[0], quiet), daemon=True)
    running.start()
    running.join(0.2)
    assert running.is_alive()
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(opened[1])
        time.sleep(0.1)
        clock.now += 1
        running.join(0.2)
        assert running.is_alive()  # someone is connected
        s.sendall(b"GET /static/icon.svg HTTP/1.0\r\n\r\n")
        assert s.recv(100).split(b" ")[1] == b"200"
    for _ in range(40):  # it may not have noticed yet that nobody is connected
        clock.now += 1
        running.join(0.05)
    assert not running.is_alive()


@pytest.mark.parametrize(("pid", "count"), [(None, "1"), ("1", "1"), ("mine", None), ("mine", "2")])
def test_without_a_socket_from_systemd_the_programs_do_not_start(monkeypatch, pid, count):
    for name, value in (("LISTEN_PID", str(os.getpid()) if pid == "mine" else pid), ("LISTEN_FDS", count)):
        monkeypatch.delenv(name, raising=False)
        if value:
            monkeypatch.setenv(name, value)
    with pytest.raises(SystemExit):
        ondemand.given_socket()


def test_the_socket_of_systemd_is_used(opened):
    """In a process of its own, because the number of the socket is fixed."""
    code = """import os, sys
os.dup2(int(sys.argv[1]), 3)
os.environ |= {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "1"}
from routemox import ondemand
s = ondemand.given_socket()
print(s.getsockname(), os.get_inheritable(3))"""
    number = opened[0].fileno()
    command = (sys.executable, "-B", "-c", code, str(number))
    said = subprocess.check_output(command, pass_fds=[number], text=True, env={**os.environ, "PYTHONPATH": "."})  # noqa: S603
    assert said.split() == [opened[1], "False"]


def test_the_web_program_does_not_load_the_rest_of_routemox():
    """Every module it does load takes memory."""
    code = "import sys; from routemox import web; print(*(m for m in sys.modules if m.startswith('routemox')))"
    said = subprocess.check_output((sys.executable, "-B", "-c", code), text=True, env={**os.environ, "PYTHONPATH": "."})  # noqa: S603
    assert set(said.split()) == {"routemox", "routemox.ondemand", "routemox.web"}


def test_the_page_answers_only_if_both_programs_do(opened, monkeypatch):
    monkeypatch.setattr(ondemand, "WEB_SOCKET", "/tmp/there-is-no-such-socket")  # noqa: S108
    assert not ondemand.page_answers()
    monkeypatch.setattr(ondemand, "WEB_SOCKET", opened[1])

    def nobody(_):
        raise OSError

    for ask, good in ((nobody, False), (lambda request: control.Control.answer(None, request), True)):
        clock = Clock()
        quiet = ondemand.Quiet(seconds=0.05, clock=clock)
        running = threading.Thread(target=web.serve, args=(web.make(ask), opened[0].dup(), quiet), daemon=True)
        running.start()
        assert ondemand.page_answers() == good
        for _ in range(40):
            clock.now += 1
            running.join(0.05)
        assert not running.is_alive()


def test_the_example_starts(tmp_path, monkeypatch):
    routers = example.make(tmp_path)
    assert [e.kind for e in routers["a"].history.entries()] == ["installed", "change", "change"]
    assert routers["a"].digest() == routers["b"].digest()
    monkeypatch.setattr(control.health, "kea", example.kea)
    service = control.Control("a", routers["a"])
    token = service.answer({"action": "sign-in", "given": {"name": "viewer", "password": example.PASSWORD}})["token"]
    for action in ("state", "settings", "devices", "history"):
        assert "ok" in service.answer({"action": action, "token": token, "https": True}), action


def test_the_example_leaves_nothing_behind(tmp_path):
    serve = "lambda *a, **b: print('ready', flush=True) or example.time.sleep(30)"
    code = f"import example; example.BEAT = 0; example.waitress.serve = {serve}; example.main()"
    command = (sys.executable, "-B", "-c", code)
    here = Path(example.__file__).parent
    environment = {**os.environ, "TMPDIR": str(tmp_path), "PYTHONPATH": str(here)}
    with subprocess.Popen(command, env=environment, stdout=subprocess.PIPE, text=True) as running:  # noqa: S603
        while running.stdout.readline().strip() not in ("ready", ""):
            pass
        assert list(tmp_path.iterdir())
        running.terminate()
        running.wait(10)
    assert list(tmp_path.iterdir()) == []


def test_the_socket_passes_requests_on(service, opened):
    path = opened[1]
    server = control.Server(service.control, opened[0])
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        answer = web.ask({"action": "history", "token": service.tokens["viewer"], "https": True}, path)
        assert "ok" in answer
        with socket.socket(socket.AF_UNIX) as s:  # nonsense does not stop it
            s.connect(path)
            s.sendall(b"nonsense\n")
            assert s.recv(10) == b""
        assert "ok" in web.ask({"action": "history", "token": service.tokens["viewer"], "https": True}, path)
        request = {"action": "restore", "token": service.tokens["admin"], "https": True}
        # \ud800 alone is valid in JSON, although it is not a character
        accents = {**request, "given": {"text": "\u00e9\ud800" + "\u00e9" * 400_000}}
        assert "problems" in web.ask(accents, path)
        assert codes(web.ask({**request, "given": {"text": "x" * 3 * control.LONGEST}}, path)) == {"too-large"}
    finally:
        server.shutdown()
        server.server_close()


def test_hand_over_needs_two_routers(service, monkeypatch):
    monkeypatch.setattr(control.live, "hand_over", lambda *_, **__: ("REFUSED", [control.Refusal("silent")]))
    assert "ok" in service.ask("hand-over")
    assert [r["code"] for r in service.wait()["refused"]] == ["silent"]


def test_refused_is_an_exception_with_codes():
    with pytest.raises(Refused):
        control.refuse("busy")


def test_the_timeline_has_the_changes_of_the_settings_too(service):
    entries = service.ask("history", "viewer")["ok"]
    found = service.ask("timeline", "viewer")["ok"]["events"]
    assert [e["number"] for e in found if e["kind"] == "settings"] == [e["number"] for e in entries]
    assert all("settings" not in e for e in found)


def test_the_page_learns_each_routers_version(service):
    for name, version in (("status", "13.2"), ("partner", "13.1")):
        file = service.changes.running / f"{name}.json"
        file.write_text(json.dumps({**json.loads(file.read_text()), "program": version}))
    found = service.ask("state", "viewer")["ok"]["routers"]
    assert {n: r["program"] for n, r in found.items()} == {
        "a": "13.2",
        "b": "13.1",
    }


def test_the_page_learns_each_routers_container(service):
    for name, number in (("status", 102), ("partner", None)):
        file = service.changes.running / f"{name}.json"
        file.write_text(json.dumps({**json.loads(file.read_text()), "container": number}))
    found = service.ask("state", "viewer")["ok"]["routers"]
    assert {n: r["container"] for n, r in found.items()} == {"a": 102, "b": None}


def test_the_page_learns_which_services_are_outdated(service):
    file = service.changes.running / "status.json"
    file.write_text(json.dumps({**json.loads(file.read_text()), "stale": ["unbound"]}))
    found = service.ask("state", "viewer")["ok"]["routers"]
    assert [found[n]["stale"] for n in "ab"] == [["unbound"], None]


def test_a_router_without_another_one_can_be_restarted(service, raw, monkeypatch):
    done, works = [], [True]
    monkeypatch.setattr(control.live, "restart", lambda: done.append(1) or works[0])
    monkeypatch.setattr(control, "ANSWER_SECONDS", 0)
    monkeypatch.setattr(control, "GONE_SECONDS", 0)
    monkeypatch.setattr(control.stale, "settled", lambda now: True)
    assert codes(service.ask("restart")) == {"in-a-pair"}
    assert codes(service.ask("restart", "viewer")) == {"not-allowed"}
    partner = service.changes.running / "partner.json"
    partner.write_text(json.dumps({**json.loads(partner.read_text()), "at": 0}))  # gone for good
    assert codes(service.ask("restart")) == {"restarted"}  # nothing needs it, or another click did it already
    status = service.changes.running / "status.json"
    status.write_text(json.dumps({**json.loads(status.read_text()), "stale": ["unbound"]}))
    for holder, name, value, code in (
        (service.changes, "pending", lambda: {"id": "x"}, "unconfirmed"),
        (service.changes, "changing", lambda: True, "busy"),
        (control.stale, "settled", lambda now: False, "updating"),
    ):
        with monkeypatch.context() as now:
            now.setattr(holder, name, value)
            assert codes(service.ask("restart")) == {code}
    service.control.job = {"running": True}
    assert codes(service.ask("restart")) == {"busy"}
    service.control.job = {}
    assert done == []
    assert "ok" in service.ask("restart")
    end = time.monotonic() + 5
    while service.control.job["running"] and time.monotonic() < end:
        time.sleep(0.01)
    assert done == [1]
    assert [r["code"] for r in service.control.job["refused"]] == ["failed"]  # it is still here
    partner.unlink()
    (service.changes.folder / "site.yaml").write_text(settings.write({**raw, "routers": 1}))
    assert "ok" in service.ask("restart")


def test_a_handover_that_is_asked_for_twice_happens_once(service, monkeypatch):
    """The page asks the gateway's address, so the second request reaches the router that has just taken over."""
    active, controls = ["a"], {"a": service.control, "b": service.b}

    def hand_over(router, site, anyway, by, force=False):
        assert router == active[0]
        active[0] = "b" if router == "a" else "a"
        return "MOVED", []

    def ask(to):
        control = controls[active[0]]
        answer = service.ask("hand-over", at=control, to=to)
        end = time.monotonic() + 5
        while control.job.get("running") and time.monotonic() < end:
            time.sleep(0.01)
        return answer

    monkeypatch.setattr(control.live, "hand_over", hand_over)
    assert "ok" in ask("b")
    assert codes(ask("b")) == {"moved-meanwhile"}
    assert active == ["b"]
    assert "ok" in ask("a")
    assert active == ["a"]


def test_keeping_a_change_twice_gives_the_same_answer(service, raw):
    version = service.ask("settings")["ok"]["version"]
    assert "ok" in service.ask("change", settings=with_forward(raw), version=version)
    service.wait()
    waiting = service.changes.pending()["id"]
    first, again = (service.ask("confirm", id=waiting)["ok"]["number"] for _ in range(2))
    assert first == again
    assert codes(service.ask("confirm", id="000009-0123456789ab")) == {"nothing-waiting"}
    assert codes(service.ask("confirm")) == {"nothing-waiting"}
    # the next change is not kept by the answer to an earlier one
    service.pair.beat()
    version = service.ask("settings")["ok"]["version"]
    assert "ok" in service.ask("change", settings=with_forward(raw, "other", 7), version=version)
    assert service.wait()["refused"] == []
    assert codes(service.ask("confirm", id=waiting)) == {"changed-meanwhile"}
    assert service.changes.pending()


def test_the_same_certificate_twice_is_one_change(service, raw, monkeypatch):
    monkeypatch.setattr(control.certificate, "check", lambda *_: None)

    def send(version, certificate):
        answer = service.ask("change", settings=raw, version=version, certificate=certificate, key="k")
        service.wait()
        if "ok" in answer:
            service.ask("confirm")
            service.pair.beat()
        return answer

    def opened():
        return service.ask("settings")["ok"]["version"]

    before = opened()
    assert "ok" in send(before, "one")
    assert codes(send(opened(), "one")) == {"nothing-changed"}
    assert codes(send(before, "two")) == {"changed-meanwhile"}  # that page has not seen the first one
    assert "ok" in send(opened(), "two")


def test_maintenance_is_asked_for_by_name_and_shown_to_everyone(service, monkeypatch):
    asked, answer = [], ["SET", []]
    monkeypatch.setattr(control.live, "maintain", lambda *given: asked.append(given) or tuple(answer))
    assert codes(service.ask("maintenance", "viewer", router="b")) == {"not-allowed"}
    for wrong in ("c", 1, ["b"], True):
        assert codes(service.ask("maintenance", router=wrong)) == {"failed"}
        assert codes(service.ask("maintenance", end=wrong)) == {"failed"}
    for wrong in ({}, {"router": "b", "end": "a"}, {"router": "b", "active": "yes"}):
        assert codes(service.ask("maintenance", **wrong)) == {"failed"}
    assert asked == []
    assert "ok" in service.ask("maintenance", router="b")
    assert service.wait()["refused"] == []
    assert (asked[0][0], *asked[0][2:]) == ("a", "b", False, "admin", None, None)
    answer[:] = ["TAKEN-BACK", []]
    service.ask("maintenance", router="a", anyway=True, active=True)
    assert [r["code"] for r in service.wait()["refused"]] == ["not-ready"]
    assert asked[1][2:] == ("a", True, "admin", None, True)
    service.ask("maintenance", end="b")
    service.wait()
    assert asked[2][2:] == (None, False, "admin", "b", None)

    kept = service.changes.kept
    assert service.ask("state")["ok"]["maintenance"] is None
    control.maintenance.change("b", "kim", "a", kept)
    assert service.ask("state", "viewer")["ok"]["maintenance"]["router"] == "b"
    control.maintenance.change(None, "kim", "a", kept)
    assert service.ask("state")["ok"]["maintenance"] is None


def test_maintenance_waits_its_turn(service, monkeypatch):
    """Two requests at the same moment must not both find that nothing is going on."""
    monkeypatch.setattr(control.live, "maintain", lambda *_: ("SET", []))
    answered = []
    with service.control.turn:
        asking = threading.Thread(target=lambda: answered.append(service.ask("maintenance", router="b")))
        asking.start()
        asking.join(0.3)
        assert answered == []
    asking.join(5)
    assert "ok" in answered[0]
    service.wait()


def test_a_handover_notes_who_asked_for_it(service, monkeypatch):
    asked = []
    monkeypatch.setattr(control.live, "hand_over", lambda *given, **_: asked.append(given) or ("MOVED", []))
    service.ask("hand-over")
    service.wait()
    assert asked[0][3] == "admin"


def test_why_something_failed_is_kept_until_somebody_saw_it(service, monkeypatch):
    """The programs behind the page end when nobody uses it, and this would be forgotten."""

    go_on = threading.Event()

    def fail(*_, **__):
        go_on.wait(5)
        raise OSError("made up")

    monkeypatch.setattr(control.live, "hand_over", fail)
    assert not service.control.working()
    service.ask("hand-over")
    assert service.ask("state")["ok"]["job"]["running"]  # somebody looks, but does not see the end
    go_on.set()
    assert service.wait()["refused"]
    assert service.control.working()
    assert service.ask("state")["ok"]["job"]["refused"]
    assert not service.control.working()


def test_the_programs_do_not_end_while_wrong_passwords_count():
    """They are counted in memory. A change that waits to be confirmed ends by itself, but the page should show it."""
    assert ondemand.IDLE_SECONDS >= 2 * max(accounts.Tries.SECONDS, change.CONFIRM_SECONDS)


@pytest.mark.parametrize(
    "router, words, made", [("a", [], True), ("b", [], False), ("b", ["--anyway"], True)], ids=lambda x: str(x)
)
def test_the_command_line_makes_accounts_on_the_active_router(service, monkeypatch, capsys, router, words, made):
    """The other one may have been off while someone was removed, and its list would become the newest."""
    there = getattr(service.pair, router)
    monkeypatch.setattr(__main__, "SITE", there.root / "etc/routemox/site.yaml")
    monkeypatch.setattr(__main__, "this_router", lambda: router)
    monkeypatch.setattr(__main__.change, "Changes", lambda *_, **__: there.changes)
    assert __main__.main(["account", "sam", *words]) == (0 if made else 1)
    assert ("sam" in control.Control(router, there.changes).accounts.all()) is made
    if not made:
        with pytest.raises(change.Refused) as refused:
            __main__.run(argparse.Namespace(command="account", name="sam", viewer=False, anyway=False))
        assert [r.final for r in refused.value.refusals] == [False]  # so it is said that --anyway is possible


@pytest.mark.parametrize("answers", [True, False])
def test_an_update_notices_a_page_that_does_not_work(service, monkeypatch, capsys, answers):
    """Its programs normally do not run, so the services alone say nothing about it."""
    monkeypatch.setattr(__main__, "SITE", service.pair.a.root / "etc/routemox/site.yaml")
    monkeypatch.setattr(__main__.setup, "not_running", lambda _: [])
    monkeypatch.setattr(__main__.ondemand, "page_answers", lambda: answers)
    assert __main__.main(["services"]) == (0 if answers else 1)
    assert len(capsys.readouterr().out.split()) == (0 if answers else 1)


def test_the_settings_page_gets_what_the_lists_of_attackers_say(service, raw):
    root, tv, other = service.pair.a.root, "02:00:00:00:00:01", "02:00:00:00:00:02"
    (root / "var/lib/routemox/devices.json").write_text(json.dumps({tv: {"name": "tv"}}))
    links = list(attackers.SOURCES["dshield"].links)
    here = {"id": "x", "count": 20, "links": links, "at": 5, "notice": ""}
    lists = {"dshield": here, "link": {**here, "links": ["https://gone.example/"]}}
    (root / attackers.STATE).write_text(json.dumps({"lists": lists}))
    drop = {"at": 5, "links": list(attackers.SOURCES["spamhaus"].links), "problem": "no-answer"}
    (root / attackers.TRIED).write_text(
        json.dumps({"spamhaus": drop, "dshield": {**drop, "links": links, "problem": None}})
    )
    many = [f"203.0.113.{n}" for n in range(30)]
    service.pair.a.reached = {tv: many, other: ["203.0.113.200"]}
    found = service.ask("settings")["ok"]["attackers"]
    assert found["lists"] == {"dshield": {"count": 20, "at": 5, "notice": ""}}  # one from another link does not count
    assert found["problems"] == {"spamhaus": "no-answer"}
    names = {r["mac"]: (r["name"], len(r["to"]), r["more"]) for r in found["reached"]}
    assert names == {tv: ("tv", control.MOST_SHOWN, 30 - control.MOST_SHOWN), other: (None, 1, 0)}
    # what someone allows is no longer in the way
    service.pair.a.site.write_text(settings.write({**raw, "attackers": {"allow": ["203.0.113.200", "203.0.113.0/28"]}}))
    [left] = service.ask("settings")["ok"]["attackers"]["reached"]
    assert left["mac"] == tv and left["to"][0]["address"] == "203.0.113.16"


def test_the_settings_page_gets_the_fingerprint_of_the_host_key(service, raw):
    assert service.ask("settings")["ok"]["host_key"] is None
    file = service.pair.a.root / "etc/routemox/ssh/host-key.pub"
    file.parent.mkdir()
    file.write_text(raw["ssh"]["keys"][0])
    assert service.ask("settings")["ok"]["host_key"] == public_keys.fingerprint(raw["ssh"]["keys"][0])
    file.write_text("damaged")
    assert service.ask("settings")["ok"]["host_key"] is None


def test_the_page_can_decide_about_settings_that_lost(service):
    assert service.ask("state")["ok"]["apart"] == []
    assert codes(service.ask("decide", "viewer", ids=[])) == {"not-allowed"}
    for wrong in (None, "x", [1]):
        assert codes(service.ask("decide", ids=wrong)) == {"failed"}
    assert "ok" in service.ask("decide", ids=[])
