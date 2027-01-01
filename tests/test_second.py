"""Signing in with a code from an app besides the password."""

import json

import pytest
from test_change import Pair
from test_control import PASSWORD, WRONG, Service, codes

from routemox import __main__, accounts, timeline
from routemox import codes as app


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(accounts, "SCRYPT", {"n": 2, "r": 1, "p": 1})


@pytest.fixture
def service(tmp_path, raw):
    service = Service(Pair(tmp_path, raw))
    service.pair.clock.now = 1_700_000_000
    service.beat = lambda: programs(service)
    service.beat()
    for name in ("admin", "viewer"):
        service.tokens[name] = service.ask("sign-in", None, name=name, password=PASSWORD)["token"]
    return service


def programs(service, other="13.3"):
    """Both routers report which version they run."""
    now = service.pair.clock()
    for r in (service.pair.a, service.pair.b):
        for file, who, version in (("status", r, "13.3"), ("partner", r.other, other)):
            r.report(file, {"router": who.name, "role": "BACKUP", "failed": [], "at": now, "program": version})


def now_code(service, secret, ahead=0):
    return app.code(secret, int(service.pair.clock()) // 30 + ahead)


def turn_on(service, who="admin"):
    """(secret, recovery codes)"""
    service.beat()
    secret = service.ask("second-new", who, password=PASSWORD)["ok"]["secret"]
    done = service.ask("second-on", who, password=PASSWORD, secret=secret, code=now_code(service, secret))
    service.tokens[who] = done["token"]
    service.pair.clock.now += 60
    service.beat()
    return secret, done["ok"]


def lock_out(service, who, router=None, wrong=app.Guard.MOST):
    guard = app.Guard((router or service.pair.a).changes.running, service.pair.clock)
    secret = service.control.accounts.all()[who]["second"]["secret"]
    guard.save(who, {**guard.about(who, secret), "wrong": wrong, "at": service.pair.clock()})


def sign_in(service, who="admin", password=PASSWORD, at=None, **more):
    return service.ask("sign-in", None, name=who, password=password, at=at, **more)


# ---- signing in


def test_the_code_is_asked_for_only_after_the_right_password(service):
    secret, _ = turn_on(service)
    assert codes(sign_in(service)) == {"code-needed"}
    assert codes(sign_in(service, password=WRONG)) == {"wrong-password"}
    assert codes(sign_in(service, password=WRONG, code=now_code(service, secret))) == {"wrong-password"}
    assert codes(sign_in(service, code="000000")) == {"wrong-code"}
    assert sign_in(service, code=now_code(service, secret))["token"]
    assert sign_in(service, "viewer")["token"]  # somebody else needs none


def test_a_code_counts_once(service):
    secret, _ = turn_on(service)
    given = now_code(service, secret)
    assert "token" in sign_in(service, code=given)
    assert codes(sign_in(service, code=given)) == {"wrong-code"}


def test_the_code_that_turned_it_on_does_not_sign_anybody_in(service):
    secret = service.ask("second-new", password=PASSWORD)["ok"]["secret"]
    given = now_code(service, secret)
    service.ask("second-on", password=PASSWORD, secret=secret, code=given)
    assert codes(sign_in(service, code=given)) == {"wrong-code"}


def test_wrong_codes_count_for_the_account_and_not_for_the_address(service):
    secret, recovery = turn_on(service)
    for i in range(app.Guard.FREE):
        assert codes(sign_in(service, address=f"10.10.10.{i + 20}", code="000000")) == {"wrong-code"}
    for given in (now_code(service, secret), recovery[0]):  # also a right one has to wait
        assert codes(sign_in(service, address="10.10.10.99", code=given)) == {"codes-wait"}
    service.pair.clock.now += 60
    assert sign_in(service, code=now_code(service, secret))["token"]


def test_both_routers_ask_for_it_and_a_session_is_good_on_both(service):
    secret, _ = turn_on(service)
    assert codes(sign_in(service, at=service.b)) == {"code-needed"}
    token = sign_in(service, at=service.b, code=now_code(service, secret))["token"]
    assert "ok" in service.ask("state", token)


def test_a_session_from_a_router_that_does_not_ask_for_it_is_worth_nothing(service):
    """Such as one with an older version."""
    old = service.tokens["admin"]
    turn_on(service)
    account = service.control.accounts.all()["admin"]
    without = {k: v for k, v in account.items() if k != "second"}
    assert codes(service.ask("state", service.control.accounts.token("admin", without))) == {"sign-in"}
    assert codes(service.ask("state", old)) == {"sign-in"}  # and turning it on ended every other session
    assert "ok" in service.ask("state")


# ---- recovery codes


def test_a_recovery_code_signs_in_once(service):
    _, recovery = turn_on(service)
    assert len(recovery) == app.RECOVERY_CODES
    assert sign_in(service, code=recovery[3].upper().replace("-", " "))["token"]
    assert codes(sign_in(service, code=recovery[3])) == {"wrong-code"}
    assert sign_in(service, code=recovery[4])["token"]
    for r in (service.pair.a, service.pair.b):
        saved = json.loads((r.root / "etc/routemox" / accounts.FILE).read_text())["admin"]["second"]["recovery"]
        assert len(saved) == app.RECOVERY_CODES - 2
        assert not any(c in json.dumps(saved) for c in recovery)


def test_recovery_codes_and_ones_own_password_are_written_down(service):
    secret, recovery = turn_on(service)
    sign_in(service, code=recovery[0])
    sign_in(service, code=recovery[0])  # refused, so nothing was used
    service.ask("second-codes", password=PASSWORD, code=now_code(service, secret))
    service.ask("own-password", old=PASSWORD + "x", new="another")
    service.ask("own-password", old=PASSWORD, new="another")
    kinds = [
        n["kind"] for n in accounts.notes(service.changes.running) if n["name"] == "admin" and n["kind"] != "signed-in"
    ]
    assert kinds == ["second-on", "recovery-used", "recovery-new", "own-password"]


def test_a_recovery_code_ends_a_row_of_wrong_ones(service):
    _, recovery = turn_on(service)
    for _ in range(app.Guard.FREE - 1):
        sign_in(service, code="000000")
    assert sign_in(service, code=recovery[0])["token"]
    assert app.counted(service.changes.running)["admin"]["wrong"] == 0


def test_a_recovery_code_used_twice_at_the_same_moment_counts_once(service, monkeypatch):
    _, recovery = turn_on(service)
    before = service.control.accounts.right("admin", PASSWORD)  # what the slower request has read
    assert sign_in(service, code=recovery[0])["token"]
    monkeypatch.setattr(service.control.accounts, "right", lambda *_: before)
    assert codes(sign_in(service, code=recovery[0])) == {"wrong-code"}


def test_a_recovery_code_works_only_where_accounts_are_changed(service):
    _, recovery = turn_on(service)
    assert codes(sign_in(service, at=service.b, code=recovery[0])) == {"recovery-elsewhere"}
    assert sign_in(service, code=recovery[0])["token"]


def test_a_recovery_code_that_cannot_be_crossed_out_signs_nobody_in(service, monkeypatch):
    _, recovery = turn_on(service)

    def full(*_):
        raise OSError(28, "full")

    with monkeypatch.context() as now:
        now.setattr(service.changes, "share", full)
        assert codes(sign_in(service, code=recovery[0])) == {"failed"}
    assert sign_in(service, code=recovery[0])["token"]


# ---- turning it on and off


def test_turning_it_on_needs_https_the_password_and_the_first_code(service):
    assert codes(service.ask("second-new", https=False, password=PASSWORD)) == {"https-for-codes"}
    assert codes(service.ask("second-new")) == {"password-first"}
    assert codes(service.ask("second-new", password=WRONG)) == {"not-your-password"}
    made = service.ask("second-new", password=PASSWORD)["ok"]
    assert made["secret"] in made["link"] and made["picture"]
    given = {"password": PASSWORD, "secret": made["secret"], "code": now_code(service, made["secret"])}
    for more, code in (
        ({"password": None}, "password-first"),
        ({"code": "000000"}, "wrong-code-now"),
        ({"code": None}, "wrong-code-now"),
        ({"secret": "AAAA"}, "failed"),
        ({"secret": 5}, "failed"),
    ):
        assert codes(service.ask("second-on", **{**given, **more})) == {code}
    assert codes(service.ask("second-on", https=False, **given)) == {"https-for-codes"}
    assert not service.control.accounts.all()["admin"].get("second")
    assert "token" in service.ask("second-on", **given)


def test_not_while_the_other_router_would_let_people_in_without_it(service):
    programs(service, other="13.2")
    assert codes(service.ask("second-new", password=PASSWORD)) == {"older-router"}
    programs(service)
    service.pair.clock.now += 60
    assert codes(service.ask("second-new", password=PASSWORD)) == {"older-router"}  # silent


def test_only_on_the_active_router(service):
    for action in ("second-new", "second-on", "second-off", "second-codes"):
        assert codes(service.ask(action, at=service.b, password=PASSWORD)) == {"not-active"}


def test_twice_is_refused(service):
    secret, _ = turn_on(service)
    service.beat()
    assert codes(service.ask("second-new", password=PASSWORD)) == {"has-code"}
    more = {"password": PASSWORD, "secret": secret, "code": now_code(service, secret)}
    assert codes(service.ask("second-on", **more)) == {"has-code"}


@pytest.mark.parametrize("action", ["second-off", "second-codes"])
def test_a_browser_that_was_left_signed_in_cannot_turn_it_off(service, action):
    assert codes(service.ask(action, password=PASSWORD, code="1")) == {"no-code"}
    secret, old = turn_on(service)
    assert codes(service.ask(action, code=now_code(service, secret))) == {"password-first"}
    assert codes(service.ask(action, password=PASSWORD)) == {"code-needed"}
    assert codes(service.ask(action, password=PASSWORD, code="000000")) == {"wrong-code"}
    done = service.ask(action, password=PASSWORD, code=now_code(service, secret))
    if action == "second-off":
        assert "ok" in service.ask("state", done["token"]) and sign_in(service)["token"]
    else:
        assert codes(sign_in(service, code=old[0])) == {"wrong-code"}
        assert sign_in(service, code=done["ok"][0])["token"]


def test_a_password_is_not_enough_where_a_later_version_asks_for_more(service):
    """Somebody set up a new kind of sign-in, and then went back to this version."""
    service.control.change_people(lambda e: e["viewer"].update(needs=["passkey"], passkeys=[{"id": "x"}]))
    assert codes(sign_in(service, "viewer", WRONG)) == {"wrong-password"}
    assert codes(sign_in(service, "viewer")) == {"later-version"}
    assert {p["name"]: p["second"] for p in service.ask("people")["ok"]} == {"admin": False, "viewer": True}
    service.ask("new-password", name="viewer")
    assert service.control.accounts.all()["viewer"]["passkeys"] == [{"id": "x"}]
    service.ask("remove-second", name="viewer", password=PASSWORD)
    password = service.ask("new-password", name="viewer")["ok"]
    assert sign_in(service, "viewer", password)["token"]


def test_who_turns_it_on_and_off_is_written_down(service):
    turn_on(service, "viewer")
    service.ask("remove-second", name="viewer", password=PASSWORD)
    secret, _ = turn_on(service)
    service.ask("second-off", password=PASSWORD, code=now_code(service, secret))
    notes = [n for n in accounts.notes(service.changes.running) if n["kind"] != "signed-in"]
    found = [(n["kind"], n["name"], n["by"]) for n in notes]
    assert found == [
        ("second-on", "viewer", "viewer"),
        ("second-off", "viewer", "admin"),
        ("second-on", "admin", "admin"),
        ("second-off", "admin", "admin"),
    ]


def test_a_new_password_does_not_turn_it_off(service, monkeypatch, capsys):
    secret, _ = turn_on(service, "viewer")
    service.tokens["viewer"] = service.ask("own-password", "viewer", old=PASSWORD, new="x" * 20)["token"]
    assert codes(sign_in(service, "viewer", "x" * 20)) == {"code-needed"}
    given = service.ask("new-password", name="viewer")["ok"]
    assert codes(sign_in(service, "viewer", given)) == {"code-needed"}
    monkeypatch.setattr(__main__, "this_router", lambda: "a")
    monkeypatch.setattr(__main__.change, "Changes", lambda router: service.changes)
    assert __main__.main(["account", "viewer", "--viewer"]) == 0
    password = capsys.readouterr().out.strip()
    assert codes(sign_in(service, "viewer", password)) == {"code-needed"}
    assert __main__.main(["account", "viewer", "--no-code"]) == 0
    assert sign_in(service, "viewer", password)["token"]  # the password stays


def test_an_admin_helps_somebody_who_lost_the_app(service):
    turn_on(service, "viewer")
    assert {p["name"]: p["second"] for p in service.ask("people")["ok"]} == {"admin": False, "viewer": True}
    assert codes(service.ask("remove-second", "viewer", name="viewer")) == {"not-allowed"}
    assert codes(service.ask("remove-second", name="viewer")) == {"password-first"}
    assert codes(service.ask("remove-second", name="admin", password=PASSWORD)) == {"own-account"}
    assert codes(service.ask("remove-second", name="nobody", password=PASSWORD)) == {"no-such-account"}
    lock_out(service, "viewer")
    assert codes(sign_in(service, "viewer", code="000000")) == {"codes-over"}
    assert service.ask("remove-second", name="viewer", password=PASSWORD) == {"ok": None}
    assert codes(service.ask("state", "viewer")) == {"sign-in"}
    assert sign_in(service, "viewer")["token"]
    assert codes(service.ask("remove-second", name="viewer", password=PASSWORD)) == {"no-code"}
    assert codes(service.ask("remove-second", at=service.b, name="viewer", password=PASSWORD)) == {"not-active"}


def test_an_admin_with_a_second_factor_shows_it_before_taking_one(service):
    turn_on(service, "viewer")
    secret, _ = turn_on(service)
    given = {"name": "viewer", "password": PASSWORD}
    assert codes(service.ask("remove-second", **given)) == {"code-needed"}
    assert codes(service.ask("remove-second", **given, code="000000")) == {"wrong-code"}
    assert service.ask("remove-second", **given, code=now_code(service, secret)) == {"ok": None}


def test_a_new_password_from_an_admin_ends_a_row_and_ones_own_does_not(service):
    secret, _ = turn_on(service, "viewer")
    lock_out(service, "viewer")
    service.tokens["viewer"] = service.ask("own-password", "viewer", old=PASSWORD, new="x" * 20)["token"]
    assert codes(sign_in(service, "viewer", "x" * 20, code=now_code(service, secret))) == {"codes-over"}
    given = service.ask("new-password", name="viewer")["ok"]
    assert sign_in(service, "viewer", given, code=now_code(service, secret))["token"]


def test_an_old_row_on_the_other_router_locks_nobody_out_after_a_failover(service):
    turn_on(service, "viewer")
    lock_out(service, "viewer", service.pair.b)
    assert codes(sign_in(service, "viewer", at=service.b, code="000000")) == {"codes-over"}
    service.ask("remove-second", name="viewer", password=PASSWORD)
    service.tokens["viewer"] = sign_in(service, "viewer")["token"]
    secret, recovery = turn_on(service, "viewer")
    service.pair.active(service.pair.b)
    assert sign_in(service, "viewer", at=service.b, code=now_code(service, secret))["token"]
    assert sign_in(service, "viewer", at=service.b, code=recovery[0])["token"]


def test_new_recovery_codes_are_shown_only_over_https(service):
    secret, _ = turn_on(service)
    given = {"password": PASSWORD, "code": now_code(service, secret)}
    assert codes(service.ask("second-codes", https=False, **given)) == {"https-for-codes"}


@pytest.mark.parametrize("wrong, wait", [(5, "60 seconds"), (6, "2 minutes"), (40, "60 minutes")])
def test_a_long_wait_is_said_in_minutes(service, wrong, wait):
    turn_on(service)
    lock_out(service, "admin", wrong=wrong)
    [refusal] = sign_in(service, code="000000")["refused"]
    assert (refusal["code"], refusal["detail"]) == ("codes-wait", wait)


def test_the_secret_never_leaves_again(service):
    secret, recovery = turn_on(service)
    hashes = service.control.accounts.all()["admin"]["second"]["recovery"]
    seen = [service.ask(a) for a in ("state", "settings", "people", "backup", "history", "timeline")]
    for hidden in (secret, *recovery, *hashes):
        assert hidden not in json.dumps(seen)
    assert service.ask("state")["ok"]["account"]["second"] is True


# ---- the timeline


def test_wrong_codes_after_the_right_password_are_told_once_for_each_row(service, tmp_path):
    turn_on(service)
    running, now = service.changes.running, service.pair.clock
    log = timeline.Timeline("a", service.changes.site(), running, tmp_path / "kept", list, None)
    log.state = {}
    for _ in range(app.Guard.FREE - 1):
        sign_in(service, code="000000")
    assert log.guesses(now()) == []
    sign_in(service, code="000000")
    [(_, kind, about)] = log.guesses(now())
    assert (kind, about) == ("wrong-codes", {"name": "admin", "times": app.Guard.FREE})
    now.now += 3600
    sign_in(service, code="000000")
    assert log.guesses(now()) == []
    service.control.guard.forget("admin")
    now.now += 3600
    for _ in range(app.Guard.FREE):
        sign_in(service, code="000000")
    assert len(log.guesses(now())) == 1
