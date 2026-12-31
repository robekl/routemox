"""Codes of an authenticator app, checked with the test values of the RFCs, and recovery codes."""

import base64
import threading
from types import SimpleNamespace
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from routemox import codes

RFC = base64.b32encode(b"12345678901234567890").decode()


@pytest.mark.parametrize(
    "step, wanted", enumerate("755224 287082 359152 969429 338314 254676 287922 162583 399871 520489".split())
)
def test_the_values_of_rfc_4226(step, wanted):
    """Appendix D"""
    assert codes.code(RFC, step) == wanted


@pytest.mark.parametrize(
    "now, wanted",
    [
        (59, "94287082"),
        (1111111109, "07081804"),
        (1111111111, "14050471"),
        (1234567890, "89005924"),
        (2000000000, "69279037"),
        (20000000000, "65353130"),
    ],
)
def test_the_values_of_rfc_6238(now, wanted):
    """Appendix B has eight digits; six are the last six of them."""
    assert codes.step_of(RFC, wanted[-6:], now) == now // codes.STEP_SECONDS


def test_one_step_before_and_after_counts_and_no_other():
    now = 1_000_000_020
    middle = now // codes.STEP_SECONDS
    found = {away: codes.step_of(RFC, codes.code(RFC, middle + away), now) for away in range(-3, 4)}
    assert found == {-3: None, -2: None, -1: middle - 1, 0: middle, 1: middle + 1, 2: None, 3: None}


def test_no_code_counts_twice():
    now = 1_000_000_020
    middle = now // codes.STEP_SECONDS
    for used, then in (([middle], [middle - 1, None, middle + 1]), ([middle - 1, middle + 1], [None, middle, None])):
        assert [codes.step_of(RFC, codes.code(RFC, middle + a), now, used) for a in (-1, 0, 1)] == then


def test_the_picture_is_a_square_of_dots():
    rows = codes.picture(codes.link(codes.new_secret(), "a" * 32, "example.com"))
    assert {len(r) for r in rows} == {len(rows)} and set("".join(rows)) == {"0", "1"}
    corner = ["1111111", "1000001", "1011101", "1011101", "1011101", "1000001", "1111111"]
    assert [r[:7] for r in rows[:7]] == [r[-7:] for r in rows[:7]] == [r[:7] for r in rows[-7:]] == corner


@pytest.mark.parametrize("given", ["", "12345", "1234567", "12345a", "١٢٣٤٥٦", "²²²²²²", None, 755224, ["7"], "-55224"])
def test_what_is_no_code(given):
    assert codes.step_of(RFC, given, 0) is None


def test_spaces_as_apps_show_them_are_fine():
    assert codes.step_of(RFC, " 755 224 ", 0) == 0


def test_the_link_says_which_account_it_is_and_nothing_can_be_added_to_it():
    secret = codes.new_secret()
    parts = urlsplit(codes.link(secret, "kim", "home & more?secret=x"))
    assert (parts.scheme, parts.netloc) == ("otpauth", "totp")
    assert unquote(parts.path) == "/Routemox home & more?secret=x:kim"
    assert parse_qs(parts.query) == {"secret": [secret], "issuer": ["Routemox home & more?secret=x"]}


def test_secrets_are_long_enough_and_never_the_same():
    made = {codes.new_secret() for _ in range(50)}
    assert len(made) == 50 and {len(base64.b32decode(s)) for s in made} == {20}


def test_recovery_codes():
    made = codes.new_recovery_codes()
    hashes = {codes.recovery_hash(c) for c in made}
    assert len(made) == len(hashes) == codes.RECOVERY_CODES and None not in hashes
    first = made[0]
    for typed in (first.upper(), first.replace("-", ""), f" {first.replace('-', ' ')} "):
        assert codes.recovery_hash(typed) == codes.recovery_hash(first)
    for wrong in (first[:-1], first + "a", "", None, 5):
        assert codes.recovery_hash(wrong) is None


# ---- guessing


@pytest.fixture
def guard(tmp_path):
    now = SimpleNamespace(at=1_000_000_020)
    guard = codes.Guard(tmp_path, lambda: now.at)
    guard.now = now
    return guard


def now_code(guard, secret, ahead=0):
    return codes.code(secret, int(guard.now.at) // 30 + ahead)


def test_after_several_wrong_codes_each_try_waits_longer(guard):
    waits, secret = [], codes.new_secret()
    for _ in range(codes.Guard.MOST):
        what, seconds = guard.check("kim", secret, "x")
        if what == "wait":
            guard.now.at += seconds - 1
            assert guard.check("kim", secret, now_code(guard, secret)) == ("wait", 1)  # also a right one
            guard.now.at += 1
            assert guard.check("kim", secret, "x") == ("wrong", None)
        waits.append(seconds or 0)
    assert waits[: codes.Guard.FREE] == [0] * codes.Guard.FREE
    assert waits[codes.Guard.FREE :][:4] == [60, 120, 240, 480] and max(waits) == codes.Guard.LONGEST_WAIT
    guard.now.at += 10 * 86400
    assert guard.check("kim", secret, now_code(guard, secret)) == ("over", None)
    assert guard.check("sam", secret, now_code(guard, secret)) == ("right", None)  # nobody else is locked out
    guard.forget("kim")
    assert guard.check("kim", secret, now_code(guard, secret)) == ("right", None)


def test_both_routers_together_allow_no_more_than_nist_does():
    assert 2 * codes.Guard.MOST <= 100


def test_a_new_secret_starts_anew(guard):
    """Also on a router that did not hear that an admin helped."""
    old, new = codes.new_secret(), codes.new_secret()
    guard.save("kim", {**guard.about("kim", old), "wrong": codes.Guard.MOST})
    assert guard.check("kim", old, now_code(guard, old)) == ("over", None)
    assert guard.check("kim", new, now_code(guard, new)) == ("right", None)


def test_a_right_code_ends_the_row_and_counts_once(guard):
    secret = codes.new_secret()
    given = now_code(guard, secret)
    for _ in range(4):
        guard.check("kim", secret, "x")
    assert guard.check("kim", secret, given) == ("right", None)
    assert guard.about("kim", secret)["wrong"] == 0
    other = codes.Guard(guard.running, guard.clock)  # the program has ended and started again meanwhile
    assert other.check("kim", secret, given) == ("wrong", None)
    guard.now.at += 30
    assert other.check("kim", secret, now_code(guard, secret)) == ("right", None)
    assert other.check("kim", secret, given) == ("wrong", None)  # not only the newest one is remembered
    guard.forget("kim")
    assert guard.check("kim", secret, given) == ("wrong", None)  # nor does help make it good again


def test_a_clock_that_was_ahead_locks_nobody_out(guard):
    secret, now = codes.new_secret(), guard.now.at
    guard.now.at = now + 3600
    assert guard.check("kim", secret, now_code(guard, secret)) == ("right", None)
    guard.now.at = now
    assert guard.check("kim", secret, now_code(guard, secret)) == ("right", None)


def test_a_recovery_code_is_found_and_not_counted(guard):
    secret, one = codes.new_secret(), codes.new_recovery_codes()[0]
    hashed = codes.recovery_hash(one)
    assert guard.check("kim", secret, one, [hashed]) == ("recovery", hashed)
    assert guard.about("kim", secret)["wrong"] == 0
    assert guard.check("kim", secret, one, []) == ("wrong", None)  # one that was made up
    assert guard.about("kim", secret)["wrong"] == 1


@pytest.mark.parametrize(
    "text",
    [
        "",
        "[]",
        "{",
        '{"kim": 5}',
        '{"kim": {"wrong": "x"}}',
        '{"kim": {"used": 7}}',
        '{"kim": {"wrong": 1, "at": 1, "since": 1, "key": "k", "used": ["x"]}}',
    ],
)
def test_a_damaged_file_counts_as_empty(guard, text):
    (guard.running / codes.FILE).write_text(text)
    assert codes.counted(guard.running) == {}
    secret = codes.new_secret()
    assert guard.check("kim", secret, "x") == ("wrong", None)
    assert guard.about("kim", secret)["wrong"] == 1


def test_many_at_once_are_counted_one_by_one(guard):
    """The page has several threads, and the command line is another program."""
    secret, found = codes.new_secret(), []

    def guess():
        found.append(codes.Guard(guard.running, guard.clock).check("kim", secret, "x")[0])

    for _ in range(2):
        threads = [threading.Thread(target=guess) for _ in range(20)]
        for one in threads:
            one.start()
        for one in threads:
            one.join()
        guard.now.at += 60
    assert sorted(found) == ["wait"] * 34 + ["wrong"] * 6
    assert guard.about("kim", secret)["wrong"] == 6


def test_only_root_can_read_it(guard):
    guard.check("kim", codes.new_secret(), "x")
    assert (guard.running / codes.FILE).stat().st_mode & 0o077 == 0
