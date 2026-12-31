"""What the two routers tell each other counts only if it is from the other one."""

import json
import os
import time

import pytest

from routemox import seal

REPORT = {"role": "MASTER", "failed": [], "point": [1, 0.5, None], "name": "Kim’s"}


@pytest.fixture
def two(tmp_path):
    (tmp_path / "key").write_bytes(b"the key of the pair")
    return seal.Seal(tmp_path / "key"), seal.Seal(tmp_path / "key")


def told(message):
    """Without what only the seal needs"""
    return message and {k: v for k, v in message.items() if k != "sent"}


def test_the_other_router_is_understood(two):
    a, b = two
    for now in range(1000, 1003):
        assert told(b.open(a.pack(REPORT, now), now)) == REPORT


def test_nobody_else_can_change_or_make_one(two, tmp_path):
    a, b = two
    good = json.loads(a.pack(REPORT, 1000))
    for change in ({"role": "BACKUP"}, {"sent": 2000}, {"seal": "0" * 64}, {"seal": 5}, {"seal": "ä"}, {"more": 1}):
        assert b.open(json.dumps({**good, **change}).encode(), 1000) is None
    (tmp_path / "other").write_bytes(b"another key")
    assert b.open(seal.Seal(tmp_path / "other").pack(REPORT, 1000), 1000) is None
    for odd in (
        b"",
        b"{",
        b"5",
        b"[]",
        b"\xff",
        b'{"seal": "\\ud800"}',
        b'{"\\ud800": 1, "seal": "a"}',
        b"[" * 60_000,
        b"9" * 5000,
    ):
        assert b.open(odd, 1000) is None


def test_one_without_a_seal_counts_only_while_nobody_seals(two):
    """During an update, one of the two may have an older version."""
    a, b = two
    old = json.dumps(REPORT).encode()
    assert told(b.open(old, 1000)) == REPORT
    assert "sent" not in b.open(json.dumps({**REPORT, "sent": 9e12}).encode(), 1000)  # `go_on` would trust it
    b.open(a.pack(REPORT, 1001), 1001)
    assert b.open(old, 1002) is None  # somebody poses as the other router, which is there
    assert told(b.open(old, 1002 + seal.QUIET_SECONDS)) == REPORT  # it went back to the version before


def test_an_old_packet_does_not_count_when_it_is_sent_again(two):
    a, b = two
    first = a.pack(REPORT, 1000)
    assert b.open(first, 1000)
    assert b.open(first, 1000.5) is None
    assert b.open(a.pack(REPORT, 1001), 1001)
    assert b.open(first, 1001) is None


def test_setting_the_clock_changes_nothing(two, monkeypatch):
    a, b = two
    assert b.open(a.pack(REPORT, 1000), 1000)
    for step in (-9000, 9000):
        monkeypatch.setattr(time, "time", lambda step=step: 1_800_000_000 + step)
        for now in range(1001 + abs(step), 1004 + abs(step)):
            assert b.open(a.pack(REPORT, now), now)
        b.heard = b.sent = None


def test_a_router_that_starts_with_its_clock_behind_is_heard_after_a_while(two, monkeypatch):
    a, b = two
    assert b.open(a.pack(REPORT, 1000), 1000)
    monkeypatch.setattr(time, "time", lambda: 1_000_000_000)
    late = seal.Seal(a.file)
    heard = [b.open(late.pack(REPORT, now), now) is not None for now in range(1001, 1030)]
    assert heard.index(True) <= seal.QUIET_SECONDS and all(heard[heard.index(True) :])


def test_after_a_restart_it_still_knows_that_the_other_one_seals(two, tmp_path):
    """The service starts again after each change of the settings."""
    a, b = two
    now, last, old = time.monotonic(), tmp_path / "partner.json", json.dumps(REPORT).encode()
    last.write_text(json.dumps(b.open(a.pack(REPORT, now), now)))
    replayed = a.pack(REPORT, now)
    again = seal.Seal(a.file)
    again.go_on(last, now + 1)
    assert again.open(old, now + 1) is None
    assert again.open(replayed, now + 1) is None
    assert again.open(a.pack(REPORT, now + 1), now + 1)
    os.utime(last, (time.time() - 60,) * 2)
    later = seal.Seal(a.file)
    later.go_on(last, now + 60)
    assert later.open(old, now + 60)  # the other router may have an older version now
    seal.Seal(a.file).go_on(tmp_path / "missing", now)  # the first start of all


def test_an_older_version_can_read_it(two):
    """It does not know the seal, and looks only for what it needs."""
    message = json.loads(two[0].pack(REPORT, 1000))
    assert {k: message[k] for k in REPORT} == REPORT


def test_without_a_key_it_is_as_before(tmp_path):
    none = seal.Seal(tmp_path / "missing")
    assert "seal" not in json.loads(none.pack(REPORT, 1000))
    assert told(none.open(none.pack(REPORT, 1000), 1000)) == REPORT
