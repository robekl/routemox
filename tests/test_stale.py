"""Services that still use files from before an update, and when a router restarts for that."""

import os
from types import SimpleNamespace

import pytest
from conftest import load

from routemox import live, stale

OLD = "7f00-7f01 r-xp 00000000 00:2f 77  /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)\n"
NEW = "7f00-7f01 r-xp 00000000 00:2f 78  /usr/lib/x86_64-linux-gnu/libssl.so.3\n"
OTHER = "7f00-7f01 rw-s 00000000 00:01 9  /dev/zero (deleted)\n7f00-7f01 rw-p 00000000 00:01 9  /tmp/x (deleted)\n"
NOW = 1_800_000_000


@pytest.fixture
def proc(tmp_path):
    """A made-up /proc. {number: (maps, cgroup)}"""

    def make(processes):
        for number, (maps, cgroup) in processes.items():
            folder = tmp_path / str(number)
            folder.mkdir()
            (folder / "maps").write_text(maps)
            (folder / "cgroup").write_text(f"0::{cgroup}\n")
        (tmp_path / "self").mkdir()
        (tmp_path / "77").mkdir()  # a process that ended just now
        return tmp_path

    return make


def test_only_services_with_replaced_files_are_named(proc):
    folder = proc(
        {
            1: (OLD, "/init.scope"),
            20: (NEW + OLD, "/system.slice/unbound.service"),
            21: (OLD, "/system.slice/unbound.service"),
            30: (NEW, "/system.slice/nginx.service"),
            40: (OTHER, "/system.slice/cron.service"),
            50: (OLD, "/user.slice/user-0.slice/user@0.service/x"),  # someone who is signed in by hand
            51: (OLD, "/system.slice/system-routemox\\x2dssh.slice/routemox-ssh@3-10.10.10.1:22-10.10.10.50:4.service"),
            60: (OLD, "/system.slice/system-postfix.slice/postfix@-.service"),
            70: (OLD, "/system.slice/kea-dhcp4-server.service/inner"),
        }
    )
    assert stale.services(folder) == ["kea-dhcp4-server", "postfix@-", "systemd", "unbound"]


def test_nothing_is_found_after_a_restart(proc):
    assert stale.services(proc({20: (NEW, "/system.slice/unbound.service")})) == []


@pytest.fixture
def dpkg(tmp_path):
    """dpkg's folder after an update that ended two minutes before NOW, and what settled() is asked with."""
    folder, locks = tmp_path / "dpkg", tmp_path / "locks"
    (folder / "updates").mkdir(parents=True)
    for name in ("status", "lock", "lock-frontend"):
        (folder / name).write_text("")
    os.utime(folder / "status", (NOW - stale.SETTLED_SECONDS, NOW - stale.SETTLED_SECONDS))
    locks.write_text("1: FLOCK  ADVISORY  WRITE 87 00:154:149 0 EOF\n2: POSIX  ADVISORY  WRITE 5 00:ae:1 0 EOF\n")
    return folder, tmp_path / "trial", locks


def test_an_update_that_is_still_running_is_waited_for(dpkg):
    folder, trial, _ = dpkg
    assert stale.settled(NOW, *dpkg)
    assert not stale.settled(NOW - 1, *dpkg)
    trial.mkdir()  # a new version of Routemox is on trial
    assert not stale.settled(NOW, *dpkg)
    trial.rmdir()
    (folder / "updates" / "0003").write_text("")  # in the middle of a run, "status" still has its old date
    assert not stale.settled(NOW, *dpkg)
    (folder / "updates" / "0003").unlink()
    (folder / "updates" / "tmp.i").write_text("")
    assert stale.settled(NOW, *dpkg)
    assert not stale.settled(NOW, folder, trial, folder / "none")  # nobody knows who holds a lock
    (folder / "status").unlink()  # nothing is known
    assert not stale.settled(NOW, *dpkg)
    assert stale.updated(folder) is None


@pytest.mark.parametrize("name", ["lock", "lock-frontend"])
def test_apt_that_waits_for_an_answer_is_still_at_work(dpkg, name):
    folder, _, locks = dpkg
    number = (folder / name).stat().st_ino
    locks.write_text(f"30: POSIX  ADVISORY  WRITE 997 00:ae:{number} 0 EOF\n")
    assert not stale.settled(NOW, *dpkg)
    locks.write_text(f"30: POSIX  ADVISORY  WRITE 997 00:ae:{number}7 0 EOF\n")
    assert stale.settled(NOW, *dpkg)


@pytest.fixture
def idle(raw, monkeypatch, tmp_path):
    """Router b stands by, is well, and has an outdated service. Returns the watch service, its report, the restarts."""
    monkeypatch.setattr(live, "KEPT", tmp_path / "kept")
    monkeypatch.setattr(live, "RUN", tmp_path / "run")
    (tmp_path / "run").mkdir()
    (tmp_path / "run/done").write_text("BACKUP")
    ran = []
    monkeypatch.setattr(live, "run", lambda *command, **_: ran.append(command) or SimpleNamespace(returncode=0))
    monkeypatch.setattr(live.stale, "services", lambda: ["unbound"])
    monkeypatch.setattr(live.stale, "settled", lambda now: True)
    monkeypatch.setattr(live.stale, "updated", lambda: NOW - 500)
    w = live.Watch.__new__(live.Watch)
    w.site, w.stale, w.stale_at, w.given_up, w.aside_since, w.calm_since = load(raw), [], 0, None, None, None
    w.changes = SimpleNamespace(changing=lambda: False)
    w.heard = {"role": "MASTER", "failed": [], "unconfirmed": False, "internet": True}
    mine = {"role": "BACKUP", "failed": [], "leases": "hot-standby", "unconfirmed": False, "held": False}

    def seconds(first, last, silent=False):
        for now in range(first, last + 1):
            if not silent and w.heard:
                w.heard["at"] = now
            w.look_after_updates(mine, now)

    return SimpleNamespace(watch=w, mine=mine, ran=ran, seconds=seconds)


REBOOT = ("systemctl", "--no-block", "reboot")
LONG = NOW + 3 * stale.CALM_SECONDS


def test_the_router_that_stands_by_restarts_once_for_each_update(idle, monkeypatch):
    idle.seconds(NOW, NOW + stale.CALM_SECONDS - 1)
    assert idle.ran == []  # it may have handed over just now
    idle.seconds(NOW + stale.CALM_SECONDS, LONG)
    assert idle.ran == [REBOOT]
    assert idle.mine["stale"] == ["unbound"]
    assert (live.RUN / "restarting").read_text() == "update"
    idle.seconds(NOW + 9 * 86400, NOW + 9 * 86400 + 2 * stale.CALM_SECONDS)
    assert idle.ran == [REBOOT]  # it did not help, and would not now either
    monkeypatch.setattr(live.stale, "updated", lambda: LONG + 1)
    idle.seconds(NOW + 10 * 86400, NOW + 10 * 86400 + 2 * stale.CALM_SECONDS)
    assert idle.ran == [REBOOT] * 2


def test_no_restart_while_someone_works_on_this_router(idle):
    idle.mine["held"] = True
    idle.seconds(NOW, LONG)
    assert idle.ran == []
    idle.mine["held"] = False
    idle.seconds(LONG + 1, 2 * LONG - NOW)
    assert idle.ran == [REBOOT]


def test_a_last_restart_in_the_future_does_not_stop_the_next_one(idle):
    live.remember("restarted-for-update", str(LONG + 86400))  # the clock was wrong
    idle.seconds(NOW, LONG)
    assert idle.ran == [REBOOT]


def test_a_moment_that_is_not_calm_starts_the_wait_again(idle):
    middle = NOW + stale.CALM_SECONDS // 2
    idle.seconds(NOW, middle)
    idle.watch.heard["internet"] = False
    idle.seconds(middle + 1, middle + 1)
    idle.watch.heard["internet"] = True
    idle.seconds(middle + 2, middle + 1 + stale.CALM_SECONDS)
    assert idle.ran == []
    idle.seconds(middle + 2 + stale.CALM_SECONDS, middle + 2 + stale.CALM_SECONDS)
    assert idle.ran == [REBOOT]


def test_a_full_disk_causes_no_restart_and_no_crash(idle, monkeypatch):
    def full(*_):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(live, "remember", full)
    idle.seconds(NOW, LONG)
    assert idle.ran == []


def test_a_restart_that_fails_leaves_no_wrong_reason(idle, monkeypatch):
    monkeypatch.setattr(live, "run", lambda *_, **__: SimpleNamespace(returncode=1, stderr="no"))
    assert live.restart() is False
    assert not (live.RUN / "restarting").exists()


def test_a_restart_that_fails_is_tried_again_later(idle, monkeypatch):
    tries = []
    monkeypatch.setattr(live, "run", lambda *_, **__: tries.append(1) or SimpleNamespace(returncode=1, stderr="no"))
    idle.seconds(NOW, NOW + 2 * stale.CALM_SECONDS)
    assert len(tries) == 1
    idle.seconds(NOW + 2 * stale.CALM_SECONDS + 1, LONG)
    assert len(tries) == 2


@pytest.mark.parametrize(
    "mine, partner, more",
    [
        ({"role": "MASTER"}, {"role": "BACKUP"}, {}),
        ({"role": "FAULT"}, {}, {}),
        ({"role": ""}, {}, {}),
        ({"failed": ["dns"]}, {}, {}),
        ({"leases": "waiting"}, {}, {}),
        ({"unconfirmed": True}, {}, {}),
        ({}, {"role": "BACKUP"}, {}),
        ({}, {"failed": ["dhcp"]}, {}),
        ({}, {"unconfirmed": True}, {}),
        ({}, {"at": NOW - 60}, {}),
        ({}, {}, {"heard": None}),  # a router on its own
        ({}, {}, {"given_up": {"at": NOW}}),
        ({}, {}, {"aside_since": NOW}),  # it is just handing over
        ({}, {"internet": False}, {}),  # this one may have to take over again
        ({}, {"leaving": {"why": "internet"}}, {}),
        ({}, {}, {"changes": SimpleNamespace(changing=lambda: True)}),
    ],
)
def test_it_does_not_restart_when_that_could_cost_the_internet(idle, mine, partner, more):
    idle.mine |= mine
    if idle.watch.heard:
        idle.watch.heard |= partner
    for name, value in more.items():
        setattr(idle.watch, name, value)
    idle.seconds(NOW, LONG, silent="at" in partner)
    assert idle.ran == []
    assert idle.mine["stale"] == ["unbound"]  # but it is said


def test_a_change_of_role_that_is_not_finished_is_waited_for(idle):
    (live.RUN / "done").write_text("MASTER")  # its WAN may still be up
    idle.seconds(NOW, LONG)
    assert idle.ran == []


def test_nothing_is_said_or_done_during_an_update(idle, monkeypatch):
    monkeypatch.setattr(live.stale, "settled", lambda now: False)
    idle.seconds(NOW, LONG)
    assert (idle.ran, idle.mine["stale"]) == ([], [])


def test_an_update_that_begins_after_the_last_look_is_noticed(idle, monkeypatch):
    """It looks for services only once a minute, but asks about updates once more right before the restart."""
    due = NOW + stale.CALM_SECONDS + 5
    monkeypatch.setattr(live.stale, "settled", lambda now: now < due)
    idle.watch.heard["internet"] = False
    idle.seconds(NOW, NOW + 4)
    idle.watch.heard["internet"] = True  # so that the wait ends between two looks
    idle.seconds(NOW + 5, due + 5)
    assert idle.mine["stale"] == ["unbound"]
    assert idle.ran == []


def test_a_clock_that_was_ahead_does_not_make_it_wait_for_ever(idle):
    idle.seconds(NOW + 99999, NOW + 99999)
    idle.seconds(NOW, LONG)
    assert idle.ran == [REBOOT]


def test_nothing_happens_without_need(idle, monkeypatch):
    monkeypatch.setattr(live.stale, "services", list)
    idle.seconds(NOW, LONG)
    assert (idle.ran, idle.mine["stale"]) == ([], [])


def test_the_services_are_looked_at_once_a_minute(idle, monkeypatch):
    looks = []
    monkeypatch.setattr(live.stale, "services", lambda: looks.append(1) or [])
    idle.seconds(NOW, NOW + stale.LOOK_SECONDS)
    assert len(looks) == 2
    idle.seconds(NOW - 9999, NOW - 9999)  # the clock was put right
    assert len(looks) == 3


def test_the_timeline_learns_why(idle, monkeypatch):
    w, told = idle.watch, []
    w.recorder = SimpleNamespace(finish=lambda seconds, stopped, why: told.append((bool(stopped), why)))
    said = {"value": "stopping"}
    monkeypatch.setattr(live, "run", lambda *_, **__: SimpleNamespace(stdout=said["value"]))
    w.say_goodbye()
    (live.RUN / "restarting").write_text("update")
    w.say_goodbye()
    said["value"] = ""  # no answer in time: just then, systemd has a lot to do
    w.say_goodbye()
    (live.RUN / "restarting").unlink()  # as after a restart that was not accepted
    said["value"] = "running"  # only this service stops
    w.say_goodbye()
    assert told == [(True, None), (True, "update"), (True, "update"), (False, None)]
