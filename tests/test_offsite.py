"""A copy of the settings on another machine: what is sent, when, and what is said if it does not work.

The real sftp and a real SSH server are used in tests/real_programs.sh.
"""

import base64
import copy
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import SITE, load, problems
from test_change import Pair
from test_control import Service, codes

from routemox import __main__, change, event_text, live, offsite, settings, timeline
from routemox.offsite import Offsite


def key(kind=b"ssh-ed25519", byte=b"\1"):
    blob = b"".join(len(part).to_bytes(4, "big") + part for part in (kind, byte * 32))
    return f"{kind.decode()} {base64.b64encode(blob).decode()}"


THEIRS, OTHER = key(), key(byte=b"\2")
BACKUP = {"enabled": True, "host": "nas.example.com", "user": "routemox", "host_key": THEIRS}


def with_backup(**more):
    return {**copy.deepcopy(SITE), "backup": {**BACKUP, **more}}


class Machine:
    """The other machine, as sftp sees it. Also makes keys, and answers ssh-keyscan."""

    def __init__(self):
        self.files, self.said, self.calls, self.shows = {}, None, [], THEIRS

    def __call__(self, command, *words, given=None, seconds=None):
        self.seconds = seconds
        if command == "ssh-keygen":
            file = words[words.index("-f") + 1]
            Path(file).write_text("secret")
            Path(f"{file}.pub").write_text(f"{key(byte=b'\7')} routemox\n")
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if command == "ssh-keyscan":
            found = f"# {words[-1]} SSH-2.0\n{words[-1]} {self.shows}\n" if self.shows else ""
            return SimpleNamespace(returncode=0, stdout=found, stderr="")
        if command == "nft":
            return SimpleNamespace(returncode=1, stdout="", stderr="")
        assert command == "sftp"
        self.calls.append((words, given))
        if self.said:
            return SimpleNamespace(returncode=255, stdout="", stderr=self.said)
        for line in given.splitlines():
            if put := re.fullmatch(r'put "([^"]+)" "([^"]+)"', line):
                self.files[put[2]] = Path(put[1]).read_text()
            else:
                assert re.fullmatch(r'-mkdir "[^"]+"', line), line
        return SimpleNamespace(returncode=0, stdout="", stderr="")


@pytest.fixture
def pair(tmp_path):
    pair = Pair(tmp_path, with_backup())
    pair.machine = Machine()
    for r in (pair.a, pair.b):
        r.changes.run = pair.machine
        r.off = Offsite(r.changes)
        (r.root / "etc/routemox/backup").mkdir(parents=True)
    pair.a.changes.begin()
    pair.b.changes.catch_up()

    def edit(port):
        new = pair.a.raw
        new["port_forwards"][0]["port"] = port
        pair.a.changes.propose(new, "kim")
        pair.a.changes.confirm()
        pair.beat()
        pair.b.changes.catch_up()

    pair.edit = edit
    pair.names = lambda: sorted(pair.machine.files)
    return pair


# ---- the settings


@pytest.mark.parametrize(
    "more, where, code",
    [
        ({"host": None}, "backup.host", "missing"),
        ({"host": "a b"}, "backup.host", "bad-hostname"),
        ({"host": "-oProxyCommand=x"}, "backup.host", "bad-hostname"),
        ({"host": "fe80::1%wan"}, "backup.host", "bad-hostname"),
        ({"user": "-x"}, "backup.user", "bad-format"),
        ({"user": "a@b"}, "backup.user", "bad-format"),
        ({"user": None}, "backup.user", "missing"),
        ({"port": 0}, "backup.port", "out-of-range"),
        ({"host_key": "nonsense"}, "backup.host_key", "not-a-key"),
        ({"host_key": None}, "backup.host_key", "missing"),
        *(
            ({"folder": f}, "backup.folder", "bad-format")
            for f in ("a\nb", "a\n!id", "../x", "a/../b", "-r", 'a"b', "a b", "/", "", "a//b", "é", "a/", "x" * 201)
        ),
    ],
)
def test_what_is_refused(more, where, code):
    """A line break in the folder would begin a new command for sftp, and one with an exclamation mark runs here."""
    raw = with_backup(**more)
    for name in [n for n, v in more.items() if v is None]:
        del raw["backup"][name]
    assert (where, code) in problems(raw)


@pytest.mark.parametrize("host", ["nas", "nas.example.com", "192.0.2.7", "2001:db8::7"])
@pytest.mark.parametrize("folder", ["routemox", "/srv/backup/routemox", "a.b/c-d_e"])
def test_what_is_accepted(host, folder):
    backup = load(with_backup(host=host, folder=folder)).backup
    assert (backup.host, backup.port, backup.folder, backup.host_key) == (host, 22, folder, THEIRS)


def test_off_after_install_and_nothing_is_needed_then():
    assert load(SITE).backup is None
    assert load({**SITE, "backup": {"enabled": False}}).backup is None


# ---- sending


def test_each_change_is_one_file_that_can_be_restored(pair):
    pair.a.off.send()
    assert len(pair.names()) == 1
    pair.edit(1001)
    pair.edit(1002)
    pair.a.off.send()
    assert len(pair.names()) == 3
    assert pair.names()[-1].startswith("routemox/routemox-000003-")
    assert settings.read(pair.machine.files[pair.names()[-1]]) == pair.a.raw
    assert settings.read(pair.machine.files[pair.names()[1]])["port_forwards"][0]["port"] == 1001


def test_nothing_is_sent_twice_and_sending_twice_does_no_harm(pair):
    pair.a.off.send()
    before = dict(pair.machine.files)
    pair.a.off.send()
    assert len(pair.machine.calls) == 1
    pair.a.off.send(again=True)
    assert len(pair.machine.calls) == 2 and pair.machine.files == before


def test_only_the_machine_with_the_key_that_was_compared_is_accepted(pair, monkeypatch):
    seen = {}
    machine = pair.machine

    def run(*command, **more):
        options = dict(w.split("=", 1) for w in command if "=" in w)
        seen.update(options, known=Path(options["UserKnownHostsFile"]).read_text())
        seen["command"] = command
        return machine(*command, **more)

    backup = load(with_backup(host="2001:db8::7", port=2222)).backup
    offsite.send(backup, pair.a.changes.folder, pair.a.changes.history.entries(), run)
    assert seen["known"] == f"[2001:db8::7]:2222 {THEIRS}\n"
    assert seen["StrictHostKeyChecking"] == "yes" and seen["HostKeyAlgorithms"] == "ssh-ed25519"
    assert seen["BatchMode"] == seen["IdentitiesOnly"] == "yes"
    assert seen["command"][:3] == ("sftp", "-F", "none") and seen["command"][-1] == "routemox@[2001:db8::7]"


def test_an_rsa_key_is_not_accepted_with_the_oldest_signature():
    assert "ssh-rsa" not in offsite.algorithms("ssh-rsa").split(",")


def test_after_a_time_without_the_other_machine_all_missed_copies_follow(pair):
    pair.a.off.send()
    pair.machine.said = "ssh: connect to host nas.example.com port 22: Connection timed out"
    for port in (1001, 1002, 1003):
        pair.edit(port)
        assert pair.a.off.send()["problem"] == "no-answer"
    assert len(pair.names()) == 1
    pair.machine.said = None
    state = pair.a.off.send()
    assert len(pair.names()) == 4 and not state.get("problem") and state["tries"] == 0


def test_the_other_router_knows_what_was_sent(pair):
    pair.edit(1001)
    pair.a.off.send()
    pair.active(pair.b)
    pair.b.off.send()
    assert len(pair.machine.calls) == 1
    assert pair.b.off.state(pair.b.changes.site().backup)["file"] == pair.names()[-1].split("/")[-1]


def test_if_it_does_not_know_it_sends_the_same_files_again(pair):
    pair.a.off.send()
    pair.b.up = False
    pair.edit_alone = pair.a.raw
    before = dict(pair.machine.files)
    pair.b.up = True
    (pair.b.changes.kept / offsite.NAME).unlink()
    pair.b.off.send()
    assert pair.machine.files == before


def test_after_a_failover_the_other_router_knows_what_never_arrived(pair):
    pair.machine.said = "Connection timed out"
    pair.edit(1001)
    pair.a.off.send()
    pair.edit(1002)
    pair.a.off.send()
    pair.active(pair.b)
    pair.machine.said = None
    pair.b.off.send()
    assert len(pair.names()) == 2


def test_the_other_router_hears_it_with_the_next_attempt_if_it_missed_the_first(pair):
    pair.machine.said = "Connection timed out"
    pair.edit(1001)
    pair.b.up = False
    pair.a.off.send()
    pair.b.up = True
    for port in (1002, 1003):
        pair.edit(port)
    pair.a.off.send()
    pair.active(pair.b)
    pair.machine.said = None
    pair.b.off.send()
    assert len(pair.names()) == 3


def test_with_a_full_disk_it_remembers_too(pair, monkeypatch):
    def full(file, data):
        if pair.a.changes.kept in file.parents:
            raise OSError(28, "full")
        write(file, data)

    write = offsite.write
    pair.a.changes.running.mkdir(parents=True, exist_ok=True)
    with monkeypatch.context() as now:
        now.setattr(offsite, "write", full)
        pair.machine.said = "Connection timed out"
        assert [pair.a.off.send()["tries"] for _ in range(3)] == [1, 2, 3]
        assert watching(pair, pair.a).problem() == "no-answer"
        pair.machine.said = None
        pair.a.off.send()
        pair.a.off.send()
        assert len(pair.machine.calls) == 4
    pair.edit(1001)
    pair.a.off.send()
    assert not (pair.a.changes.running / offsite.NAME).exists()


def test_sending_again_in_vain_is_tried_again_by_itself(pair):
    """Or a fault would stay for good, although nobody tries anymore."""
    pair.a.off.send()
    pair.machine.said = "Connection timed out"
    for _ in range(offsite.TELL_AFTER):
        pair.a.off.send(again=True)
    backup, ids = pair.a.changes.site().backup, pair.a.changes.history.ids()
    assert offsite.due(backup, pair.a.off.state(backup), ids, pair.clock() + 86400)
    pair.machine.said = None
    assert not pair.a.off.send().get("problem")
    assert not offsite.due(backup, pair.a.off.state(backup), ids, pair.clock() + 86400)


def test_the_files_are_made_in_memory_because_the_disk_may_be_full(pair):
    pair.a.off.send()
    [(_, given)] = pair.machine.calls
    [put] = [line for line in given.splitlines() if line.startswith("put")]
    assert Path(put.split('"')[1]).is_relative_to(pair.a.changes.running)


def test_the_list_of_what_was_sent_does_not_grow_without_end(pair):
    pair.a.off.send()
    first = pair.a.changes.history.ids()[0]
    pair.edit(1001)
    pair.a.off.send()
    for r in (pair.a, pair.b):
        (r.changes.history.folder / f"{first}.json").unlink()
    pair.edit(1002)
    pair.a.off.send()
    backup = pair.a.changes.site().backup
    for r in (pair.a, pair.b):
        assert set(r.off.state(backup)["sent"]) == set(r.changes.history.ids())


def test_a_new_place_gets_the_newest_settings_and_not_the_whole_history(pair):
    pair.edit(1001)
    pair.a.off.send()
    new = pair.a.raw
    new["backup"]["folder"] = "elsewhere"
    pair.a.changes.propose(new, "kim")
    pair.a.changes.confirm()
    pair.a.off.send()
    assert [n for n in pair.names() if n.startswith("elsewhere/")] == [n for n in pair.names() if "000003" in n]


@pytest.mark.parametrize(
    "given",
    [{}, {"to": "x", "sent": []}, {"to": "routemox@nas.example.com:22/routemox", "sent": "all"}, {"sent": ["x"]}],
)
def test_what_the_other_router_says_must_make_sense(pair, given):
    pair.b.off.hear(given)
    assert not (pair.b.changes.kept / offsite.NAME).exists()


@pytest.mark.parametrize(
    "said, code",
    [
        ("Host key verification failed.\nConnection closed", "other-key"),
        ("@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @", "other-key"),
        ("routemox@nas: Permission denied (publickey,password).", "refused"),
        ('dest open "routemox/x.yaml": Permission denied', "not-written"),
        ('write remote "x": Failure', "not-written"),
        ("ssh: Could not resolve hostname nas.example.com", "no-answer"),
        ("took too long", "no-answer"),
        ("", "no-answer"),
    ],
)
def test_what_went_wrong_has_a_code_with_words(said, code):
    assert offsite.problem(said) == code
    assert code in offsite.WORDS


def test_what_the_key_may_do_there():
    line = offsite.authorized(f"{THEIRS} routemox")
    options, kind, *_ = line.rsplit(" ", 2)[0], *line.rsplit(" ", 3)[1:]
    assert options.startswith('restrict,command="internal-sftp -p ') and kind == "ssh-ed25519"
    allowed = set(re.search(r"-p ([a-z,-]+)", line)[1].split(","))
    assert {"open", "write", "close", "mkdir"} <= allowed
    assert not allowed & {"read", "remove", "rmdir", "rename", "posix-rename", "readdir", "symlink", "setstat"}


# ---- when


def test_when_it_is_time():
    state, ids = {"sent": ["1"], "tries": 0}, ["1", "2"]
    assert offsite.due(1, state, ids, 100)
    assert not offsite.due(None, state, ids, 100)
    assert not offsite.due(1, state, ["1"], 100)
    for tries, wait in ((1, 60), (2, 300), (3, 1800), (4, 3600), (99, 3600)):
        failed = {**state, "tries": tries, "tried": 1000, "newest": "2"}
        assert offsite.due(1, {**failed, "newest": "1"}, ids, 1001)  # a new change
        assert not offsite.due(1, failed, ids, 1000 + wait - 1)
        assert offsite.due(1, failed, ids, 1000 + wait)
        assert offsite.due(1, failed, ids, 10)  # the clock went back


def watching(pair, router):
    changes = router.changes
    watch = SimpleNamespace(changes=changes, site=changes.site(), backup_again=0)
    watch.problem = lambda: live.Watch.backup_problem(watch)
    watch.look = lambda **mine: live.Watch.look_after_backup(
        watch, {"role": "MASTER", "unconfirmed": False, **mine}, pair.clock()
    )
    return watch


def test_the_watch_service_sends_from_the_active_router_only(pair, monkeypatch):
    started = []
    monkeypatch.setattr(live, "start", lambda what, seconds: started.append(what))
    watch = watching(pair, pair.a)
    watch.look(role="BACKUP")
    watch.look(unconfirmed=True)
    assert started == []
    watch.look()
    watch.look()  # it has only just been started
    assert started == ["send-backup"]
    pair.a.off.send()
    pair.clock.now += 60
    watch.look()
    assert started == ["send-backup"]
    assert "look_after_backup" in live.Watch.step.__code__.co_names
    watch.site = load(SITE)
    pair.clock.now += 60
    watch.look()
    assert started == ["send-backup"] and watch.problem() is None


def test_an_entry_that_cannot_be_read_does_not_start_it_again_and_again(pair, monkeypatch):
    started = []
    monkeypatch.setattr(live, "start", lambda what, seconds: started.append(what))
    pair.edit(1001)
    pair.a.off.send()
    history = pair.a.changes.history
    (history.folder / f"{history.ids()[0]}.json").rename(history.folder / "000009-0123456789ab.json")
    (history.folder / "000009-0123456789ab.json").write_text("{")
    assert "000009-0123456789ab" in history.ids()
    watch = watching(pair, pair.a)
    watch.look()
    assert started == []


def test_two_changes_with_the_same_number_have_two_names():
    one, two = (SimpleNamespace(number=3, at=f"2026-01-01T00:00:00.{ms}Z") for ms in ("001", "002"))
    assert offsite.file_name(one) != offsite.file_name(two)


def test_it_becomes_a_fault_only_after_several_attempts(pair):
    watch = watching(pair, pair.a)
    pair.machine.said = "Permission denied (publickey)."
    told = []
    for _ in range(offsite.TELL_AFTER):
        pair.a.off.send()
        told.append(watch.problem())
    assert told == [None] * (offsite.TELL_AFTER - 1) + ["refused"]
    log = timeline.Timeline("a", watch.site, pair.a.changes.running, pair.a.changes.kept, lambda: [], None)
    log.state = {}
    found = [log.faults(now, {"failed": [], "backup": "refused"}) for now in (100, 100 + timeline.FAULT_SECONDS)]
    [(_, kind, about)] = found[1]
    assert (kind, about) == ("fault", {"what": "backup"})
    assert "backup" in event_text.FAILED


# ---- the key, and both routers


def test_turning_it_on_gives_both_routers_the_same_key(tmp_path):
    pair = Pair(tmp_path, copy.deepcopy(SITE))
    for r in (pair.a, pair.b):
        r.changes.run = Machine()
    assert not set(change.BACKUP_KEY) & set(pair.a.changes.private())
    pair.a.changes.propose({**pair.a.raw, "backup": BACKUP}, "kim")
    pair.a.changes.confirm()
    for name in change.BACKUP_KEY:
        assert (pair.a.changes.folder / name).read_bytes() == (pair.b.changes.folder / name).read_bytes()
        assert name in pair.a.changes.private()
    pair.b.changes.catch_up()  # the first entry of the history
    assert pair.a.changes.digest() == pair.b.changes.digest()
    # off again: a router with an older version would not know these files
    pair.beat()
    pair.a.changes.propose({**pair.a.raw, "backup": {"enabled": False}}, "kim")
    pair.a.changes.confirm()
    assert not set(change.BACKUP_KEY) & set(pair.a.changes.private())


def test_a_key_that_was_shown_before_a_failover_counts(pair):
    """Somebody has given it to the other machine, and then the other router becomes active."""
    names = change.BACKUP_KEY
    shown = pair.a.changes.shared_key(names)
    pair.active(pair.b)
    assert pair.b.changes.shared_key(names) == shown
    assert pair.a.changes.shared_key(names) == shown


# ---- the page and the command


@pytest.fixture
def service(pair):
    return Service(pair)


def test_on_the_page(service, pair):
    for action in ("backup-key", "backup-host", "backup-now"):
        assert codes(service.ask(action, "viewer")) == {"not-allowed"}
    line = service.ask("backup-key")["ok"]["line"]
    assert line == service.ask("backup-key")["ok"]["line"]  # the key stays
    assert line.startswith("restrict,")
    shown = service.ask("backup-host", host="nas.example.com", port=22)["ok"]
    assert shown["key"] == THEIRS and shown["fingerprint"].startswith("SHA256:")
    pair.machine.shows = None
    assert codes(service.ask("backup-host", host="nas.example.com")) == {"no-host"}
    for wrong in ({}, {"host": "-x"}, {"host": "nas", "port": "x"}):
        assert service.ask("backup-host", **wrong)["problems"]
    done = service.ask("backup-now")["ok"]
    assert pair.machine.seconds < 20  # the page waits no longer
    assert (done["missing"], done["problem"], done["file"]) == (0, None, pair.names()[-1].split("/")[-1])
    pair.machine.said = "Permission denied (publickey)."
    done = service.ask("backup-now")["ok"]
    assert done["problem"] == "refused" and done["text"]
    assert service.ask("settings", "viewer")["ok"]["backup"]["problem"] == "refused"


def test_only_the_active_router_shows_the_key(pair):
    service = Service(pair)
    pair.active(pair.b)
    for action in ("backup-key", "backup-now"):
        assert codes(service.ask(action)) == {"not-active"}


def test_without_a_backup_there_is_nothing_to_send(tmp_path, raw):
    service = Service(Pair(tmp_path, raw))
    assert codes(service.ask("backup-now")) == {"no-backup"}
    assert service.ask("settings")["ok"]["backup"] == {}


def test_the_command(pair, monkeypatch):
    monkeypatch.setattr(__main__, "this_router", lambda: "a")
    monkeypatch.setattr(__main__.change, "Changes", lambda router: pair.a.changes)
    assert __main__.main(["send-backup"]) == 0
    assert len(pair.names()) == 1
    pair.edit(1001)
    pair.machine.said = "no"
    assert __main__.main(["send-backup"]) == 1
    assert json.loads((pair.a.changes.kept / offsite.NAME).read_text())["tries"] == 1
