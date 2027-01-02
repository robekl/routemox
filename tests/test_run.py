"""Only one ./install changes a host at a time. The lock is real; only flock(1) is replaced, which a Mac lacks."""

import os
import signal
import subprocess
import sys
import time

import pytest

from routemox.installer import plan, run

FLOCK = f"""#!{sys.executable}
import fcntl, os, signal, subprocess, sys
words = sys.argv[1:]
if words[0] == "-u":
    fcntl.flock(int(words[1]), fcntl.LOCK_UN)
elif words[0] == "-s":  # -s -o FILE COMMAND
    with open(words[2]) as file:
        signal.alarm(5)  # a test must not wait for ever
        fcntl.flock(file, fcntl.LOCK_SH)
        signal.alarm(0)
        sys.exit(subprocess.run(words[3:]).returncode)
else:  # -n -E CODE NUMBER
    try:
        fcntl.flock(int(words[3]), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        sys.exit(int(words[2]))
"""


@pytest.fixture
def host(tmp_path, monkeypatch):
    """host({name: folder}) is an ./install that runs on the host `here`; a folder stands for a machine."""
    script = run.HOLD
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "flock").write_text(FLOCK)
    (tools / "flock").chmod(0o755)
    monkeypatch.setenv("PATH", str(tools), prepend=":")
    made, looked = [], []

    def make(name, folder=None):
        folder = tmp_path / (folder or name)
        folder.mkdir(exist_ok=True)
        (folder / "machine-id").write_text(f"id-{folder.name}\n")
        text = hosts.script.replace("/etc/machine-id", f"{folder}/machine-id")
        return text.replace(run.LOCK, f"{folder}/lock").replace(run.STEPS, f"{folder}/steps")

    def hosts(names, alone=True):
        places = {name: make(name, folder) for name, folder in names.items()}

        class Local(run.Hosts):
            def hold(self, name, prefix):
                monkeypatch.setattr(run, "HOLD", places[prefix[-1] if prefix else "here"])
                super().hold(name, ())

            def look(self, prefix):
                looked.append(len(self.held))
                name = prefix[-1] if prefix else "here"
                return {"node": name, "machine": f"id-{names[name] or name}", "cluster": {}}

        looked.clear()
        monkeypatch.setattr(run, "ssh", lambda address, node=None: (address,))
        found = Local(alone=alone)
        made.append(found)
        return found

    hosts.script, hosts.looked = script, looked
    yield hosts
    for h in made:
        end(h)


def end(hosts):
    """What happens to the locks when the script ends in any way: their input ends.
    The pipe becomes /dev/null and is not closed, because the thread of `beat` may be writing to it at this moment."""
    for _, lock in hosts.held:
        with open(os.devnull, "wb") as nothing:  # noqa: PTH123
            os.dup2(nothing.fileno(), lock.stdin.fileno())
        lock.wait(10)


def test_a_second_install_for_the_same_host_is_refused_until_the_first_has_ended(host):
    first = host({"here": None})
    with pytest.raises(run.Busy):
        host({"here": None})
    end(first)
    host({"here": None})


def test_the_other_host_counts_too(host):
    first = host({"here": "one", "other": "two"})
    first.add("other")
    third = host({"here": "three", "other": "two"})
    with pytest.raises(run.Busy):
        third.add("other")


def test_a_host_with_two_names_does_not_wait_for_itself(host):
    hosts = host({"here": "one", "again": "one"})
    assert hosts.add("again") == "here"


def test_who_only_looks_needs_no_lock_and_takes_none(host):
    first = host({"here": None})
    host({"here": None}, alone=False)
    end(first)
    host({"here": None}, alone=False)
    host({"here": None})


def test_a_lock_ends_when_nothing_is_heard_any_more(host, monkeypatch):
    host.script = host.script.replace(f"-t {run.SILENT_SECONDS}", "-t 1")
    monkeypatch.setattr(run, "BEAT_SECONDS", 0.3)
    alive = host({"here": "one"})
    monkeypatch.setattr(run, "beat", lambda lock: None)
    silent = host({"here": "two"})
    deadline = time.monotonic() + 10
    while silent.held[0][1].poll() is None and time.monotonic() < deadline:
        time.sleep(0.05)
    assert silent.held[0][1].poll() is not None
    assert alive.held[0][1].poll() is None


def test_the_lock_comes_before_the_first_look_at_each_host(host):
    host({"here": "one", "other": "two"}).add("other")
    assert host.looked == [1, 2]


def test_who_is_there_is_said(host):
    first = host({"here": None})
    with pytest.raises(run.Busy) as busy:
        host({"here": None})
    name, who = busy.value.args
    assert name and str(os.getpid()) in who
    assert first.held


def step(*command):
    return plan.Step("here", "", ("sh", "-c", *command))


def test_no_step_runs_once_the_lock_is_lost(host, tmp_path, monkeypatch):
    hosts = host({"here": "one"})
    monkeypatch.setattr(run, "STEPS", str(tmp_path / "one/steps"))
    hosts.prefixes = {"here": ()}
    with (tmp_path / "log").open("wb") as log:
        assert hosts.run(step(f"touch {tmp_path}/first"), log)
        assert not hosts.run(step("exit 3"), log)
        end(hosts)
        assert not hosts.run(step(f"touch {tmp_path}/second"), log)
    assert (tmp_path / "first").exists() and not (tmp_path / "second").exists()


def test_a_step_that_goes_on_after_the_script_has_ended_still_counts(host, tmp_path):
    """As on another host after Ctrl+C: ssh ends here, and the command goes on there."""
    end(host({"here": "one"}))
    left = subprocess.Popen(  # noqa: S603
        (str(tmp_path / "tools/flock"), "-s", "-o", str(tmp_path / "one/steps"), "sh", "-c", "echo; read x"),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    left.stdout.readline()
    with pytest.raises(run.Busy) as busy:
        host({"here": "one"})
    assert busy.value.args[1] != f"{run.platform.node()}, process {os.getpid()}"  # that one has ended
    left.communicate(b"\n")
    host({"here": "one"})


@pytest.mark.parametrize("root", [True, False])
def test_without_a_lock_only_someone_who_can_change_nothing_goes_on(host, monkeypatch, root):
    monkeypatch.setattr(run.os, "geteuid", lambda: 0 if root else 501)
    host.script = host.script.replace("exec 8", "exec 7</no/such/file 8")
    if root:
        with pytest.raises(subprocess.CalledProcessError):
            host({"here": "one"})
    else:
        assert host({"here": "one"}).held == []


def test_a_host_that_does_not_know_its_number_is_locked_too(host, tmp_path):
    host.script = host.script.replace("cat /etc/machine-id", "true")
    host({"here": "one"})
    with pytest.raises(run.Busy):
        host({"here": "one"})


def test_ctrl_c_does_not_reach_the_lock(host):
    (_, lock) = host({"here": None}).held[0]
    assert os.getpgid(lock.pid) != os.getpgid(0)


@pytest.fixture
def alone(host, tmp_path, monkeypatch):
    hosts = host({"here": "one"})
    monkeypatch.setattr(run, "STEPS", str(tmp_path / "one/steps"))
    hosts.prefixes = {"here": (), "there": ("sh", "-c")}  # in place of ssh, which also gets one line
    return hosts


PROGRAM = """
import signal, sys
from routemox.installer import __main__ as install, plan, run
folder, whole, sent, ignored = sys.argv[1], sys.argv[2] == "True", int(sys.argv[3]), sys.argv[4] == "True"
signal.signal(sent, signal.SIG_IGN if ignored else signal.SIG_DFL)  # whatever these tests were started with
# as in the background of a script, unless it is sent
signal.signal(signal.SIGINT, signal.default_int_handler if sent == signal.SIGINT else signal.SIG_IGN)
class Hosts(run.Hosts):
    def __init__(self, **_):
        self.alone, self.held, self.running, self.stopping, self.prefixes = False, [], {}, False, {"here": ()}
def update(args, hosts, questions):
    steps = [
        plan.Step("here", "", ("sh", "-c", f"echo >{folder}/begun; sleep 1; echo >{folder}/ended"), whole=whole),
        plan.Step("here", "", ("touch", f"{folder}/next")),
    ]
    return 0 if install.carry_out(steps, hosts) else 1
install.Hosts, install.renew = Hosts, update
sys.exit(install.main(["update"]))
"""


@pytest.mark.parametrize(
    "sent, ignored, whole, ended, code",
    [
        (signal.SIGINT, False, False, False, 1),
        (signal.SIGINT, False, True, True, 1),
        (signal.SIGHUP, False, False, False, 1),  # the terminal closes
        (signal.SIGHUP, True, False, True, 0),  # with nohup
        (signal.SIGTERM, False, True, True, 1),
    ],
)
def test_ctrl_c_ends_a_step_unless_it_must_not_be_left_half_done(tmp_path, sent, ignored, whole, ended, code):
    """In a program of its own: only that can get a real signal."""
    words = (tmp_path, whole, int(sent), ignored)
    process = subprocess.Popen(  # noqa: S603
        (sys.executable, "-B", "-c", PROGRAM, *map(str, words)), cwd=plan.SOURCE, stdout=subprocess.DEVNULL
    )
    end_at = time.monotonic() + 10
    while not (tmp_path / "begun").exists() and time.monotonic() < end_at:
        time.sleep(0.02)
    process.send_signal(sent)
    assert process.wait(10) == code
    time.sleep(0 if ended else 1.2)  # it does not go on by itself either
    assert (tmp_path / "ended").exists() is ended
    assert (tmp_path / "next").exists() is (code == 0)


@pytest.mark.parametrize("whole", [False, True])
def test_a_step_that_is_only_just_starting_is_ended_too(alone, tmp_path, whole):
    before = signal.signal(signal.SIGINT, signal.default_int_handler)  # it may be ignored here, and then the step would
    alone.stop()
    with (tmp_path / "log").open("wb") as log:
        assert alone.run(plan.Step("here", "", ("sleep", "0.5"), whole=whole), log) is whole
    signal.signal(signal.SIGINT, before)


def test_a_step_that_can_go_on_by_itself_keeps_the_lock_until_it_has_ended(alone, tmp_path, monkeypatch):
    seen = []

    class Seen(subprocess.Popen):
        def __init__(self, command, **more):
            seen.append(command)
            super().__init__(command, **more)

    monkeypatch.setattr(run.subprocess, "Popen", Seen)
    for where, whole in (("here", False), ("here", True), ("there", False)):
        with (tmp_path / "log").open("wb") as log:
            assert alone.run(plan.Step(where, "", ("true",), whole=whole), log)
    there = f"umask 022; flock -s -o {run.STEPS} true"
    assert seen == [("true",), ("flock", "-s", "-o", run.STEPS, "true"), ("sh", "-c", there)]


@pytest.mark.parametrize("where", ["here", "there"])
def test_what_a_step_makes_can_be_opened_by_others_whatever_umask_the_person_has(alone, tmp_path, where):
    if where == "there":  # a sign-in there begins with the umask of that host
        alone.prefixes["there"] = ("sh", "-c", 'umask 077; eval "$1"', "sh")
    before = os.umask(0o077)
    try:
        with (tmp_path / "log").open("wb") as log:
            assert alone.run(plan.Step(where, "", ("mkdir", str(tmp_path / "first"))), log)
        alone.output(where, ("mkdir", str(tmp_path / "second")))
    finally:
        os.umask(before)
    assert [(tmp_path / name).stat().st_mode & 0o777 for name in ("first", "second")] == [0o755] * 2


@pytest.mark.parametrize("handler, apart", [(signal.default_int_handler, False), (lambda *_: None, True)])
def test_a_question_gets_ctrl_c_only_if_the_script_does(alone, handler, apart):
    before = signal.signal(signal.SIGINT, handler)
    try:
        group = alone.output("here", (sys.executable, "-c", "import os; print(os.getpgid(0))"))
    finally:
        signal.signal(signal.SIGINT, before)
    assert (int(group) != os.getpgid(0)) is apart


def test_silence_is_noticed_here_before_the_other_host_lets_go(monkeypatch):
    assert 2 * run.BEAT_SECONDS < run.SILENT_SECONDS
    interval, count = (int(word.split("=")[1]) for word in run.ALIVE if "=" in word)
    assert interval * (count + 1) < run.SILENT_SECONDS
    asked = []

    class Ssh(subprocess.Popen):
        def __init__(self, command, **more):
            asked.append(command)
            super().__init__(("sh", "-c", "echo; echo held; cat"), **more)

    monkeypatch.setattr(run.subprocess, "Popen", Ssh)
    hosts = run.Hosts.__new__(run.Hosts)
    hosts.alone, hosts.held = True, []
    hosts.hold("other", ("ssh", "root@other"))
    end(hosts)
    assert asked[0][:-1] == ("ssh", *run.ALIVE, "root@other")


def test_a_host_that_cannot_be_reached_is_an_error(host, monkeypatch):
    monkeypatch.setattr(run, "HOLD", "exit 255")
    monkeypatch.setattr(run.os, "geteuid", lambda: 0)
    hosts = run.Hosts.__new__(run.Hosts)
    hosts.alone, hosts.held = True, []
    with pytest.raises(subprocess.CalledProcessError):
        hosts.hold("other", ())
