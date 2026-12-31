"""What `./install update` and `./install back` do inside a container: the shell lines and update.sh, for real."""

import os
import re
import shutil
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from test_update import Hosts, routers

from routemox import generate, setup
from routemox.generate.services import GUARD_SECONDS, GUARD_UNIT
from routemox.installer import __main__ as install
from routemox.installer import plan, update


@pytest.fixture
def container(tmp_path):
    """A folder that stands for a container: an old version in use, a new one next to it, and programs that write down
    how they were called. `cut` ends the script with force when it calls its Nth program."""
    tools, commands = tmp_path / "tools", tmp_path / "commands"
    tools.mkdir()
    commands.mkdir()
    calls = tmp_path / "calls"
    count = f"n=$(($(cat {tmp_path}/count 2>/dev/null || echo 0) + 1)); echo $n >{tmp_path}/count; "
    count += f'if [ "$n" = "$(cat {tmp_path}/cut 2>/dev/null)" ]; then kill -9 $PPID; exit 1; fi'

    def tool(name, line, folder=tools):
        (folder / name).write_text(f"#!/bin/sh\n{line}\n")
        (folder / name).chmod(0o755)

    for name in ("mv", "ln", "rm", "install"):  # GNU's, as in Debian; on a Mac they have a g in front
        tool(name, f'{count}\nexec {shutil.which(f"g{name}") or shutil.which(name)} "$@"')
    tool("sync", count)
    tool("sleep", "exit 0")
    tool("systemctl", f'{count}\necho "systemctl $*" >>{calls}')
    script = Path(update.__file__).with_name("update.sh")
    here = tmp_path / "program"
    folders = {"old": f"{here}-0a", "new": f"{here}-1b", "newer": f"{here}-2c"}

    def version(name):
        folder = Path(folders[name])
        (folder / "sbin").mkdir(parents=True)
        (folder / "routemox/installer").mkdir(parents=True)
        (folder / "routemox/installer/update.sh").write_bytes(script.read_bytes())
        tool("routemox", f'{count}\necho "{name} $*" >>{calls}', folder / "sbin")

    version("old")
    here.symlink_to(folders["old"])
    (tmp_path / "site.yaml").write_text("first\n")
    (tmp_path / "site.yaml").chmod(0o600)

    # as the service gives it to the script
    seconds = dict(re.findall(r"^Environment=(ROUTEMOX_GUARD_SECONDS)=(\d+)$", GUARD_UNIT, re.M))

    class Container:
        path = tmp_path

        def run(self, name, *words, code=0):
            env = {**os.environ, "PATH": f"{tools}:{os.environ['PATH']}", "ROUTEMOX_FOLDER": str(here)}
            env |= {"ROUTEMOX_COMMANDS": str(commands), "ROUTEMOX_SETTINGS": str(tmp_path / "site.yaml"), **seconds}
            path = Path(folders.get(name, name)) / "routemox/installer/update.sh"
            done = subprocess.run(("sh", str(path), *words), env=env, capture_output=True, text=True, check=False)  # noqa: S603, S607
            assert code is None or done.returncode == code, done.stderr
            return done.returncode

        def use(self, name, code=0):
            return self.run(name, "use", folders[name], "b", code=code)

        def cut(self, number):
            (tmp_path / "count").write_text("0")
            (tmp_path / "cut").write_text(str(number))

        @property
        def calls(self):
            return calls.read_text().splitlines() if calls.exists() else []

        @property
        def current(self):
            return next(name for name, folder in folders.items() if str(here.readlink()) == folder)

        @property
        def there(self):
            return {name for name, folder in folders.items() if Path(folder).is_dir()}

        @property
        def previous(self):
            """The version to go back to, and the settings it had."""
            link = Path(f"{here}-previous")
            if not link.is_symlink():
                return None
            return next(n for n, f in folders.items() if str(link.readlink()) == f), (link / "site.yaml").read_text()

        @property
        def trial(self):
            return Path(f"{here}-old").is_symlink()

        folder = staticmethod(folders.get)
        make = staticmethod(version)
        shell = staticmethod(tool)
        environment = property(lambda self: {**os.environ, "PATH": f"{tools}:{os.environ['PATH']}"})

    return Container()


def test_a_new_version_is_on_trial_until_it_is_kept(container):
    container.make("new")
    container.use("new")
    assert (container.current, container.trial, container.there) == ("new", True, {"old", "new"})
    assert "new setup --router b" in container.calls
    assert any("start" in c and "routemox-guard" in c for c in container.calls)
    assert container.previous is None
    container.run(f"{container.path}/program", "finish")
    assert (container.current, container.trial, container.there) == ("new", False, {"old", "new"})


def test_the_version_before_is_kept_with_its_settings(container):
    here, site = f"{container.path}/program", container.path / "site.yaml"
    container.make("new")
    container.use("new")
    container.run(here, "finish")
    assert container.previous == ("old", "first\n")
    assert (Path(f"{here}-0a") / "site.yaml").stat().st_mode & 0o777 == 0o600
    site.write_text("second\n")
    container.make("newer")
    container.use("newer")
    container.run(f"{here}-old", "back")  # it was no good, so nothing about the version before changes
    container.run(here, "finish")
    assert (container.current, container.previous) == ("new", ("old", "first\n"))
    container.make("newer")
    container.use("newer")
    container.run(here, "finish")  # only one is kept
    assert (container.current, container.previous, container.there) == ("newer", ("new", "second\n"), {"new", "newer"})
    site.write_text("third\n")
    container.use("new")
    container.run(here, "finish")  # and the way back is open as well
    assert (container.current, container.previous) == ("new", ("newer", "third\n"))


def test_going_back(container):
    container.make("new")
    container.use("new")
    container.run(f"{container.path}/program-old", "back")
    assert (container.current, container.trial) == ("old", True)  # until it runs
    assert container.calls[-1] == "old setup --router b"
    container.run(f"{container.path}/program", "finish")
    assert (container.current, container.trial, container.there) == ("old", False, {"old"})
    assert container.previous is None


def test_only_the_version_that_was_checked_is_kept(container):
    """The guard may have gone back in the meantime."""
    here = f"{container.path}/program"
    container.make("new")
    container.use("new")
    container.run(f"{here}-old", "back")
    container.run(here, "finish", f"{here}-1b", code=1)
    assert container.current == "old"
    container.run(here, "finish")
    container.run(here, "finish", f"{here}-0a", code=1)  # not on trial any more


def test_tidying_up_that_fails_changes_nothing_about_the_result(container):
    here = f"{container.path}/program"
    container.make("new")
    container.use("new")
    container.shell("systemctl", "exit 1")
    container.run(here, "finish", f"{here}-1b")
    assert (container.current, container.trial) == ("new", False)


def test_a_guard_that_fails_is_told_apart_and_the_trial_stays_open(container):
    """systemd starts it again only after a failure."""
    container.make("new")
    container.use("new")
    container.shell("install", "exit 1")
    container.run(f"{container.path}/program-old", "guard", code=1)
    assert container.trial
    assert "systemctl reboot" not in container.calls


def test_the_guard_waits_as_long_when_the_other_version_does_not_say(tmp_path):
    """The service comes from the version on trial, and the script from the one before it."""
    script = plan.SOURCE / "routemox/installer/update.sh"
    (tmp_path / "sleep").write_text(f'#!/bin/sh\necho "$1" >{tmp_path}/waited\n')
    (tmp_path / "sleep").chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k != "ROUTEMOX_GUARD_SECONDS"}
    env |= {"PATH": f"{tmp_path}:{env['PATH']}", "ROUTEMOX_FOLDER": str(tmp_path / "program")}
    subprocess.run(("sh", str(script), "guard"), env=env, check=True)  # noqa: S603, S607
    assert (tmp_path / "waited").read_text() == f"{GUARD_SECONDS}\n"


def test_the_guard_is_there_when_it_is_needed(site):
    """Nobody notices a mistake here until an update is cut off."""
    file = generate.files(site, "a")[f"/etc/systemd/system/{setup.GUARD}"].splitlines()
    old = f"{update.PROGRAM}-old"
    assert f"ConditionPathExists={old}" in file
    assert f"ExecStart=/bin/sh {old}/{update.SCRIPT} guard" in file
    assert "Restart=on-failure" in file
    assert "WantedBy=multi-user.target" in file
    assert setup.GUARD in Path(update.__file__).with_name("update.sh").read_text()


def test_a_trial_always_has_a_guard(monkeypatch):
    """Even if the update was cut off just before it started one."""
    hosts = Hosts()
    monkeypatch.setattr(install, "Hosts", lambda **_: hosts)
    found = {r.container: r for r in routers()}
    found[198] = replace(found[198], trial=True)
    monkeypatch.setattr(update, "look", lambda hosts, host, guest: found[guest["id"]])
    assert install.main(["update", "--yes"]) == 1
    assert [(s.command[2], setup.GUARD in s.command) for s in hosts.steps] == [("198", True)]


def test_only_one_trial_at_a_time(container):
    container.make("new")
    container.use("new")
    container.make("newer")
    container.use("newer", code=1)
    container.run(f"{container.path}/program-old", "back")
    assert container.current == "old"


def test_the_guard_does_nothing_once_the_version_is_kept(container):
    container.make("new")
    container.use("new")
    container.run("new", "finish")
    before = container.calls
    container.run("new", "guard")
    assert container.calls == before


@pytest.mark.parametrize("fails", [None, "ln", "mv"])
def test_a_wrong_version_is_never_kept(container, fails):
    """Three versions, and a power cut or a full disk while the last trial ends."""
    here = f"{container.path}/program"
    for number in range(1, 30):
        for link in ("-previous", "-old", ".next", ""):
            Path(f"{here}{link}").unlink(missing_ok=True)
        for name in ("old", "new", "newer"):
            if name not in container.there:
                container.make(name)
            (Path(container.folder(name)) / "site.yaml").write_text(name)
        Path(here).symlink_to(container.folder("new"))
        Path(f"{here}-previous").symlink_to(container.folder("old"))
        (container.path / "site.yaml").write_text("new")
        container.cut(0)
        container.use("newer")
        if fails:
            real = (container.path / "tools" / fails).read_text()
            container.shell(fails, "exit 1")
        container.cut(0 if fails else number)
        code = container.run(here, "finish", code=None)
        container.cut(0)
        if fails:
            (container.path / "tools" / fails).write_text(real)
            assert (code, container.current, container.trial, container.previous) == (0, "newer", False, None)
            return
        if container.trial:
            container.run(f"{here}-old", "guard")
            assert container.current == "new"
            assert container.previous in (("old", "old"), ("new", "new"))  # the second one means: none
        else:
            assert (container.current, container.previous) == ("newer", ("new", "new"))
        if code == 0:
            assert number > 3
            return
    raise AssertionError("it never got to the end")


@pytest.mark.parametrize("what", ["use", "back", "finish"])
def test_power_cuts_at_any_moment(container, what):
    """Whatever moment it is, a complete version is in place, and the guard ends the trial."""
    for number in range(1, 30):
        for name in ("new", "old"):
            if name not in container.there:
                container.make(name)
        (container.path / "program-old").unlink(missing_ok=True)
        (container.path / "program.next").unlink(missing_ok=True)
        (container.path / "program").unlink()
        (container.path / "program").symlink_to(f"{container.path}/program-0a")
        container.cut(0)
        if what != "use":
            container.use("new")
        container.cut(number)
        if what == "use":
            code = container.use("new", code=None)
        else:
            code = container.run(f"{container.path}/program{'-old' if what == 'back' else ''}", what, code=None)
        assert container.current in container.there
        container.cut(0)
        if container.trial:
            container.run(f"{container.path}/program-old", "guard")
            assert container.calls[-1] == "systemctl reboot"
            assert container.current == "old"
        assert not container.trial
        assert container.current in container.there
        assert container.previous is None or container.previous[1] == "first\n"  # whatever is kept is complete
        if code == 0:
            assert number > 3
            return
    raise AssertionError("it never got to the end")


def line(steps, title_part=None, index=0):
    """The shell text of one step."""
    return steps[index].command[-1]


def shell(container, text, answers):
    """Run it with a `routemox` that gives these answers, one after the other. Returns (exit code, how often asked)."""
    asked = container.path / "asked"
    asked.write_text("")
    cases = "\n".join(f"{i}) echo '{a[0]}'; exit {a[1]};;" for i, a in enumerate(answers, 1))
    last = f"*) echo '{answers[-1][0]}'; exit {answers[-1][1]};;"
    container.shell("answer", f"echo x >>{asked}\ncase $(grep -c x {asked}) in\n{cases}\n{last}\nesac")
    text = text.replace(update.COMMAND, "answer")
    done = subprocess.run(("sh", "-c", text), env=container.environment, capture_output=True, check=False)  # noqa: S603, S607
    return done.returncode, len(asked.read_text().split())


NO, MOVED, TAKEN = ("REFUSED\nfailing: x", 1), ("MOVED", 0), ("TAKEN-BACK", 1)
IDLE_NOW = ("REFUSED\nnot-active: x", 1)


@pytest.mark.parametrize(
    "answers, code, asked", [([NO, NO, MOVED], 0, 3), ([MOVED], 0, 1), ([TAKEN], 1, 1), ([NO], 1, update.READY_SECONDS)]
)
def test_handing_over_waits_but_asks_only_once_for_the_move_itself(container, answers, code, asked):
    a, b = routers()
    assert shell(container, line(update.move(a, b)), answers) == (code, asked)


@pytest.mark.parametrize("answer, code", [(MOVED, 0), (IDLE_NOW, 0), (NO, 1), (TAKEN, 1)])
def test_handing_back_is_done_when_the_role_has_moved_already(container, answer, code):
    a, b = routers()
    assert shell(container, line(update.move_back(b, a)), [answer]) == (code, 1)


def test_a_service_that_keeps_crashing_does_not_count_as_running(container):
    good, bad = ("", 0), ("", 1)
    assert shell(container, plan.steady(), [bad, bad, good]) == (0, 2 + plan.STEADY)
    # each look takes as long as one at a page that does not answer
    container.shell("date", f"echo x >>{container.path}/looks\necho $(( $(grep -c x {container.path}/looks) * 15 ))")
    code, asked = shell(container, plan.steady(), [good, good, good, bad] * 40)
    assert code == 1 and asked <= plan.STEADY_SECONDS / 15
    assert plan.STEADY_SECONDS <= GUARD_SECONDS / 4


@pytest.mark.parametrize(
    "state, reboot, started, code", [("running", 0, False, 0), ("stopped", 1, True, 0), ("running", 1, False, 1)]
)
def test_a_container_that_stayed_off_is_started(container, state, reboot, started, code):
    log = container.path / "pct"
    text = f'echo "$1" >>{log}; case $1 in reboot) exit {reboot};; status) echo "status: {state}";; esac'
    container.shell("pct", text)
    step = update.restart(routers()[0])[0]
    assert step.whole  # Ctrl+C waits for it, or the router could stay off
    command = step.command
    done = subprocess.run(command, env=container.environment, capture_output=True, check=False)  # noqa: S603
    assert ("start" in log.read_text().split()) is started
    assert done.returncode == code


@pytest.mark.parametrize("good", [True, False])
def test_the_new_version_itself_checks_the_settings(tmp_path, monkeypatch, good):
    """Unpack the real file, and run the real check with what was in it."""
    monkeypatch.setattr(update, "PROGRAM", str(tmp_path / "routemox"))
    monkeypatch.setattr(plan, "PROGRAM", str(tmp_path / "routemox"))
    unpack, packages, check = update.prepare(routers()[0], update.mine())
    subprocess.run(unpack.command[4:], input=unpack.stdin, check=True)  # noqa: S603
    assert Path(packages.command[5]).is_file()
    site = tmp_path / "site.yaml"
    site.write_text((Path(__file__).parent / "data/site.yaml").read_text() if good else "networks: 5\n")
    words = [w.replace(update.SITE, str(site)).replace("python3", sys.executable) for w in check.command[4:]]
    done = subprocess.run(words, cwd=tmp_path, capture_output=True, check=False)  # noqa: S603
    assert (done.returncode == 0) is good


@pytest.mark.parametrize("over", [False, True])
def test_a_second_update_never_touches_the_version_in_use(container, monkeypatch, over):
    """Two people looked at the same time, and the first one's update is on trial, or over."""
    program = container.path / "program"
    monkeypatch.setattr(update, "PROGRAM", str(program))
    monkeypatch.setattr(plan, "PROGRAM", str(program))
    unpack = update.prepare(routers()[1], update.mine())[0]

    def copy():
        done = subprocess.run(unpack.command[4:], input=unpack.stdin, env=container.environment, check=False)  # noqa: S603
        return done.returncode

    assert copy() == 0  # nobody uses it yet, so a copy that was cut off can be replaced
    assert copy() == 0
    new = Path(update.mine().folder)
    program.unlink()
    program.symlink_to(new)
    if not over:
        Path(f"{program}-old").symlink_to(container.folder("old"))
    (new / "in-use").touch()
    assert copy() != 0
    assert (new / "in-use").exists()
    (new / "BUILD").write_text("")  # after a power cut. Then the same version repairs it, but not during a trial
    assert (copy() == 0) is over
    assert ((new / "BUILD").read_text().strip() == update.mine().build) is over
    assert (new / "in-use").exists()


def test_the_version_to_go_back_to_is_not_replaced_during_a_trial(container, monkeypatch):
    program = container.path / "program"
    monkeypatch.setattr(update, "PROGRAM", str(program))
    monkeypatch.setattr(plan, "PROGRAM", str(program))
    unpack = update.prepare(routers()[1], update.mine())[0]
    old = Path(update.mine().folder)
    (old / "in-use").mkdir(parents=True)
    Path(f"{program}-old").symlink_to(old)
    done = subprocess.run(unpack.command[4:], input=unpack.stdin, env=container.environment, check=False)  # noqa: S603
    assert done.returncode != 0
    assert (old / "in-use").exists()


@pytest.mark.parametrize("trial", [True, False])
def test_going_back_uses_the_old_versions_own_script(container, monkeypatch, trial):
    monkeypatch.setattr(update, "PROGRAM", str(container.path / "program"))
    if trial:
        container.make("new")
        container.use("new")
    text = line(update.back(routers()[1]))
    env = {**container.environment, "ROUTEMOX_FOLDER": str(container.path / "program")}
    env["ROUTEMOX_COMMANDS"] = str(container.path / "commands")
    subprocess.run(("sh", "-c", text), env=env, check=True)  # noqa: S603, S607
    assert (container.current, container.trial) == ("old", trial)


def test_a_build_changes_with_every_file(monkeypatch, tmp_path):
    before = plan.build()
    assert before == plan.build()
    source = tmp_path / "source"
    (source / "routemox").mkdir(parents=True)
    (source / "VERSION").write_text("1\n")
    (source / "routemox/x.py").write_text("1")
    monkeypatch.setattr(plan, "SOURCE", source)
    plan.program.cache_clear()
    one = plan.build()
    (source / "routemox/x.py").write_text("2")
    plan.program.cache_clear()
    assert len({before, one, plan.build()}) == 3
    plan.program.cache_clear()  # for the other tests
