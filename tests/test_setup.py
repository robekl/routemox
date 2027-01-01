"""What happens inside a new container, tried in an empty folder."""

import json
import os
import subprocess

import pytest

from routemox import generate, machine, settings, setup
from routemox.change import Changes


@pytest.fixture
def place(tmp_path, raw):
    """A folder that stands for the container's root, and a way to run the setup there."""
    (tmp_path / "etc/routemox").mkdir(parents=True)

    def go(router="a", chosen=False, **changes):
        (tmp_path / setup.SITE).write_text(settings.write({**raw, **changes}))
        ran = []

        def run(*command):
            ran.append(command)
            if command[:2] in (("systemctl", "enable"), ("systemctl", "disable")):
                # systemctl reports an error for a service without a file (measured, systemd 257). Only Routemox's own
                # can be without one here: the others come with Debian's packages.
                own = [name for name in command[2:] if name.startswith("routemox-")]
                if not all((tmp_path / "etc/systemd/system" / name).is_file() for name in own):
                    raise subprocess.CalledProcessError(1, command)

        setup.setup(router, tmp_path, run, chosen=chosen)
        return ran

    return tmp_path, go


def test_every_generated_file_is_put_in_place(place, site):
    root, go = place
    go("b")
    for path, text in generate.files(site, "b").items():
        assert (root / path.lstrip("/")).read_text() == text


def test_files_no_longer_wanted_are_removed(place):
    root, go = place
    go()
    assert (root / "etc/conntrackd/conntrackd.conf").exists()
    mine = root / "etc/systemd/network/99-mine.network"
    mine.write_text("")
    go(routers=1)
    assert not (root / "etc/conntrackd/conntrackd.conf").exists()
    assert mine.exists()


def verbs(ran):
    return {unit: c[1] for c in ran if c[0] == "systemctl" for unit in c[2:]}


def test_only_the_failover_steps_start_what_the_active_router_runs(place):
    _, go = place
    after = verbs(go())
    assert {after[s] for s in setup.ACTIVE_ONLY} == {"disable"}
    # would bring the internet side up on both routers at boot
    assert after["networking.service"] == "mask"


def test_a_router_on_its_own_copies_nothing(place):
    _, go = place
    assert verbs(go())["conntrackd.service"] == "enable"
    assert verbs(go(routers=1))["conntrackd.service"] == "disable"


def test_a_new_second_router_can_start_its_web_page_with_a_certificate_of_ones_own(place):
    """It gets that one from the other router, but only once it runs. nginx does not start without the files."""
    root, go = place
    tls = root / "etc/routemox/tls"
    tls.mkdir(parents=True)
    for end in ("crt", "key"):
        (tls / f"built-in.{end}").write_text(f"built-in {end}")
    go("b", web_page={"https": {"enabled": True, "certificate": "custom"}})
    assert [(tls / f"custom.{end}").read_text() for end in ("crt", "key")] == ["built-in crt", "built-in key"]
    assert (tls / "custom.key").stat().st_mode & 0o077 == 0
    for end in ("crt", "key"):
        (tls / f"custom.{end}").write_text(f"own {end}")
    go("b", web_page={"https": {"enabled": True, "certificate": "custom"}})
    assert [(tls / f"custom.{end}").read_text() for end in ("crt", "key")] == ["own crt", "own key"]


def test_and_with_a_name_of_its_own(place):
    root, go = place
    tls = root / "etc/routemox/tls"
    tls.mkdir(parents=True)
    for end in ("crt", "key"):
        (tls / f"built-in.{end}").write_text(f"built-in {end}\n")
    https = {"enabled": True, "certificate": "lets-encrypt", "name": "router.example.com", "terms_accepted": True}
    go("b", web_page={"https": https}, dns_provider={"service": "desec"})
    assert (tls / "lets-encrypt.pem").read_text() == "built-in crt\nbuilt-in key\n"


def test_an_existing_certificate_is_kept(place):
    root, go = place
    assert any(c[0] == "openssl" for c in go())
    files = [root / "etc/routemox/tls" / name for name in ("built-in.crt", "built-in.key")]
    for file in files:
        file.write_text("mine")
    assert not any(c[0] == "openssl" for c in go())
    for file in files:  # a power cut can leave an empty file, or none
        file.write_text("")
        assert any(c[0] == "openssl" for c in go())
        file.unlink()
        assert any(c[0] == "openssl" for c in go())
        file.write_text("mine")


def test_secrets_are_private(place):
    root, go = place
    go()
    for folder in ("tls", "secrets"):
        assert (root / "etc/routemox" / folder).stat().st_mode & 0o077 == 0


def test_setting_up_again_leaves_unchanged_files_alone(place, site):
    root, go = place
    go()
    paths = [root / p.lstrip("/") for p in generate.files(site, "a")]
    before = [p.stat().st_mtime_ns for p in paths]
    go()
    assert [p.stat().st_mtime_ns for p in paths] == before


def test_generated_files_can_be_read_by_the_programs_that_need_them(tmp_path):
    old = os.umask(0o077)
    try:
        machine.write(tmp_path / "file", b"")
    finally:
        os.umask(old)
    assert (tmp_path / "file").stat().st_mode & 0o777 == 0o644


@pytest.mark.parametrize(("text", "number"), [("102\n", 102), ("", None), ("x\n", None), (None, None)])
def test_a_router_knows_its_containers_number(tmp_path, text, number):
    file = tmp_path / "number"
    if text is not None:
        file.write_text(text)
    assert machine.container(file) == number


def test_a_full_disk_is_not_kept_full_by_half_a_file(tmp_path, monkeypatch):
    file = tmp_path / "file"
    machine.write(file, b"old")

    def full(_):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(machine.os, "fsync", full)
    with pytest.raises(OSError, match="28"):
        machine.write(file, b"new")
    assert [p.name for p in tmp_path.iterdir()] == ["file"]
    assert file.read_bytes() == b"old"


def test_a_new_router_starts_no_history_of_its_own(place):
    root, go = place
    go()
    assert Changes("a", root=root).history.ids() == []


def test_what_the_install_script_changes_goes_into_the_history(place):
    root, go = place
    go(routers=1)
    changes = Changes("a", root=root)
    changes.begin()
    go(routers=1)
    assert len(changes.history.ids()) == 1
    go()
    assert [e.kind for e in changes.history.entries()] == ["installed", "setup"]
    assert changes.history.newest().settings == changes.text()


@pytest.mark.parametrize("chosen", [True, False])
def test_older_settings_count_again_only_if_somebody_chose_them(place, chosen):
    """An update of a router that is behind brings them too, and must not make them count on both routers."""
    root, go = place
    go()
    changes = Changes("a", root=root)
    changes.begin()
    go(domain="other.test")
    for _ in range(2):  # the second time, they are the newest already
        go(chosen=chosen)
    entries = changes.history.entries()
    assert len(entries) == (3 if chosen else 2)
    assert (entries[-1].settings == changes.text()) is chosen


@pytest.mark.parametrize("same", [True, False])
def test_a_waiting_change_ends_when_the_install_script_brings_other_settings(place, same):
    root, go = place
    go()
    waiting = root / "var/lib/routemox/pending.json"
    text = Changes("a", root=root).text()
    waiting.write_text(json.dumps({"entry": {"settings": text if same else "other"}}))
    changes = Changes("a", root=root)
    changes.history.add(changes.history.next("older", "someone", "installed"))
    go()
    assert waiting.exists() == same
    # what nobody has confirmed yet is not in the history
    assert len(changes.history.ids()) == (1 if same else 2)


def test_a_file_is_on_the_list_before_it_is_there(tmp_path, monkeypatch):
    """Otherwise a power cut in between leaves a file that nothing ever removes."""
    real = setup.write

    def cut(path, data):
        if path.name == "new.conf":
            raise OSError
        real(path, data)

    monkeypatch.setattr(setup, "write", cut)
    with pytest.raises(OSError):
        setup.write_files({"/etc/new.conf": "x"}, tmp_path)
    assert "/etc/new.conf" in json.loads((tmp_path / setup.WRITTEN).read_text())


def test_a_service_that_only_another_version_knows_is_turned_off(place):
    """After going back to an older version. Its file may be gone already, which stops nothing."""
    root, go = place
    go()
    known = root / setup.KNOWN
    before = json.loads(known.read_text())
    assert "postfix.service" in before  # also one that is off
    known.write_text(json.dumps([*before, "from-the-future.service"]))
    ran = go()
    assert ("systemctl", "disable", "from-the-future.service") in ran
    assert json.loads(known.read_text()) == before
    assert not [c for c in go() if "from-the-future.service" in c]


def test_an_unknown_service_that_cannot_be_turned_off_does_not_stop_the_setup(place):
    root, go = place
    go()
    (root / setup.KNOWN).write_text(json.dumps(["from-the-future.service"]))

    def run(*command):
        if "from-the-future.service" in command:
            raise subprocess.CalledProcessError(1, command)

    setup.setup("a", root, run)
    assert "from-the-future.service" not in json.loads((root / setup.KNOWN).read_text())


def test_a_service_is_on_the_list_before_it_is_on(place):
    """After a power cut right behind that, an older version must still find it there."""
    root, go = place
    go()
    known = root / setup.KNOWN
    known.write_text(json.dumps(["from-the-past.service"]))
    seen = []

    def run(*command):
        if command[1] in ("enable", "disable"):
            seen.append(set(json.loads(known.read_text())) >= {"from-the-past.service", "unbound.service"})

    setup.setup("a", root, run)
    assert len(seen) == 3
    assert all(seen)


def test_a_service_of_routemox_without_a_file_is_turned_off_by_itself(place):
    """In one command with others, its error would look like a fault of theirs."""
    _, go = place
    assert "routemox-ssh.socket" in next(c for c in go() if c[:2] == ("systemctl", "enable"))
    ran = go(ssh={"enabled": False})
    assert ("systemctl", "disable", "routemox-ssh.socket") in ran
    others = next(c for c in ran if "ssh.service" in c)
    assert "routemox-ssh.socket" not in others
    assert ran.index(others) < next(i for i, c in enumerate(ran) if c[:2] == ("systemctl", "enable"))


def test_the_host_key_for_people_is_made_once(place):
    root, go = place
    assert [c[-1] for c in go() if c[0] == "ssh-keygen"] == [str(root / "etc/routemox/ssh/host-key")]
    private, public = (root / f"etc/routemox/ssh/host-key{end}" for end in ("", ".pub"))
    private.write_text("mine")
    public.write_text("mine")
    assert not any(c[0] == "ssh-keygen" for c in go())


def test_the_sockets_of_the_page_are_turned_on_and_not_its_programs(site):
    """The programs start with the first request, and would otherwise always run."""
    on = setup.services(site)[0]
    assert {"routemox-web.socket", "routemox-control.socket", "routemox-monitor.socket"} <= set(on)
    assert not {"routemox-web.service", "routemox-control.service", "routemox-monitor.service"} & set(on)
