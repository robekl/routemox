"""The one part of the lab that needs no router: the file with the names of someone's own host."""

import json
import re
import runpy
import subprocess
import sys
from unittest import mock

import pytest

from routemox.installer import plan


@pytest.fixture
def names(tmp_path):
    """What lab/names.py makes of a file with this text, or without one."""
    found = runpy.run_path(str(plan.SOURCE / "lab/names.py"))

    def read(text=None):
        file = tmp_path / "lab.json"
        if text is not None:
            file.write_text(text)
        found["mine"].__globals__["MINE"] = file
        return found["mine"]()

    return read, found["answers"]


def test_two_hosts_get_a_router_each(names):
    read, answers = names
    mine = read(json.dumps({"host": "pve1", "other": "pve2", "bridge": "vmbr0", "storage": "local-zfs"}))
    assert [p["host"] for p in answers(3, mine)["places"]] == ["pve1", "pve2"]
    assert [p["host"] for p in answers(2, mine)["places"]] == ["pve1", "pve1"]


def test_real_routers_in_the_same_cluster_are_noticed(tmp_path):
    found = runpy.run_path(str(plan.SOURCE / "lab/names.py"))
    a, b = found["ROUTERS"].values()
    guests = {
        ("one", a): "tags: routemox\n",
        ("two", b): "tags: routemox\n",
        ("one", 1020): "hostname: x\ntags: home;routemox\n",
        ("two", 1021): "hostname: x\n\n[before]\ntags: routemox\n",  # only a snapshot has the tag
        ("two", 1022): "tags: routemox-lab\n",
    }
    for (host, number), text in guests.items():
        file = tmp_path / host / "lxc" / f"{number}.conf"
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)
    assert found["strangers"](tmp_path) == {1020: "one"}


def test_every_call_of_the_install_script_that_changes_routers_names_them():
    """Without that, a test could change the real routers of the same cluster."""
    calls = []
    for file in (plan.SOURCE / "lab").glob("*.py"):
        text = file.read_text()
        if "strangers()" not in text or file.name == "names.py":  # again.py refuses to run beside others
            calls += re.findall(r'"(?:update|back|connect|disconnect)", "--yes"[^)]*\)', text)
    assert calls and all("*OURS" in call for call in calls)


def test_making_a_router_again_is_refused_beside_real_ones(monkeypatch):
    monkeypatch.syspath_prepend(str(plan.SOURCE / "lab"))
    with mock.patch.dict(sys.modules):  # other tests may have found the folder under the name of the file lab/lab.py
        sys.modules.pop("lab", None)
        again = runpy.run_path(str(plan.SOURCE / "lab/again.py"))
    known = again["main"].__globals__
    known.update(strangers=lambda: {1020: "one"}, mine=lambda: {"other": "two"}, Lab=lambda _: pytest.fail("it began"))
    monkeypatch.setattr(sys, "argv", ["again.py", "two", "b"])
    with pytest.raises(SystemExit) as refused:
        again["main"]()
    assert "1020" in str(refused.value)


@pytest.mark.parametrize(
    "text",
    [
        None,
        "{",
        "5",
        "null",
        '"x"',
        '["host"]',
        '{"host": null, "other": "pve2", "bridge": "vmbr0", "storage": "x"}',
        '{"host": "pve1", "bridge": "vmbr0", "storage": "local-zfs"}',
    ],
)
def test_a_file_that_is_missing_damaged_or_incomplete_is_said_plainly(names, text):
    read, answers = names
    with pytest.raises(SystemExit) as error:
        answers(3, read(text))
    assert isinstance(error.value.code, str)  # a sentence, and not a traceback


def test_the_broken_versions_for_the_update_test_can_still_be_made():
    # a process of its own: in this one, "lab" may be the folder and not lab/lab.py
    ask = (sys.executable, "-B", "-c", "import json, update; print(json.dumps(update.BREAK))")
    done = subprocess.run(ask, cwd=plan.SOURCE / "lab", capture_output=True, text=True, check=True)  # noqa: S603
    broken = json.loads(done.stdout)
    assert broken
    for file, there, _ in broken.values():
        assert (plan.SOURCE / file).read_text().count(there) == 1


def test_what_has_no_vlan_tag_gets_one_in_every_tunnel_before_the_tunnel_is_on():
    ask = "import json, hosts; print(json.dumps([[s.command for s in hosts.tunnels('h', 'm', 't')], hosts.TUNNELS]))"
    done = subprocess.run(  # noqa: S603
        (sys.executable, "-B", "-c", ask), cwd=plan.SOURCE / "lab", capture_output=True, text=True, check=True
    )
    commands, networks = json.loads(done.stdout)
    commands = [" ".join(c) for c in commands]
    assert networks
    for network in networks:
        steps = (
            f"ip link set {network}-x master {network}",  # which gives it VLAN 1 without a tag
            f"ip link set {network} type bridge vlan_filtering 1",
            f"bridge vlan add dev {network}-x vid 1 pvid",
            f"ip link set {network}-x up",
        )
        places = [commands.index(step) for step in steps]
        assert places == sorted(places)
    ours = {name for network in networks for name in (network, f"{network}-x")}
    for c in commands:
        names = set(re.findall(r"(?:link add |link set |master |dev |conf\.)([\w-]+)", c))
        assert names and names <= ours  # nothing of the host itself


def test_joining_again_repairs_what_an_older_version_joined():
    ask = """
import json, sys, hosts
class Joined:
    here, facts = "one", {"one": {"cluster": {"one": "192.0.2.1", "two": "192.0.2.2"}}}
    def add(self, name): return name
    def output(self, host, command): return " ".join(n for w in hosts.TUNNELS for n in (w, hosts.tunnel(w)))
hosts.Hosts, sys.argv = Joined, ["hosts.py", "join", "two"]
hosts.carry_out = lambda steps, _: print(json.dumps([(s.host, s.command) for s in steps]))
hosts.main()
print(json.dumps([(h, s.command) for h in ("one", "two") for w in hosts.TUNNELS for s in hosts.tags(h, w)]))
"""
    done = subprocess.run(  # noqa: S603
        (sys.executable, "-B", "-c", ask), cwd=plan.SOURCE / "lab", capture_output=True, text=True, check=True
    )
    steps, wanted = map(json.loads, done.stdout.splitlines())
    assert steps == wanted
    assert steps
