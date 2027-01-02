"""The one part of the lab that needs no router: the file with the names of someone's own host."""

import importlib
import ipaddress
import json
import re
import runpy
import subprocess
import sys
from unittest import mock

import pytest

from routemox import settings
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


# ---- the lab has what its tests need


@pytest.fixture
def scripts(monkeypatch):
    """The lab's own modules, which import each other by name."""
    monkeypatch.syspath_prepend(str(plan.SOURCE / "lab"))
    with mock.patch.dict(sys.modules):
        for name in ("lab", "names", "drill", "changes", "ready", "run", "blocks"):
            sys.modules.pop(name, None)
        yield {name: importlib.import_module(name) for name in ("lab", "ready", "run", "blocks")}


def test_every_script_of_the_lab_is_a_test_that_can_be_run_and_is_described(scripts):
    run = scripts["run"]
    assert {f.stem for f in (plan.SOURCE / "lab").glob("*.py")} == set(run.TESTS) | run.NO_TESTS
    described = re.findall(r"^\| `(\w+)\.py` \|", (plan.SOURCE / "docs/lab.md").read_text(), re.M)
    assert sorted(described) == sorted(run.TESTS)


def test_the_provider_has_a_way_to_every_block_that_it_may_hand_out(scripts):
    """A block without one looks like a router that does not work."""
    lab = scripts["lab"]
    [subnet] = json.loads(lab.PROVIDER_FILES["/etc/kea/kea-dhcp6.conf"])["Dhcp6"]["subnet6"]
    blocks = [f"{p['prefix']}/{p['prefix-len']}" for p in subnet["pd-pools"]]
    blocks += [prefix for r in subnet["reservations"] for prefix in r["prefixes"]]
    service = lab.PROVIDER_FILES["/etc/systemd/system/lab.service"]
    ways = [ipaddress.ip_network(w) for w in re.findall(r"ip route replace (\S+) via", service)]
    for block in map(ipaddress.ip_network, blocks):
        assert any(block.subnet_of(way) for way in ways), block


@pytest.mark.parametrize(
    ("code", "printed", "passed"),
    [
        (0, "OK one\nOK two\n", True),
        (0, "router a is active\nFirst go back to other settings\n", False),  # it has not tested anything
        (0, "", False),
        (0, "OK one\nFAILED two\n", False),
        (1, "OK one\n", False),
        (0, "router a stops dead  longest silence\nconnections broken: none\n", False),
    ],
)
def test_a_test_passes_only_if_it_says_so(scripts, code, printed, passed):
    assert scripts["run"].judge(code, printed)[0] is passed


ONE_BLOCK = "2001:db8:7700:100::/56"  # the only one that the provider once had a way to


class Lab:
    """Containers that answer as in a lab that is ready, except for what a test changes."""

    def __init__(self, ready, lab, now):
        self.ready, self.now, self.ran = ready, now, []
        state = {"failed": [], "unconfirmed": False, "leases": "hot-standby", "maintenance": {"router": None}}
        state |= {"settings": "x", "at": now}
        block = lab.BLOCK.split("::")[0]
        self.says = {
            ("route show",): json.dumps(
                [
                    {"dst": "default", "gateway": "x"},
                    {"dst": lab.BLOCKS, "gateway": str(ipaddress.ip_address(lab.link_local(ready.WAN_MAC)))},
                ]
            ),
            (ready.ROUTERS["a"], "status.json"): json.dumps({**state, "role": ready.ACTIVE}),
            (ready.ROUTERS["b"], "status.json"): json.dumps({**state, "role": ready.IDLE}),
            ("BUILD",): "1",
            (ready.COMMAND, "settings"): json.dumps(
                ready.answers(2, {"host": "h", "bridge": "b", "storage": "s"})["site"]
            ),
            ("is-active",): "active\n",
            ("debian_version",): "trixie\n13.10\n",
            **{(path,): text for path, text in lab.PROVIDER_FILES.items()},
        }
        for number, net in ((ready.HOME, ready.HOME_NET), (ready.GUEST, ready.GUEST_NET)):
            found = [{"local": a, "scope": "global"} for a in (f"{net}.10", f"{block}::5")]
            self.says[(number, "eth0")] = json.dumps([{"addr_info": found}])
            self.says[(number, "config")] = ""
        self.names, self.dead = dict(ready.NAMES), set()
        self.bridges = {n: ready.INSIDE for n in ready.NAMES}
        self.clocks = {}  # {container: how far its host's clock is off}

    def run(self, *command, **_):
        words = " ".join(map(str, command))
        self.ran.append(words)
        for number, name in self.names.items():
            if words == f"pct config {number}":
                return True, f"arch: amd64\nhostname: {name}\nnet0: name=in,bridge={self.bridges[number]},type=veth\n"
            if words == f"pct status {number}":
                return True, "status: stopped" if number in self.dead else "status: running"
        if " ping " in words:
            return "unreachable" not in self.says, ""
        for key, text in self.says.items():
            if all(str(k) in words for k in key):
                return True, f"{self.now + self.clocks.get(key[0], 0)}\n{text}" if "status.json" in key else text
        return False, ""


@pytest.fixture
def made(scripts, monkeypatch):
    ready = scripts["ready"]
    monkeypatch.delenv("OTHER", raising=False)
    monkeypatch.setattr(ready, "mine", lambda: {"host": "h", "other": "o", "bridge": "b", "storage": "s"})
    found = Lab(ready, scripts["lab"], 1000.0)
    monkeypatch.setattr(ready, "run", found.run)
    monkeypatch.setattr(ready, "newest", lambda codename: {"trixie": "13.10"}.get(codename))
    return found


def test_a_lab_that_has_everything_is_ready(made):
    assert made.ready.problems() == []


def test_a_host_with_another_clock_does_not_make_its_router_look_silent(made):
    b = made.ready.ROUTERS["b"]
    made.clocks[b] = 60
    change(made, (b, "status.json"), lambda s: {**s, "at": s["at"] + 60})
    assert made.ready.routers() == []


def test_a_lab_with_one_host_names_no_other_one(made, monkeypatch, tmp_path):
    names = sys.modules["names"]
    (tmp_path / "lab.json").write_text('{"host": "h", "bridge": "b", "storage": "s"}')
    monkeypatch.setattr(names, "MINE", tmp_path / "lab.json")
    monkeypatch.setattr(made.ready, "mine", names.mine)
    assert made.ready.problems() == []


def test_settings_that_also_name_the_defaults_are_those_of_the_installation(made):
    """As the file is after an undo."""
    change(made, (made.ready.COMMAND, "settings"), settings.complete)
    assert made.ready.problems() == []


@pytest.mark.parametrize(
    ("old", "new", "only_new"), [(0, 600, True), (600, 600, False), (0, 0, False), (600, 0, False)]
)
def test_a_device_uses_a_block_if_it_prefers_only_that_ones_addresses(scripts, monkeypatch, old, new, only_new):
    blocks = scripts["blocks"]
    found = [
        {"local": "2001:db8:7700:100::5", "preferred_life_time": old},
        {"local": "2001:db8:7700:200::5", "preferred_life_time": new},
        {"local": "fd77:7777:7777::5", "preferred_life_time": 600},
        {},  # the link-local one, which ip leaves out
    ]
    monkeypatch.setattr(blocks, "inside", lambda *_: json.dumps([{"addr_info": found}]))
    assert blocks.uses("2001:db8:7700:200::/56") is only_new


def test_a_real_router_with_the_number_and_the_name_of_the_labs_is_left_alone(made, monkeypatch):
    made.bridges[made.ready.ROUTERS["a"]] = "vmbr0"
    monkeypatch.setattr(made.ready.sys, "argv", ["ready.py", "repair"])
    assert made.ready.main()
    assert not [words for words in made.ran if words.startswith("pct") and words.split()[1] not in ("config", "status")]


def test_a_debian_version_without_a_number_is_never_behind(made):
    made.says[("debian_version",)] = "forky\nforky/sid\n"
    assert made.ready.debian() == []


def test_without_an_answer_from_debian_the_lab_is_not_ready(made, monkeypatch):
    monkeypatch.setattr(made.ready, "newest", mock.Mock(side_effect=OSError))
    assert len(made.ready.debian()) == 1


def test_a_repair_updates_the_provider_and_the_devices_and_no_router(made, monkeypatch):
    made.says[("debian_version",)] = "trixie\n13.9\n"
    monkeypatch.setattr(made.ready, "calm", lambda _: True)
    made.ready.repair()
    updated = {n for n in made.names if any(f"exec {n} " in c and "full-upgrade" in c for c in made.ran)}
    assert updated == {made.ready.PROVIDER, made.ready.HOME, made.ready.GUEST}


def test_a_repair_without_an_active_router_ends_and_leaves_the_rest_to_be_told(made, monkeypatch, tmp_path):
    monkeypatch.setattr(made.ready, "LOCK", tmp_path / "lock")
    monkeypatch.setattr(made.ready, "calm", lambda _: True)
    change(made, (made.ready.COMMAND, "settings"), lambda s: {**s, "domain": "lab.example"})
    monkeypatch.setattr(made.ready.sys, "argv", ["ready.py", "repair"])
    assert made.ready.main()
    with made.ready.alone():  # as while a test runs
        made.ran.clear()
        assert made.ready.main()
        assert not [words for words in made.ran if "restart" in words or "back" in words]


def test_what_goes_wrong_in_one_test_leaves_the_results_of_the_others(scripts, monkeypatch, tmp_path, capsys):
    run, ready = scripts["run"], scripts["ready"]
    monkeypatch.setattr(ready, "LOCK", tmp_path / "lock")

    def one(name):
        if name == "drill":
            raise StopIteration
        return True, ""

    monkeypatch.setattr(run, "one", one)
    monkeypatch.setattr(run.sys, "argv", ["run.py", "leak", "drill", "changes"])
    assert run.main()
    ends = [line.split(":")[0] for line in capsys.readouterr().out.splitlines()[-3:]]
    assert ends == ["OK leak", "FAILED drill", "OK changes"]


@pytest.mark.parametrize(
    ("dead", "orderly", "broken", "good"),
    [
        ((3.8, 5.7), (0.8, 2.7), {}, True),
        ((40, 5.7), (0.8, 2.7), {}, False),
        ((3.8, 40), (0.8, 2.7), {}, False),
        ((3.8, 5.7), (0.8, 40), {}, False),
        ((3.8, 5.7), (0.8, 2.7), {"error4": "closed"}, False),
    ],
)
def test_a_failover_that_takes_too_long_fails(scripts, dead, orderly, broken, good):
    drill = sys.modules["drill"]
    gaps = [dict(zip(("ping4", "ping6"), one, strict=True)) for one in (dead, (0, 0), orderly, (0, 0))]
    assert all(ok for ok, _ in drill.judged(gaps, broken)) is good


def change(made, key, edit):
    made.says[key] = json.dumps(edit(json.loads(made.says[key])))


@pytest.mark.parametrize(
    ("look", "spoil"),
    [
        ("containers", lambda m: m.names.update({m.ready.HOME: "somebody-elses"})),
        ("containers", lambda m: m.dead.add(m.ready.PROVIDER)),
        ("debian", lambda m: m.says.update({("debian_version",): "trixie\n13.9\n"})),
        ("debian", lambda m: m.says.update({("debian_version",): ""})),
        (
            "provider",
            lambda m: change(m, ("route show",), lambda r: [*r[:1], {**r[1], "dst": "2001:db8:7700:100::/56"}]),
        ),
        ("provider", lambda m: change(m, ("route show",), lambda r: [{**r[1], "gateway": "fe80::1"}])),
        ("provider", lambda m: m.says.update({("/etc/kea/kea-dhcp6.conf",): "{}"})),
        ("provider", lambda m: m.says.update({("is-active",): "failed\n"})),
        ("routers", lambda m: change(m, (m.ready.ROUTERS["a"], "status.json"), lambda s: {**s, "failed": ["dns"]})),
        ("routers", lambda m: change(m, (m.ready.ROUTERS["b"], "status.json"), lambda s: {**s, "at": 900})),
        (
            "routers",
            lambda m: change(m, (m.ready.ROUTERS["b"], "status.json"), lambda s: {**s, "role": m.ready.ACTIVE}),
        ),
        ("routers", lambda m: change(m, (m.ready.ROUTERS["a"], "status.json"), lambda s: {**s, "unconfirmed": True})),
        ("routers", lambda m: m.says.update({(m.ready.ROUTERS["a"], "status.json"): ""})),
        ("containers", lambda m: m.bridges.update({m.ready.ROUTERS["b"]: "vmbr0"})),
        ("routers", lambda m: change(m, (m.ready.ROUTERS["a"], "status.json"), lambda s: {"role": s["role"]})),
        ("settings", lambda m: m.says.update({(m.ready.COMMAND, "settings"): ""})),
        ("settings", lambda m: change(m, (m.ready.COMMAND, "settings"), lambda s: {**s, "domain": "lab.example"})),
        ("devices", lambda m: change(m, (m.ready.HOME, "eth0"), lambda c: [{"addr_info": c[0]["addr_info"][:1]}])),
        ("devices", lambda m: m.says.update({"unreachable": ""})),
    ],
)
def test_what_is_missing_is_noticed(made, look, spoil):
    """Each by the look that is for it, and by no other one."""
    spoil(made)
    found = {one.__name__ for one in made.ready.LOOKS if one()}
    assert found == {look}
    assert made.ready.problems()
