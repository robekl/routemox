"""WireGuard: what its devices may do, how the interface is made, and how a device is added and kept out."""

import base64
import copy
import json
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import SITE, load, problems
from nft import Packet, run
from nft import chain as firewall_chain
from test_change import Pair
from test_control import PASSWORD, Service, codes

from routemox import __main__, change, effects, event_text, generate, live, mdns, settings, timeline, wireguard
from routemox.generate import common, dns, firewall, services, tailscale
from routemox.generate.wireguard import FILE, SERVICE, server
from routemox.installer import __main__ as installer
from routemox.installer import plan, update


def key(n):
    return base64.b64encode(bytes([n]) * 32).decode()


PHONE, LAPTOP = key(1), key(2)
DEVICES = [
    {"name": "phone", "public_key": PHONE, "host": 2},
    {"name": "laptop", "public_key": LAPTOP, "host": 7, "everything": False},
]
INSIDE = ("vpn", "10.10.77.2", "fd12:3456:789a:4d::2")  # the card, and what the phone has in the tunnel


def with_vpn(**more):
    return {**copy.deepcopy(SITE), "wireguard": {"enabled": True, "third_octet": 77, "devices": DEVICES, **more}}


@pytest.fixture
def raw():
    return with_vpn()


# ---- the settings


@pytest.mark.parametrize(
    "more, where, code",
    [
        ({"third_octet": None}, "wireguard.third_octet", "missing"),
        ({"third_octet": 10}, "wireguard.third_octet", "overlap"),
        ({"third_octet": 256}, "wireguard.third_octet", "out-of-range"),
        ({"port": 80}, "wireguard.port", "out-of-range"),
        *(({"port": p}, "wireguard.port", "used-by-router") for p in settings.USED_PORTS),
        *(
            ({"devices": [{**DEVICES[0], "name": n}]}, "wireguard.devices[0].name", "router-name")
            for n in ("routemox", "routemox-a", "routemox-b")
        ),
        ({"can_reach": ["nowhere"]}, "wireguard.can_reach", "unknown-network"),
        ({"can_reach": [["home"]]}, "wireguard.can_reach", "unknown-network"),
        ({"devices": [{**DEVICES[0], "host": 1}]}, "wireguard.devices[0].host", "out-of-range"),
        ({"devices": [{**DEVICES[0], "host": 255}]}, "wireguard.devices[0].host", "out-of-range"),
        ({"devices": [{**DEVICES[0], "public_key": "x"}]}, "wireguard.devices[0].public_key", "bad-format"),
        (
            {"devices": [{**DEVICES[0], "public_key": f"{PHONE}\n[Peer]"}]},
            "wireguard.devices[0].public_key",
            "bad-format",
        ),
        ({"devices": [{**DEVICES[0], "name": "a\nb"}]}, "wireguard.devices[0].name", "bad-format"),
        ({"devices": [DEVICES[0], {**DEVICES[1], "public_key": PHONE}]}, "wireguard.devices[1].public_key", "repeated"),
        ({"devices": [DEVICES[0], {**DEVICES[1], "host": 2}]}, "wireguard.devices[1].host", "repeated"),
        ({"devices": [DEVICES[0], {**DEVICES[1], "name": "phone"}]}, "wireguard.devices[1].name", "repeated"),
        ({"devices": [{**DEVICES[0], "name": "server"}]}, "wireguard.devices[0].name", "repeated"),  # it is reserved
    ],
)
def test_what_is_refused(more, where, code):
    raw = with_vpn(**more)
    raw["wireguard"] = {k: v for k, v in raw["wireguard"].items() if v is not None}
    assert (where, code) in problems(raw)


def test_a_port_forward_of_the_same_port_is_refused(raw):
    raw["port_forwards"].append({"name": "game", "protocol": "udp", "port": 51820, "to": "server"})
    where = f"port_forwards[{len(raw['port_forwards']) - 1}].port"
    assert (where, "used-by-wireguard") in problems(raw)
    raw["port_forwards"][-1]["protocol"] = "tcp"
    assert problems(raw) == set()


def test_the_routers_own_ports_are_the_ones_that_are_refused():
    used = {common.HEARTBEAT_PORT, common.CONNECTION_COPY_PORT, common.PORT_MAPPING_PORT, mdns.PORT}
    used |= {int(re.search(r'PORT="(\d+)"', tailscale.OPTIONS)[1])}
    assert set(settings.USED_PORTS) == used


def test_ssh_may_be_open_only_through_the_tunnel():
    raw = with_vpn(ssh=True)
    for n in raw["networks"].values():
        n.pop("ssh", None)
    assert problems(raw) == set()
    socket = generate.files(load(raw), "a")["/etc/systemd/system/routemox-ssh.socket"].splitlines()
    listens = {line for line in socket if line.startswith("ListenStream=")}
    # at its own address, and where the router's name leads
    addresses = ("10.10.77.1", "[fd12:3456:789a:4d::1]", "10.10.10.1", "[fd12:3456:789a:a::1]")
    assert listens == {f"ListenStream={a}:22" for a in addresses}
    raw["wireguard"]["enabled"] = False
    assert ("networks", "none-has-ssh") in problems(raw)


def test_off_after_install_and_a_network_may_be_called_vpn():
    assert load(SITE).vpn is None
    text = json.dumps(with_vpn()).replace('"cameras"', '"vpn"')
    assert load(json.loads(text)).vpn.name not in load(json.loads(text)).networks


# ---- the firewall


def forward(raw, source, to, version=4, **more):
    mac = {} if source[0] != "vpn" else {"mac": ""}
    packet = Packet(iif=source[0], src=source[version // 2 - 1], oif=to[0], dst=to[version // 2 - 1], **mac, **more)
    result = run(firewall.table(load(raw), "a"), "forward", packet)
    assert ("mss" in packet.noted) is ("vpn" in (source[0], to[0]))  # less fits into the tunnel
    return result


HOME, WAN = ("untagged", "10.10.10.9", "fd12:3456:789a:a::9"), ("wan", "198.51.100.9", "2001:db8:9::9")


@pytest.mark.parametrize("version", [4, 6])
def test_it_reaches_only_the_networks_that_were_chosen(raw, version):
    assert forward(raw, INSIDE, HOME, version, dport=22) == "drop"
    raw["wireguard"]["can_reach"] = ["home"]
    assert forward(raw, INSIDE, HOME, version, dport=22) == "accept"
    assert forward(raw, HOME, INSIDE, version, dport=22) == "drop"  # the other way only answers pass


def test_the_internet_only_over_ipv4_and_only_if_wanted(raw):
    assert forward(raw, INSIDE, WAN, dport=443) == "accept"
    assert forward(raw, INSIDE, WAN, 6, dport=443) == "reject"  # said at once, so that it takes IPv4 and does not wait
    raw["wireguard"]["internet"] = False
    assert forward(raw, INSIDE, WAN, dport=443) == "drop"


def test_a_device_cannot_pretend_to_be_in_a_network(raw):
    raw["wireguard"]["can_reach"] = ["home"]
    for version in (4, 6):
        # the way to that address leads to another card
        there = {"src": HOME[version // 2 - 1], "dst": HOME[version // 2 - 1], "back": HOME[0]}
        packet = Packet(iif="vpn", oif=HOME[0], dport=22, mac="", **there)
        assert run(firewall.table(load(raw), "a"), "forward", packet) == "drop"


def test_nobody_on_the_internet_can_use_an_address_of_the_tunnel(raw):
    raw["wireguard"]["can_reach"] = ["home"]
    packet = Packet(iif="wan", src=INSIDE[2], oif=HOME[0], dst=HOME[2], dport=22, back="vpn")
    text = firewall.table(load(raw), "a")
    assert run(text, "forward", packet) == "drop"
    rule = next(line for line in firewall_chain(text, "forward") if 'iifname "wan" meta nfproto ipv6' in line)
    assert '"vpn"' in rule


def at_router(raw, source, to, **more):
    packet = Packet(iif=source[0], src=source[1], dst=to, locals=("198.51.100.7", "10.10.77.1", "10.10.10.1"), **more)
    return run(firewall.table(load(raw), "a"), "input", packet)


def test_the_port_is_open_from_outside_and_for_a_phone_at_home(raw):
    for source in (WAN, HOME):
        assert at_router(raw, source, "198.51.100.7", proto="udp", dport=51820) == "accept"
        assert at_router(raw, source, "198.51.100.7", proto="udp", dport=51821) == "drop"
        assert at_router(SITE, source, "198.51.100.7", proto="udp", dport=51820) == "drop"


@pytest.mark.parametrize(
    "more, protocol, port, passes",
    [
        ({}, "udp", 53, True),
        ({}, "udp", 123, True),
        ({}, "tcp", 443, False),
        ({"web_page": True}, "tcp", 443, True),
        ({}, "tcp", 22, False),
        ({"ssh": True}, "tcp", 22, True),
        ({"web_page": True, "ssh": True}, "tcp", 25, False),
    ],
)
def test_what_it_may_use_on_the_router(more, protocol, port, passes):
    raw = with_vpn(**more)
    assert at_router(raw, INSIDE, "10.10.77.1", proto=protocol, dport=port) == ("accept" if passes else "drop")
    # also where the router's name leads, and nowhere else
    assert at_router(raw, INSIDE, "10.10.10.1", proto=protocol, dport=port) == ("accept" if passes else "drop")
    for other in ("10.10.10.2", "10.10.20.1", "10.10.30.1"):
        assert at_router(raw, INSIDE, other, proto=protocol, dport=port) == "drop"


def test_intercepting_dns_works_in_the_tunnel_too(raw):
    """There are no MAC addresses, so a rule that names some would never fit."""
    raw["dns"]["intercept"] = {"enabled": True, "devices_left_out": ["server"]}
    packet = Packet(iif="vpn", src=INSIDE[1], dst="198.51.100.53", proto="udp", dport=53, mac="")
    assert run(firewall.table(load(raw), "a"), "prerouting", packet) == "10.10.77.1"
    # a question to a DNS server of one's own inside is left alone, in the tunnel as in a network
    six = Packet(iif="untagged", src=HOME[2], oif="vpn", dst=INSIDE[2], proto="udp", dport=53)
    assert run(firewall.table(load(raw), "a"), "prerouting", six) is None


def test_everything_that_answers_there_listens_there(raw):
    raw["wireguard"]["ssh"] = True
    site = load(raw)
    files = generate.files(site, "a")
    unbound = files["/etc/unbound/unbound.conf.d/routemox.conf"].splitlines()
    assert unbound.count("  interface: 10.10.77.1") == 1 and "  access-control: 10.10.77.0/24 allow" in unbound
    assert "allow 10.10.77.0/24" in files["/etc/chrony/chrony.conf"].splitlines()
    assert files["/etc/systemd/system/routemox-ssh.socket"].count("ListenStream=10.10.77.1:22") == 1
    assert "77.10.10.in-addr.arpa." in dns.zones(site)
    assert ("phone", site.vpn.subnet[2]) in dns.records(site)
    assert "IPv4_address 10.10.77.1" in files["/etc/conntrackd/conntrackd.conf"]


def test_automatic_mapping_leaves_its_port_alone(raw):
    text = services.mapping(load(raw))["/etc/routemox/miniupnpd.conf"].splitlines()
    rules = [line for line in text if line.startswith(("allow", "deny"))]
    assert rules[0].split()[:2] == ["deny", "51820"]


# ---- the interface


class Machine:
    """ip and wg, as far as they are needed."""

    def __init__(self, root):
        self.root, self.card, self.has, self.asked, self.failing, self.peers = root, None, [], [], (), ""
        self.made, self.port = 10, ""

    def __call__(self, *command, given=None, **_):
        self.asked.append(command)
        said, code = "", int(command[:3] in self.failing)
        if command[:2] == ("ip", "address") or command[:3] == ("ip", "-o", "address"):
            if command[2] == "delete":
                self.has.remove(command[3])
            elif command[2] == "replace" and command[3] not in self.has:
                self.has.append(command[3])
            said = "\n".join(f"5: vpn inet{'6' if ':' in a else ''} {a} scope global vpn" for a in self.has)
        elif command[:3] == ("ip", "link", "add") and not code:
            (self.root / "sys/class/net/vpn").mkdir(parents=True)
        elif command[:3] == ("ip", "link", "delete"):
            (self.root / "sys/class/net/vpn").rmdir()
        elif command[:2] == ("wg", "syncconf"):
            if not code:
                self.card = Path(command[3]).read_text()
                self.peers = "\n".join(re.findall(r"^PublicKey = (.*)$", self.card, re.M))
                self.port = re.search(r"^ListenPort = (.*)$", self.card, re.M)[1]
        elif command == ("wg", "genkey"):
            self.made += 1
            said = key(self.made)
        elif command == ("wg", "pubkey"):
            said = key(base64.b64decode(given.strip())[0] + 100)
        elif command == ("wg", "show", "vpn", "listen-port"):
            said = self.port
        elif command[:2] == ("wg", "show"):
            said = self.peers
        return SimpleNamespace(returncode=code, stdout=said, stderr="")


def put(root, site):
    for file, text in ((FILE, server(site.vpn)), (f"/etc/routemox/{wireguard.KEY}", key(9))):
        path = root / file.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    (root / "run/routemox").mkdir(parents=True, exist_ok=True)


def test_the_interface_is_made_once_and_then_only_changed(tmp_path, raw):
    site, machine = load(raw), Machine(tmp_path)
    put(tmp_path, site)
    for _ in range(2):
        assert wireguard.up(tmp_path, machine) is None
    assert [c[:3] for c in machine.asked].count(("ip", "link", "add")) == 1
    assert machine.has == ["10.10.77.1/24", "fd12:3456:789a:4d::1/64"]
    # without the key, "syncconf" would take it away
    assert re.findall(r"^PrivateKey = (.*)$", machine.card, re.M) == [key(9)]
    assert re.findall(r"^PublicKey = (.*)$", machine.card, re.M) == [PHONE, LAPTOP]
    assert "AllowedIPs = 10.10.77.2/32, fd12:3456:789a:4d::2/128" in machine.card
    assert not any(key(9) in word for command in machine.asked for word in command)
    assert not (tmp_path / "run/routemox/wireguard.conf").exists()
    assert not any(c[:3] == ("ip", "address", "delete") for c in machine.asked)  # open connections go on
    machine.failing = (("wg", "syncconf", "vpn"),)
    assert wireguard.up(tmp_path, machine) == "not-set-up"
    assert wireguard.there(tmp_path)  # the devices that work go on
    machine.failing = ()
    raw["wireguard"]["third_octet"] = 78
    put(tmp_path, load(raw))  # the settings themselves are written later than this file
    assert wireguard.up(tmp_path, machine) is None
    assert machine.has == ["10.10.78.1/24", "fd12:3456:789a:4e::1/64"]


def test_the_key_is_in_no_file_that_others_can_read(raw):
    files = generate.files(load(raw), "a")
    assert not any("PrivateKey" in text for text in files.values())
    # it goes also after a start that was cut off, or the idle router would keep it
    unit = files[f"/etc/systemd/system/{SERVICE}"].splitlines()
    assert [line.split("=")[0] for line in unit if line.endswith("wireguard down")] == ["ExecStopPost"]


@pytest.mark.parametrize(
    "failing, problem", [(("ip", "link", "add"), "no-interface"), (("wg", "syncconf", "vpn"), "not-set-up")]
)
def test_half_an_interface_does_not_stay(tmp_path, raw, failing, problem):
    site, machine = load(raw), Machine(tmp_path)
    put(tmp_path, site)
    machine.failing = (failing,)
    assert wireguard.up(tmp_path, machine) == problem
    assert not wireguard.there(tmp_path) and not (tmp_path / "run/routemox/wireguard.conf").exists()


@pytest.fixture
def watch(tmp_path, raw, monkeypatch):
    """The watch service of a router, before the interface is made. look(): what it says 11 seconds later"""
    here = SimpleNamespace(site=load(raw), machine=Machine(tmp_path), started=[], root=tmp_path, now=1000)
    put(tmp_path, here.site)
    service = SimpleNamespace(site=here.site, vpn_wrong=0, vpn_again=0)

    def run(*command):
        if command[0] == "systemctl":
            here.started.append(command[1])
            return None
        return here.machine(*command)

    def look(active=True, seconds=live.VPN_SECONDS + 1):
        here.now += seconds
        return live.Watch.look_after_vpn(service, active, here.now)

    monkeypatch.setattr(live, "run", run)
    monkeypatch.setattr(live, "Path", lambda _: tmp_path)
    here.look = look
    return here


def test_an_interface_that_is_only_on_its_way_is_no_fault(watch):
    """After every failover, the first look comes before it is there."""
    assert watch.look() is False
    wireguard.up(watch.root, watch.machine)
    assert [watch.look() for _ in range(3)] == [False] * 3 and watch.started == []


def test_a_device_that_did_not_go_is_noticed(watch):
    """Such as a stolen phone: nothing waits for WireGuard at a change."""
    wireguard.up(watch.root, watch.machine)
    watch.machine.peers += f"\n{key(5)}"
    assert [watch.look() for _ in range(5)] == [False, True, True, True, True]
    assert watch.started == ["reload-or-restart"] * 2  # not at every look
    assert watch.look(seconds=1) is True and len(watch.started) == 2
    wireguard.up(watch.root, watch.machine)
    assert watch.look() is False


@pytest.mark.parametrize("what", ["address", "port"])
def test_an_old_address_or_port_is_noticed(watch, what):
    wireguard.up(watch.root, watch.machine)
    if what == "address":
        watch.machine.has[0] = "10.10.78.1/24"
    else:
        watch.machine.port = "5000"
    assert [watch.look() for _ in range(2)] == [False, True]


def test_the_idle_router_does_not_keep_it(watch):
    """The role may have changed just while this service set it up again."""
    wireguard.up(watch.root, watch.machine)
    assert [watch.look(active=False) for _ in range(2)] == [False, True] and watch.started == ["stop"]
    wireguard.down(watch.machine)
    assert watch.look(active=False) is False


def test_its_fault_is_in_the_timeline():
    assert "look_after_vpn" in live.Watch.step.__code__.co_names
    log = timeline.Timeline.__new__(timeline.Timeline)
    log.state = {}
    for now in (100, 100 + timeline.FAULT_SECONDS):
        found = log.faults(now, {"failed": [], "wireguard": True})
    assert [about for *_, about in found] == [{"what": "wireguard"}] and "wireguard" in event_text.FAILED


def test_only_the_active_router_has_it(raw):
    site = load(raw)
    on = ("systemctl", "start", "--no-block", SERVICE)
    assert on in live.commands(True, site) and ("systemctl", "stop", SERVICE) in live.commands(False, site)
    for active in (True, False):
        assert not any(SERVICE in c for c in live.commands(active, load(SITE)))


# ---- changes


def steps(was, now, active=True):
    was, now = load(was), load(now)
    old, new = (generate.files(s, "a") for s in (was, now))
    return effects.apply.steps(old, new, was, now, active, "a")


def test_a_new_device_disturbs_nothing(raw):
    more = with_vpn(devices=[*DEVICES, {"name": "tablet", "public_key": key(3), "host": 9}])
    done = steps(raw, more)
    assert ("systemctl", "reload-or-restart", "--no-block", SERVICE) in done
    assert not any("restart" in c[1] and "unbound" in c for c in done)
    assert not any(SERVICE in c for c in steps(raw, more, active=False))


def test_turning_it_off_stops_it_while_its_unit_is_there(raw):
    done = steps(raw, SITE)
    stop = done.index(("systemctl", "stop", SERVICE))
    assert stop < done.index(("ACTION", "remove-old-files"))
    assert ("vpn-off", "") in effects.of(load(raw), load(SITE), "a")
    for more in ({"port": 5000}, {"third_octet": 78}):
        assert ("vpn-moves", "") in effects.of(load(raw), load(with_vpn(**more)), "a")
    gone = effects.of(load(raw), load(with_vpn(devices=DEVICES[1:])), "a")
    assert ("vpn-device-gone", "phone") in gone and not {"vpn-moves", "vpn-off"} & set(dict(gone))
    before = load(with_vpn(web_page=True, ssh=True))
    found = effects.of(before, load(with_vpn(internet=False)), "a")
    assert {("page-closed", "WireGuard"), ("ssh-closed", "WireGuard"), ("no-internet", "WireGuard")} <= set(found)


# ---- both routers


@pytest.fixture
def pair(tmp_path):
    pair = Pair(tmp_path, copy.deepcopy(SITE))
    for r in (pair.a, pair.b):
        r.changes.run = Machine(r.root)
    pair.a.changes.begin()
    pair.b.changes.catch_up()
    return pair


def use(pair, raw):
    entry = pair.a.changes.propose(raw, "kim")
    pair.a.changes.confirm()
    pair.beat()
    return entry


def test_both_routers_have_the_same_key(pair, raw):
    assert wireguard.KEY not in pair.a.changes.private()
    use(pair, raw)
    keys = [(r.root / "etc/routemox" / wireguard.KEY).read_text() for r in (pair.a, pair.b)]
    assert keys[0] == keys[1] and wireguard.KEY in pair.a.changes.private()
    use(pair, copy.deepcopy(SITE))
    assert wireguard.KEY not in pair.a.changes.private()  # an older version may not know this file
    use(pair, raw)
    assert (pair.a.root / "etc/routemox" / wireguard.KEY).read_text() == keys[0]  # devices need no new set-up


def test_a_device_that_was_removed_does_not_come_back(pair, raw):
    """Such as a stolen phone."""
    use(pair, raw)
    both = pair.a.changes.history.newest()
    removed = use(pair, with_vpn(devices=DEVICES[1:]))
    with pytest.raises(change.Refused) as error:
        pair.a.changes.undo(removed.number, "kim")
    assert {r.code for r in error.value.refusals} == {"removed-key"}
    use(pair, pair.a.raw | {"domain": "other.example"})
    for go in (
        lambda: pair.a.changes.back_to(both.id, "kim"),
        lambda: pair.a.changes.restore(settings.write(raw), "kim"),
    ):
        go()
        pair.a.changes.confirm()
        pair.beat()
        assert [d["name"] for d in pair.a.raw["wireguard"]["devices"]] == ["laptop"]
        use(pair, pair.a.raw | {"domain": "other.example"})


@pytest.mark.parametrize("now", [True, False])
def test_ssh_through_the_tunnel_is_as_today_after_going_back(pair, now):
    """As the keys and networks of SSH are."""
    use(pair, with_vpn(ssh=not now))
    before = pair.a.changes.history.newest()
    use(pair, with_vpn(ssh=now, port=5000))
    pair.a.changes.back_to(before.id, "kim")
    pair.a.changes.confirm()
    pair.beat()
    assert pair.a.raw["wireguard"].get("ssh", False) is now
    assert pair.a.raw["wireguard"].get("port", 51820) == 51820


def test_settings_from_before_it_was_turned_on_stay_without_it(pair, raw):
    first = pair.a.changes.history.newest()
    use(pair, raw)
    pair.a.changes.back_to(first.id, "kim")
    pair.a.changes.confirm()
    assert "wireguard" not in pair.a.raw


# ---- the page


@pytest.fixture
def service(pair):
    return Service(pair)


def turn_on(service, raw, **more):
    version = service.ask("state")["ok"]["version"]
    answer = service.ask("change", settings=raw, version=version, **more)
    if "ok" in answer:
        service.wait()
        service.ask("confirm")
        service.pair.beat()
    return answer


def test_a_browser_that_was_left_signed_in_adds_no_device(service, raw):
    assert codes(turn_on(service, raw)) == {"password-first"}
    assert "ok" in turn_on(service, raw, password=PASSWORD)
    more = with_vpn(devices=[*DEVICES, {"name": "theirs", "public_key": key(3), "host": 9}])
    assert codes(turn_on(service, more)) == {"password-first"}


def test_a_new_device(service, raw, monkeypatch):
    assert codes(service.ask("vpn-device")) == {"no-vpn"}
    turn_on(service, raw, password=PASSWORD)
    assert codes(service.ask("vpn-device", "viewer")) == {"not-allowed"}
    assert codes(service.ask("vpn-device", https=False)) == {"https-for-vpn"}
    assert codes(service.ask("vpn-device", at=service.b)) == {"not-active"}
    assert codes(service.ask("vpn-device")) == {"no-endpoint"}
    monkeypatch.setattr(wireguard.public_name, "addresses", lambda *_: ({"A": "198.51.100.7"}, None))
    made = service.ask("vpn-device", everything=True)["ok"]
    parts = dict(line.split(" = ", 1) for line in made["text"].splitlines() if " = " in line)
    assert (made["host"], made["lasting"]) == (3, False)
    assert parts["Address"] == "10.10.77.3/32, fd12:3456:789a:4d::3/128"
    assert parts["Endpoint"] == "198.51.100.7:51820" and parts["AllowedIPs"] == "0.0.0.0/0, ::/0"
    server_key = base64.b64decode((service.pair.a.root / "etc/routemox" / wireguard.KEY).read_text())[0]
    assert parts["PublicKey"] == key(server_key + 100)
    assert parts["PrivateKey"] not in json.dumps([made[k] for k in ("public_key", "picture")])
    found = [f for f in service.pair.a.root.rglob("*") if f.is_file() and parts["PrivateKey"] in f.read_text()]
    assert found == []  # it is shown, and kept nowhere
    home = service.ask("vpn-device", everything=False)["ok"]["text"]
    assert "AllowedIPs = 10.10.0.0/16, fd12:3456:789a::/48" in home
    new = with_vpn(web_page=True)
    version = service.ask("state")["ok"]["version"]
    assert "ok" in service.ask("change", settings=new, version=version, password=PASSWORD)
    service.wait()
    assert codes(service.ask("vpn-device")) == {"waiting"}
    service.ask("cancel")
    service.wait()
    with monkeypatch.context() as full:
        full.setattr(wireguard, "free_host", lambda vpn: None)
        assert codes(service.ask("vpn-device")) == {"vpn-full"}
    named = raw | {"public_name": {"name": "home.example.com"}}
    turn_on(service, named, password=PASSWORD)
    made = service.ask("vpn-device", everything=True)["ok"]
    assert "Endpoint = home.example.com:51820" in made["text"] and made["lasting"] is True


def test_who_was_connected_when(service, raw):
    turn_on(service, raw, password=PASSWORD)
    now = service.pair.clock()
    rows = ["priv\tpub\t51820\toff"]
    rows += [
        f"{k}\t(none)\t192.0.2.1:5\t10.10.77.2/32\t{at}\t10\t20\t25" for k, at in ((PHONE, int(now) - 60), (LAPTOP, 0))
    ]
    service.changes.run.peers = "\n".join(rows)
    seen = service.ask("settings", "viewer")["ok"]["wireguard"]["seen"]
    assert set(seen) == {PHONE} and seen[PHONE]["now"] is True
    assert "192.0.2.1" not in json.dumps(seen)  # where somebody is, is nobody's business
    service.changes.run.peers = "\n".join(rows).replace(str(int(now) - 60), str(int(now) - 600))
    assert service.ask("settings")["ok"]["wireguard"]["seen"][PHONE]["now"] is False


def test_every_address_is_taken(raw):
    raw["wireguard"]["devices"] = [
        {"name": f"d{h}", "public_key": base64.b64encode(h.to_bytes(32, "big")).decode(), "host": h}
        for h in range(2, 255)
    ]
    assert wireguard.free_host(load(raw).vpn) is None


def test_the_command(pair, raw, monkeypatch, capsys):
    use(pair, raw)
    monkeypatch.setattr(__main__, "this_router", lambda: "a")
    monkeypatch.setattr(__main__.change, "Changes", lambda router: pair.a.changes)
    seen = []
    monkeypatch.setattr(wireguard, "up", lambda root, run: seen.append("up") or "no-interface")
    monkeypatch.setattr(wireguard, "down", lambda run: seen.append("down"))
    assert __main__.main(["wireguard", "up"]) == 1
    assert __main__.main(["wireguard", "down"]) == 0
    assert seen == ["up", "down"]


# ---- the kernel module on the host


def add_modules(folder, text):
    """What the host's file for the container is afterward, and what was said"""
    conf = folder / "101.conf"
    conf.write_text(text)
    command = plan.load_modules(101).replace("/etc/pve/lxc", str(folder))
    done = subprocess.run(("/bin/sh", "-c", command), check=True, capture_output=True, text=True)  # noqa: S603 - our own
    return conf.read_text(), done.stdout


def test_an_update_adds_the_module_to_the_line_of_an_older_version(tmp_path):
    now = "hostname: a\n" + plan.at_start("eth0").decode() + "onboot: 1\n"
    newer = now.replace(" nfnetlink_log", "")
    old = newer.replace(" wireguard", "")
    assert len({old, newer, now}) == 3 and old.count("modprobe -a") == 1
    for before in (old, newer, now):
        assert add_modules(tmp_path, before) == (now, "")
    # what somebody added themselves stays, and a line of their own is not ours
    theirs = "lxc.hook.pre-start: sh -c 'modprobe -a tun; true'\n"
    assert add_modules(tmp_path, theirs + old.replace("ifb", "ifb nf_nat"))[0] == theirs + now.replace(
        "ifb", "ifb nf_nat"
    )
    assert add_modules(tmp_path, "hostname: a\n")[0] == "hostname: a\n"
    assert [f.name for f in tmp_path.iterdir()] == ["101.conf"]


@pytest.mark.parametrize("fails", ["the new file", "its new name"])
def test_if_the_host_takes_no_change_the_update_goes_on(tmp_path, fails):
    """Such as a cluster without a majority."""
    now = plan.at_start("eth0").decode().replace(" wireguard", "")
    (tmp_path / "101.conf").write_text(now)
    command = plan.load_modules(101).replace("/etc/pve/lxc", str(tmp_path))
    command = (
        command.replace(".tmp.$$", "/no/such/folder") if fails == "the new file" else f"mv() {{ false; }}\n{command}"
    )
    done = subprocess.run(("/bin/sh", "-c", command), check=False, capture_output=True, text=True)  # noqa: S603 - our own
    assert done.returncode == 0 and done.stdout.startswith(plan.NOTE)
    assert [(f.name, f.read_text()) for f in tmp_path.iterdir()] == [("101.conf", now)]


def test_what_did_not_stop_the_update_is_told_all_the_same(capsys):
    """The log is deleted when everything worked."""

    class Hosts:
        def run(self, step, log):
            log.write(f"something\n{plan.NOTE}{step.title}\n".encode())
            log.flush()
            return True

    assert installer.carry_out([plan.Step("one", "first", ("true",)), plan.Step("one", "second", ("true",))], Hosts())
    told = [line.strip() for line in capsys.readouterr().out.splitlines() if plan.NOTE in line]
    assert told == [f"{plan.NOTE}first", f"{plan.NOTE}second"]


def test_every_update_does_that_before_the_router_starts_again():
    r = SimpleNamespace(host="one", router="a", container=101, startup="", notes="", site={})
    done = [" ".join(step.command) for step in update.renew(r, SimpleNamespace(folder="/x", number="13.3"))]
    line = next(i for i, command in enumerate(done) if plan.load_modules(101) in command)
    assert line < next(i for i, command in enumerate(done) if plan.reboot(101) in command)
