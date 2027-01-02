"""The firewall log: what it gets, what is written down of it, and what is left out."""

import copy
import json
import re
import socket
import struct
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest
from conftest import load
from nft import Packet, run
from test_apply import addresses, plan
from test_control import Service
from test_seen import both  # noqa: F401

from routemox import apply, blocked, control, firewall_log, generate, live, seen, settings, setup, timeline
from routemox.apply import Applier
from routemox.connection import attribute
from routemox.firewall_log import Log
from routemox.generate import firewall

NOW = 1_800_000_000.5
TV, PHONE = "02:00:00:00:00:62", "02:00:00:00:00:61"
WEB = ("no-rule", "wan", "", "tcp", "192.0.2.7", 50000, "198.51.100.5", 23)
CONFIG = {"cards": {"gw0": "home", "vlan300": "guest"}, "wan": "wan", "internet": True}
CARDS = {1: "wan", 2: "gw0", 3: "vlan300", 9: "sync"}


@pytest.fixture
def logged(raw):
    raw["firewall_log"] = {"enabled": True, "internet": True}
    return raw


# ---- the firewall


GUEST = {"iif": "vlan300", "src": "10.10.30.9", "mac": TV}
WAN = {"iif": "wan", "src": "198.51.100.77"}
SIX = "2001:db8:0:3::9"
BLOCKS = [  # (chain, packet, the reason)
    ("input", GUEST | {"dst": "10.10.30.1", "dport": 22}, "no-rule"),
    ("input", WAN | {"dst": "203.0.113.5", "dport": 22}, "no-rule"),
    ("input", WAN | {"src": "10.10.10.9", "dst": "203.0.113.5"}, "wrong-source"),
    ("forward", GUEST | {"oif": "gw0", "dst": "10.10.10.9"}, "no-rule"),
    ("forward", GUEST | {"oif": "wan", "src": "10.10.10.9", "dst": "192.0.2.1"}, "wrong-source"),
    ("forward", GUEST | {"oif": "wan", "dst": "192.168.100.1"}, "private-address"),
    ("forward", GUEST | {"oif": "wan", "dst": "192.0.2.1", "sets": (("blocked", TV),)}, "blocked-device"),
    (
        "forward",
        GUEST | {"oif": "wan", "dst": "192.0.2.1", "proto": "udp", "sets": (("blocked", TV),)},
        "blocked-device",
    ),
    ("forward", GUEST | {"oif": "wan", "dst": "192.0.2.1", "sets": (("forbidden4", "192.0.2.1"),)}, "to-attacker"),
    ("strangers", WAN | {"dst": "203.0.113.5", "sets": (("attackers4", "198.51.100.77"),)}, "from-attacker"),
    ("strangers", WAN | {"src": "192.168.7.7", "dst": "203.0.113.5"}, "wrong-source"),
]
PASSES = [
    ("input", GUEST | {"dst": "10.10.30.1", "proto": "udp", "dport": 53}),
    ("forward", GUEST | {"oif": "wan", "dst": "192.0.2.1"}),
    ("forward", GUEST | {"oif": "wan", "dst": "192.0.2.1", "state": "established"}),
]


@pytest.mark.parametrize(("chain", "packet", "reason"), BLOCKS)
def test_what_is_blocked_is_noted_once_with_its_reason(raw, logged, chain, packet, reason):
    p = Packet(**packet)
    verdict = run(firewall.table(load(logged), "a"), chain, p)
    assert verdict in ("drop", "reject", "reset")
    assert [n for n in p.noted if n.startswith("log_")] == [firewall._log_chain(reason)]
    raw["firewall_log"] = {"enabled": False}
    without = Packet(**packet)
    assert run(firewall.table(load(raw), "a"), chain, without) == verdict
    assert not [n for n in without.noted if n.startswith("log_")]


@pytest.mark.parametrize(("chain", "packet"), PASSES)
def test_what_passes_is_not_noted(logged, chain, packet):
    p = Packet(**packet)
    assert run(firewall.table(load(logged), "a"), chain, p) not in ("drop", "reject", "reset")
    assert not [n for n in p.noted if n.startswith("log_")]


def test_late_packets_are_not_noted(logged):
    p = Packet(**GUEST, oif="wan", dst="192.0.2.1", state="invalid")
    assert run(firewall.table(load(logged), "a"), "forward", p) == "drop"
    assert not p.noted


def test_every_blocking_rule_has_its_reason_or_is_left_out_on_purpose(logged):
    """What nobody is told: packets of connections that have ended, what comes for a blocked device, IPv6 through
    WireGuard, which is refused at once so that a device takes IPv4, and what the other router takes."""
    logged["port_mapping"] = {"enabled": True, "devices": ["console"]}
    text = firewall.table(load(logged), "a")
    used = set(re.findall(r"jump (\w+)", text))
    assert used == {firewall._log_chain(reason) for reason in firewall_log.REASONS}
    added = generate.files(load(logged), "a")[firewall.LOG_FILE]
    found = dict(re.findall(r'^add rule inet routemox (\w+) log prefix "(\S+)" group', added, re.M))
    assert found == {firewall._log_chain(reason): reason for reason in firewall_log.REASONS}
    last = None
    for line in (line.strip() for line in text.splitlines()):
        if re.search(r"(drop|reject with \S+ \S+)$", line) and "jump" not in (last or ""):
            assert "ct state invalid" in line or "daddr @blocked" in line or firewall.STANDBY in line, line
        last = line


def logs(text, **more):
    """(does it get to the end, where the log statement is, the counters)"""
    p = Packet(**more)
    return run(text, "log_no_rule", p) is None, p.counted


@pytest.mark.parametrize("version", [4, 6])
def test_each_side_has_a_limit_of_its_own(logged, version):
    text = firewall.table(load(logged), "a")
    device = {**GUEST, "dst": "10.10.10.9"} if version == 4 else {**GUEST, "src": SIX, "dst": "2001:db8::1"}
    stranger = {**WAN, "dst": "203.0.113.5"} if version == 4 else {**WAN, "src": "2001:db8:f::1", "dst": "2001:db8::1"}
    assert logs(text, **device) == (True, ["blocked_inside"])
    assert logs(text, **stranger) == (True, ["blocked_internet"])
    for over in ("log_devices", "log_inside_all"):
        assert logs(text, **device, over=(over,)) == (False, ["blocked_inside"])  # counted all the same
        assert logs(text, **stranger, over=(over,))[0]
    for over in (f"log_senders{version}", "log_internet_all"):
        assert logs(text, **stranger, over=(over,)) == (False, ["blocked_internet"])
        assert logs(text, **device, over=(over,))[0]


def test_what_comes_from_the_internet_is_only_counted_unless_it_is_wanted(logged):
    logged["firewall_log"]["internet"] = False
    text = firewall.table(load(logged), "a")
    assert logs(text, **WAN, dst="203.0.113.5") == (False, ["blocked_internet"])
    assert logs(text, **GUEST, dst="10.10.10.9")[0]


def test_what_devices_send_to_everybody_is_not_even_counted(logged):
    assert logs(firewall.table(load(logged), "a"), **GUEST, dst="10.10.30.255", group=True) == (False, [])


# ---- what the kernel hands over


def ip(protocol, source, port, to, to_port, later=0):
    number = {"tcp": 6, "udp": 17, "icmp": 1, "icmpv6": 58, "47": 47}[protocol]
    ports = struct.pack(">HH", port, to_port) if port else b"\x08\0\0\0"
    if ":" in source:
        both = [socket.inet_pton(socket.AF_INET6, a) for a in (source, to)]
        return struct.pack(">IHBB", 6 << 28, 4, number, 60) + b"".join(both) + ports
    both = [socket.inet_pton(socket.AF_INET, a) for a in (source, to)]
    return struct.pack(">BBHHHBBH", 0x46, 0, 28, 1, later, 60, number, 0) + b"".join(both) + bytes(4) + ports


def packet(reason="no-rule", card=3, out=2, mac=TV, data=None, **more):
    about = {"protocol": "tcp", "source": "10.10.30.9", "port": 40000, "to": "10.10.10.9", "to_port": 22} | more
    found = {
        firewall_log.PREFIX: reason.encode() + b"\0",
        firewall_log.DATA: ip(*about.values()) if data is None else data,
        firewall_log.CARD_IN: struct.pack(">I", card),
    }
    found |= {firewall_log.CARD_OUT: struct.pack(">I", out)} if out else {}
    sender = mac and struct.pack(">HH", 6, 0) + bytes.fromhex(mac.replace(":", "")) + bytes(2)
    return found | ({firewall_log.SENDER: sender} if mac else {})


@pytest.fixture
def log():
    written = []
    found = Log(CONFIG, written.append, lambda data: CARDS.get(struct.unpack(">I", data)[0]) if data else None)
    found.written = written
    return found


def fields(line):
    return dict(part.split("=", 1) for part in line.split()[1:])


def test_several_packets_in_one_answer(log):
    def message(kind, parts):
        data = bytes(4) + b"".join(attribute(k, v) for k, v in parts.items())
        return struct.pack("=IHHII", 16 + len(data), kind, 0, 0, 0) + data + bytes(-len(data) % 4)

    sent = [packet(), packet("to-attacker", to_port=443)]
    data = message(firewall_log.PACKET, sent[0]) + message(3, {}) + message(firewall_log.PACKET, sent[1])
    assert firewall_log.packets(data) == sent
    for broken in (b"", b"x", data[:30], struct.pack("=IHHII", 3, 1, 0, 0, 0) + bytes(9)):
        firewall_log.packets(broken)  # no error


@pytest.mark.parametrize(
    ("more", "expected"),
    [
        ({}, ("tcp", "10.10.30.9:40000", "10.10.10.9:22")),
        ({"source": SIX, "to": "2001:db8::1"}, ("tcp", f"[{SIX}]:40000", "[2001:db8::1]:22")),
        ({"protocol": "icmp", "port": None, "to_port": None}, ("icmp", "10.10.30.9", "10.10.10.9")),
        ({"protocol": "47", "port": None, "to_port": None}, ("47", "10.10.30.9", "10.10.10.9")),
        ({"later": 100}, ("tcp", "10.10.30.9", "10.10.10.9")),  # not the first part of a packet
    ],
)
def test_a_line_says_who_wanted_what_and_why_not(log, more, expected):
    log.take(packet(**more), NOW)
    [line] = log.written
    said = fields(line)
    assert line.startswith("BLOCKED ")
    assert (said["protocol"], said["source"], said["destination"]) == expected
    assert (said["reason"], said["from"], said["to"], said["mac"], said["packets"]) == (
        "no-rule",
        "guest",
        "home",
        TV,
        "1",
    )


def test_what_is_sent_to_the_router_or_comes_from_outside(log):
    log.take(packet(out=None), NOW)
    log.take(packet(card=1, out=None, source="192.0.2.7"), NOW)
    log.take(packet(card=9, out=None, mac=None), NOW)  # the link between the routers
    found = [fields(line) for line in log.written]
    assert [(f["from"], f["to"]) for f in found] == [("guest", "router"), ("internet", "router"), ("(sync)", "router")]
    assert "mac" not in found[1]  # the provider's


@pytest.mark.parametrize("data", [b"", b"\x45", b"\x46" + bytes(10), b"\x60" + bytes(20), b"\xff" * 128, bytes(60)])
def test_nonsense_is_counted_and_nothing_else(log, data):
    log.take(packet(data=data), NOW)
    log.take(packet("a b=c\nBLOCKED", source="192.0.2.9"), NOW)
    log.minute(NOW)
    assert all(re.fullmatch(r"(BLOCKED|LEFT-OUT)( [a-z]+=\S+)+", line) for line in log.written)
    assert any(line.startswith("LEFT-OUT") for line in log.written)


def test_repeats_get_one_line_a_minute(log):
    for second in range(150):
        log.take(packet(port=40000 + second), NOW + second)
        if second % 60 == 59:
            log.minute(NOW + second)
    assert [int(fields(line)["packets"]) for line in log.written] == [1, 59, 60]
    log.minute(NOW + 180)
    log.minute(NOW + 240)
    log.take(packet(), NOW + 250)  # after a quiet minute, at once again
    assert [int(fields(line)["packets"]) for line in log.written] == [1, 59, 60, 30, 1]
    assert not log.left["inside"]


def test_one_device_does_not_hide_another(log):
    """Such as a television that tries six ports every minute."""
    for minute in range(55):
        for port in range(6):
            log.take(packet(port=40000 + minute, to_port=1000 + port), NOW + 60 * minute)
        log.minute(NOW + 60 * minute + 59)
    log.take(packet(mac=PHONE), NOW + 3300)
    assert fields(log.written[-1]).get("mac") == PHONE
    assert sum(fields(line).get("mac") == TV for line in log.written) == firewall_log.LINES_OF_ONE
    for port in range(60):
        log.take(packet(to_port=2000 + port), NOW + 3301)
    shown = [a["mac"] for a in log.state(NOW + 3302)["attempts"]]
    assert PHONE in shown and shown.count(TV) == firewall_log.SHOWN_OF_ONE


def test_a_flood_from_the_internet_hides_no_device(log):
    for n in range(2000):
        log.take(packet(card=1, out=None, source=f"192.0.{n // 250}.{n % 250}"), NOW)
    log.take(packet(), NOW)
    blocked = [fields(line) for line in log.written]
    assert sum(f["from"] == "internet" for f in blocked) == firewall_log.LINES_AN_HOUR
    assert blocked[-1]["from"] == "guest"
    log.minute(NOW)
    assert fields(log.written[-1]) == {"from": "internet", "packets": str(2000 - firewall_log.LINES_AN_HOUR)}
    log.take(packet(card=1, out=None, source="192.0.99.1"), NOW + 3600)  # the next hour has lines again
    assert fields(log.written[-1])["source"].startswith("192.0.99.1")


def test_the_memory_has_a_limit(log):
    for n in range(firewall_log.MOST_OPEN + 50):
        log.take(packet(mac=f"02:00:00:00:{n // 256:02x}:{n % 256:02x}"), NOW + n * 60)
    assert len(log.open) <= firewall_log.MOST_OPEN and len(log.shown) <= firewall_log.MOST_SHOWN


def test_what_the_firewall_left_out_is_told(log):
    log.counted({"at": NOW, "inside": 1000, "internet": 0})  # before this program started
    for _ in range(10):
        log.take(packet(), NOW + 1)
    log.counted({"at": NOW + 60, "inside": 1110, "internet": 0})
    log.counted({"at": NOW + 60, "inside": 1110, "internet": 0})  # the same numbers again
    assert not log.left["inside"]  # they could still be on their way
    log.counted({"at": NOW + 120, "inside": 1110, "internet": 0})
    assert log.left["inside"] == 100


def test_a_packet_that_arrives_later_than_it_was_counted_is_not_left_out(log):
    log.counted({"at": NOW, "inside": 0})
    log.counted({"at": NOW + 60, "inside": 1})
    log.take(packet(), NOW + 60.9)
    log.counted({"at": NOW + 120, "inside": 1})
    log.counted({"at": NOW + 180, "inside": 1})
    assert not log.left["inside"]


def test_seconds_that_are_not_exact_leave_nothing_out(log):
    """Ten packets a second, each counted up to a second before it arrives."""
    log.counted({"at": NOW, "inside": 0})
    for n in range(10 * 60 * 20):
        log.take(packet(), NOW + n / 10 + 0.05 + n % 10 / 11)
        if n % 600 == 599:
            log.counted({"at": NOW + (n + 1) / 10, "inside": n + 1})
    assert not log.left["inside"]


def test_the_firewall_counts_from_0_again_after_a_change(log):
    for at, count in ((0, 500), (60, 7), (120, 7)):
        log.counted({"at": NOW + at, "internet": count})
    log.counted({"at": NOW + 180, "internet": 7})
    assert log.left["internet"] == 7 and sum(log.hours.values()) == 7
    log.counted({"at": NOW + 240})  # the rules are not loaded
    log.counted({})
    log.minute(NOW + 24 * 3600)
    assert log.state(NOW)["internet"] == 0


def test_what_is_only_counted_is_not_said_to_be_left_out():
    log = Log({**CONFIG, "internet": False}, write=pytest.fail)
    for at, count in ((0, 0), (60, 900), (120, 950)):
        log.counted({"at": NOW + at, "internet": count})
    log.minute(NOW + 120)
    assert log.state(NOW)["internet"] == 950


# ---- for the page


def test_the_page_gets_what_devices_tried(log, tmp_path):
    for n in range(3):
        log.take(packet(port=40000 + n), NOW + n)
    log.take(packet(to_port=443), NOW + 9)
    log.take(packet(card=1, out=None, source="192.0.2.7"), NOW)
    file = tmp_path / firewall_log.STATE
    file.parent.mkdir(parents=True)
    file.write_text(json.dumps(log.state(NOW + 10)))
    found = firewall_log.read(tmp_path)
    assert found == log.state(NOW + 10)
    assert [(a["port"], a["packets"], a["mac"]) for a in found["attempts"]] == [(443, 1, TV), (22, 3, TV)]
    log.minute(NOW + 2 * 86400)
    assert not log.state(NOW)["attempts"]


@pytest.mark.parametrize(
    "bad",
    [
        "x",
        [],
        {"at": "now"},
        {"at": 5, "attempts": 7, "internet": "many"},
        {"at": 5, "attempts": [5, {}, {"reason": "other"}, {"reason": []}]},
    ],
)
def test_a_file_that_somebody_else_wrote_harms_nobody(tmp_path, bad):
    file = tmp_path / firewall_log.STATE
    file.parent.mkdir(parents=True)
    file.write_text(json.dumps(bad))
    found = firewall_log.read(tmp_path)
    assert not found or (found["attempts"], found["internet"]) == ([], 0)
    file.write_text(json.dumps({"at": 5, "attempts": [{"reason": "no-rule", "mac": "<b>", "to": 5, "source": ["x"]}]}))
    [one] = firewall_log.read(tmp_path)["attempts"]
    assert set(one.values()) == {"no-rule", None, ""}


def test_both_routers_tell_the_page(both, monkeypatch):  # noqa: F811
    now, service = both.clock(), Service(both)
    for router, mac, last in ((both.a, TV, now - 50), (both.b, PHONE, now - 5)):
        file = router.changes.root / firewall_log.STATE
        file.parent.mkdir(parents=True)
        one = {
            "reason": "no-rule",
            "from": "guest",
            "to": "home",
            "protocol": "tcp",
            "mac": mac,
            "source": "10.10.30.9",
        }
        one |= {"destination": "10.10.10.9", "port": 22, "packets": 2, "last": last}
        file.write_text(json.dumps({"at": now, "since": now - 99, "attempts": [one], "internet": 20}))
    (both.a.changes.kept / "devices.json").write_text(json.dumps({TV: {"name": "tv"}}))
    said = service.ask("attempts", "viewer")["ok"]
    assert [(a["router"], a["name"], bool(a["text"])) for a in said["attempts"]] == [("b", "", True), ("a", "tv", True)]
    assert (said["internet"], said["routers"]) == (40, {"a": True, "b": True})
    assert said["since"] == {"a": now - 99, "b": now - 99}
    (both.a.changes.root / firewall_log.STATE).write_text(json.dumps({"at": now - control.WRITING_SECONDS - 1}))
    (both.b.changes.root / firewall_log.STATE).unlink()
    assert service.ask("attempts")["ok"]["routers"] == {"a": False, "b": False}


# ---- the program, and who counts for it


def test_its_files_belong_to_nobody_else():
    """The list of blocked devices is in the same folder, and a device must not get out of it."""
    assert firewall_log.COUNTED.name not in {blocked.NAME, seen.NAME, timeline.monitor.LISTED}
    taken = {name for file in Path(firewall_log.__file__).parent.rglob("*.py") if file.name != "firewall_log.py"
             for name in re.findall(r'"([\w-]+\.json)"', file.read_text())}  # fmt: skip
    assert firewall_log.COUNTED.name not in taken and "blocked.json" in taken


def test_it_gives_up_its_rights_before_it_reads(monkeypatch):
    """And hands over the socket, which stays open only if that is said."""
    s, started = mock.Mock(fileno=lambda: 7), []
    monkeypatch.setattr(firewall_log.os, "execvp", lambda name, command: started.append((name, command)))
    monkeypatch.setattr(firewall_log, "subscribe", lambda: s)
    firewall_log.main([])
    [(name, command)] = started
    assert name == command[0] == "setpriv" and {"--inh-caps=-all", "--ambient-caps=-all"} <= set(command)
    assert command[-2:] == ("routemox.firewall_log", "7")
    s.set_inheritable.assert_called_once_with(True)


@pytest.mark.parametrize("code", [0, 1, 16])  # EPERM, and EBUSY if another program has the group
def test_it_does_not_go_on_if_the_kernel_refuses(monkeypatch, code):
    sent = []
    s = mock.Mock(send=sent.append, recv=lambda _: struct.pack("=IHHIIi", 36, 2, 0, 1, 0, -code) + bytes(16))
    fake = mock.Mock(wraps=socket, socket=lambda *_: s, AF_NETLINK=16)
    monkeypatch.setattr(firewall_log, "socket", fake)
    if code:
        with pytest.raises(OSError):
            firewall_log.subscribe()
    else:
        assert firewall_log.subscribe() is s
    length, kind, flags = struct.unpack_from("=IHH", sent[0])
    assert (length, kind, flags) == (len(sent[0]), firewall_log.SETUP, 5)  # with an answer, or nobody hears of an error
    assert struct.unpack_from(">H", sent[0], 18)[0] == firewall_log.GROUP


def test_it_learns_a_change_of_the_networks(raw, logged):
    off, other = copy.deepcopy(raw), copy.deepcopy(raw)
    off["firewall_log"] = {"enabled": False}
    other["firewall_log"] = {"enabled": True}
    unit = firewall_log.UNIT
    for before, after, step in (
        (off, logged, f"systemctl enable --now {unit}.service"),
        (logged, off, f"systemctl disable --now {unit}.service"),
        (logged, other, f"systemctl restart {unit}"),
    ):
        steps = plan(before, after)
        assert [d for d in steps if unit in d] == [step]
        loads = [d for d in steps if d.startswith("nft --file") or d == "ACTION load-log"]
        adds = {"enable": [f"nft --file {firewall.LOG_FILE}"], "restart": ["ACTION load-log"]}.get(step.split()[1], [])
        assert loads == ["nft --file /etc/nftables.conf", *adds]  # the table first: it is made anew


@pytest.mark.parametrize("turned_on", [True, False])
def test_if_the_kernel_refuses_the_log_only_turning_it_on_fails(tmp_path, raw, logged, turned_on):
    """Every other change must still be possible on a host without the module."""
    after = copy.deepcopy(logged)
    after["networks"]["guest"]["can_reach"] = ["devices"]
    applier = Applier(
        "a", tmp_path, lambda *c, **_: SimpleNamespace(returncode=firewall.LOG_FILE in c, stdout="", stderr="")
    )
    before = load(raw | {"firewall_log": {"enabled": False}}) if turned_on else load(logged)
    steps = apply.steps(*(generate.files(s, "a") for s in (before, load(after))), before, load(after), True, "a")
    log = [s for s in steps if "log" in s[1] or firewall.LOG_FILE in s]
    [step] = [s for s in log if s[0] in ("ACTION", "nft")]
    if turned_on:
        assert step[0] == "nft"  # its failure counts
    else:
        assert applier.act(step[1], {}, load(after)) is None


def test_nothing_is_written_down_twice_when_going_back_to_a_table_that_is_refused(tmp_path, logged, monkeypatch):
    """The table that is there has its log statements already."""
    ran, after = [], copy.deepcopy(logged)
    after["networks"]["guest"]["can_reach"] = ["devices"]

    def run(*command):
        ran.append(" ".join(command))
        refused = command[:2] == ("nft", "--check")
        return SimpleNamespace(returncode=int(refused), stdout=addresses(load(after)), stderr="")

    monkeypatch.setattr(apply.health, "kea", lambda _: {"result": 0})
    failed = Applier("a", tmp_path, run).apply(settings.write(logged), settings.write(after), carry_on=True)
    assert failed == ["nft"] and ran
    assert not {"nft --file /etc/nftables.conf", f"nft --file {firewall.LOG_FILE}"} & set(ran)


def test_without_the_module_only_the_log_is_missing(logged):
    """nft loads a file completely or not at all, and the kernel refuses a log rule then."""
    files = generate.files(load(logged), "a")
    assert "log prefix" not in files["/etc/routemox/firewall.nft"]
    unit = files["/etc/systemd/system/nftables.service.d/routemox.conf"]
    assert f"ExecStartPost=-/usr/sbin/nft --file {firewall.LOG_FILE}" in unit  # "-": a failure does not count


def test_a_device_in_the_tunnel_has_a_limit_of_its_own(logged):
    laptop = {"name": "laptop", "public_key": "A" * 43 + "=", "host": 7}
    logged["wireguard"] = {"enabled": True, "third_octet": 77, "devices": [laptop]}
    text = firewall.table(load(logged), "a")
    for version, src, dst in ((4, "10.10.77.7", "10.10.10.9"), (6, "fd12:3456:789a:4d::7", "fd12:3456:789a:a::9")):
        one = {"iif": "vpn", "src": src, "dst": dst, "mac": ""}
        assert logs(text, **one)[0] and not logs(text, **one, over=(f"log_senders{version}",))[0]


def test_it_reads_and_writes_until_it_is_ended(tmp_path, log):
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    data = bytes(4) + b"".join(attribute(k, v) for k, v in packet().items())
    (tmp_path / "counted").write_text(json.dumps({"at": NOW, "inside": 1, "internet": 5}))
    left, times = iter([True, True, False]), iter([NOW, NOW, NOW + 1, NOW + 61, NOW + 62])
    with ours, theirs:
        for _ in range(2):
            theirs.send(struct.pack("=IHHII", 16 + len(data), firewall_log.PACKET, 0, 0, 0) + data)
        state = tmp_path / "blocked.json"
        firewall_log.listen(ours, log, state, tmp_path / "counted", lambda: next(times), lambda: next(left))
    assert [fields(line)["packets"] for line in log.written] == ["1", "1"]
    assert json.loads(state.read_text())["attempts"][0]["packets"] == 2


def test_only_what_the_program_needs_is_in_its_file(logged):
    files = generate.files(load(logged), "a")
    config = json.loads(files[str(firewall_log.CONFIG)])
    assert config["cards"]["vlan300"] == "guest" and config["internet"] is True
    Log(config)
    unit = f"{firewall_log.UNIT}.service"
    assert unit in setup.services(load(logged))[0] and unit in setup.NOT_NEEDED
    logged["firewall_log"] = {"internet": True}  # not enabled
    site = load(logged)
    assert site.firewall_log is None and unit in setup.services(site)[1]
    assert str(firewall_log.CONFIG) not in generate.files(site, "a")


def test_the_watch_service_counts_for_it(raw, tmp_path, monkeypatch):
    asked = []

    def nft(*command, **_):
        asked.append(command[-1])
        found = {"nftables": [{"metainfo": {}}, {"counter": {"name": command[-1], "packets": 5, "bytes": 9}}]}
        return SimpleNamespace(returncode=0, stdout=json.dumps(found))

    monkeypatch.setattr(live, "run", nft)
    monkeypatch.setattr(firewall_log, "COUNTED", tmp_path / "blocked.json")
    off = copy.deepcopy(raw)
    raw["firewall_log"] = {"enabled": True}
    w = live.Watch("a", load(raw))
    for now in range(1000, 1119, 1):
        w.look_after_firewall_log(now)
    assert json.loads((tmp_path / "blocked.json").read_text()) == {"at": 1060, "inside": 5, "internet": 5}
    assert sorted(asked) == ["blocked_inside"] * 2 + ["blocked_internet"] * 2
    live.Watch("a", load(off)).look_after_firewall_log(5000)
    assert len(asked) == 4
    assert replace(load(raw).firewall_log, internet=True) != load(raw).firewall_log
