"""Which device has a connection: what the kernel is asked, what its answer means, and what a sensor is told."""

import errno
import json
import os
import socket
import struct
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest
from conftest import load

from routemox import connection, generate, keys, monitor, ondemand
from routemox.generate import services

WAN, SERVER, PHONE, WEB = "198.51.100.5", "192.0.2.7", "10.10.10.61", "10.10.10.50"
SIX, THERE = "2001:db8:0:1::61", "2001:db8:ffff::7"
TCP, UDP = 6, 17


class Kernel:
    """A table of connections: [(how the first packet looked, how the answers look)], each (protocol, address, port, to
    which address, to which port)"""

    def __init__(self, *table, own=(WAN,)):
        self.table, self.own, self.asked = table, own, []

    def __call__(self, part, kind, data):
        self.asked.append((part, kind))
        family = data[0]
        if kind == connection.GET_ROUTE:
            assert (part, data[1]) == (connection.ROUTES, 32 if family == socket.AF_INET else 128)
            to = socket.inet_ntop(family, connection.attributes(data[12:])[connection.TO])
            if not self.own:
                return None
            head = bytes([family, *[0] * 6, 2 if to in self.own else 1]) + bytes(4)
            own = socket.inet_pton(family, self.own[0] if family == socket.AF_INET else SIX)
            return head + connection.attribute(connection.OWN_ADDRESS, own)
        assert (part, kind) == (connection.NETFILTER, connection.GET_CONNECTION)
        asked = connection.unpacked(family, connection.attributes(data[4:])[connection.ASKED])[1:]
        for ways in self.table:
            if asked in ways:
                both = zip((connection.ASKED, connection.ANSWERED), ways, strict=True)
                return data[:4] + b"".join(
                    connection.attribute(connection.NESTED | k, connection.packed((family, *way))) for k, way in both
                )
        return None


FROM_INSIDE = (TCP, PHONE, 50000, SERVER, 443), (TCP, SERVER, 443, WAN, 41003)
FORWARDED = (TCP, SERVER, 50001, WAN, 443), (TCP, WEB, 8443, SERVER, 50001)
OWN = (UDP, WAN, 40000, SERVER, 53), (UDP, SERVER, 53, WAN, 40000)
V6 = (UDP, SIX, 50000, THERE, 443), (UDP, THERE, 443, SIX, 50000)


@pytest.mark.parametrize(
    ("asked", "expected"),
    [
        (("tcp", SERVER, 443, None, 41003), (PHONE, 50000, "inside", False)),
        (("tcp", SERVER, 443, WAN, 41003), (PHONE, 50000, "inside", False)),
        (("tcp", SERVER, 50001, WAN, 443), (WEB, 8443, "internet", False)),
        (("udp", SERVER, 53, None, 40000), (WAN, 40000, "inside", True)),
        (("udp", THERE, 443, SIX, 50000), (SIX, 50000, "inside", False)),
        (("udp", SERVER, 443, WAN, 41003), None),  # another protocol
        (("tcp", SERVER, 443, "198.51.100.6", 41003), None),  # the WAN had another address
    ],
)
def test_the_side_at_home_is_found(asked, expected):
    found = connection.find(*asked, talk=Kernel(FROM_INSIDE, FORWARDED, OWN, V6))
    assert (found and tuple(found.values())) == expected


def test_without_internet_access_there_is_no_address_to_ask_for():
    kernel = Kernel(FROM_INSIDE, own=())
    assert connection.find("tcp", SERVER, 443, None, 41003, kernel) is None
    assert connection.NETFILTER not in {part for part, _ in kernel.asked}


def test_an_attribute_has_the_form_of_the_kernel():
    """netlink(7): the length counts the header and not what fills it up"""
    data = connection.attribute(1, b"abc")
    assert data == struct.pack("=HH", 7, 1) + b"abc\0"
    assert connection.attributes(data + connection.attribute(connection.NESTED | 2, b"")) == {1: b"abc", 2: b""}
    assert connection.attributes(b"\1\0\0\0" + data) == {}  # a length that cannot be


@pytest.mark.parametrize(
    ("code", "expected"), [(errno.ENOENT, None), (errno.ENETUNREACH, None), (errno.EPERM, OSError)]
)
def test_an_error_is_not_the_same_as_nothing_there(monkeypatch, code, expected):
    """Without its right, this program must not seem to find nothing."""
    linux = {"AF_NETLINK": 16, "SOCK_RAW": 3}

    class Socket:
        def __init__(self, *_):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        settimeout = bind = lambda *_: None

        def sendto(self, data, _):
            assert struct.unpack_from("=IHH", data) == (len(data), connection.GET_CONNECTION, connection.REQUEST)

        def recv(self, _):
            return struct.pack("=IHHIIi", 36, connection.ERROR, 0, 1, 0, -code) + bytes(16)

    monkeypatch.setattr(connection, "socket", SimpleNamespace(socket=Socket, **linux))
    if expected is None:
        assert connection.talk(connection.NETFILTER, connection.GET_CONNECTION, b"1234") is None
    else:
        with pytest.raises(expected):
            connection.talk(connection.NETFILTER, connection.GET_CONNECTION, b"1234")


# ---- the program behind its socket


@pytest.fixture
def program():
    """It runs in a thread, and answers with the question."""
    path = f"/tmp/routemox-connection-{os.getpid()}.sock"  # noqa: S108 - a longer path does not fit on a Mac
    Path(path).unlink(missing_ok=True)
    opened = socket.socket(socket.AF_UNIX)
    opened.bind(path)
    opened.listen()
    asked = []
    answer = lambda c: connection.answer(c, lambda *q: asked.append(q))  # noqa: E731
    thread = threading.Thread(target=ondemand.answer_each, args=(opened, answer, ondemand.Quiet(0.5)))
    thread.start()
    yield SimpleNamespace(path=path, asked=asked)
    thread.join(10)
    opened.close()
    Path(path).unlink()


@pytest.fixture
def program_says():
    def ask(error):
        ours, theirs = socket.socketpair()
        with ours, theirs:
            theirs.sendall(json.dumps(("tcp", SERVER, 443, None, 41003)).encode() + b"\n")
            connection.answer(ours, mock.Mock(side_effect=error))
            ours.close()
            if not theirs.recv(100):
                raise OSError

    return ask


def test_only_a_question_in_its_right_form_gets_to_the_kernel(program):
    good = ("tcp", SERVER, 443, None, 41003)
    bad = [
        ("icmp", SERVER, 443, None, 1),
        ("tcp", SERVER, 0, None, 1),
        ("tcp", SERVER, 65536, None, 1),
        ("tcp", SERVER, True, None, 1),
        ("tcp", SERVER, "443", None, 1),
        ("tcp", None, 443, WAN, 1),
        ("tcp", "192.0.2.07", 443, None, 1),
        ("tcp", "2001:DB8::1", 443, SIX, 1),
        ("tcp", SERVER, 443, SIX, 1),  # two kinds of addresses
        ("tcp", SERVER, 443),
        ("tcp", ["x"], 443, None, 1),
        (["tcp"], SERVER, 443, None, 1),
    ]
    for question in bad:
        with pytest.raises(OSError):
            connection.ask(*question, path=program.path)
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(program.path)
        s.sendall(b"x" * 5000)
    assert connection.ask(*good, path=program.path) is None
    assert program.asked == [good]


def test_an_error_of_the_kernel_is_written_down(program_says, capsys):
    """Somebody has to find out why, and the sensor only hears that it did not work."""
    with pytest.raises(OSError):
        program_says(PermissionError("x"))
    assert capsys.readouterr().out


# ---- what a sensor gets


QUERY = f"protocol=tcp&outside={SERVER}&outside_port=443&wan_port=41003"
NOW = 1_800_000_000


@pytest.fixture
def sensor(tmp_path, raw, monkeypatch):
    """ask(query, side): what the interface of router a says if the kernel finds this side"""
    laptop = {"name": "laptop", "public_key": "A" * 43 + "=", "host": 7}
    raw["wireguard"] = {"enabled": True, "third_octet": 77, "devices": [laptop]}
    there = SimpleNamespace(questions=[], folder=tmp_path, role="MASTER", fails=False)
    (tmp_path / "places.json").write_text(json.dumps(services.places(load(raw))))
    (tmp_path / "keys.json").write_text(
        json.dumps({"s": {"hash": keys.hashed("k"), "reads": [keys.STATUS, keys.CONNECTIONS]}})
    )
    monkeypatch.setattr(monitor, "PLACES", tmp_path / "places.json")
    monkeypatch.setitem(monitor.silent, "until", 0)
    device = {"mac": "02:00:00:00:00:61", "name": "phone", "address": PHONE, "network": "home", "here": True}
    device |= {"last_renewal": NOW - 60, "ipv6": [{"address": SIX, "network": "home", "last_seen": NOW - 9}]}
    before = {**device, "mac": "02:00:00:00:00:99", "name": "old", "here": False, "last_renewal": NOW - 9000}
    before["ipv6"] = [{"address": SIX, "network": "devices", "last_seen": NOW - 900}]
    nameless = {**device, "mac": "02:00:00:00:00:62", "name": "", "address": "10.10.20.8", "ipv6": []}
    nameless["network"] = "devices"
    devices = [before, device, nameless, {**before, "mac": "02:00:00:00:00:98"}]
    (tmp_path / "listed.json").write_text(json.dumps({"at": NOW, "devices": devices}))

    def ask(query=QUERY, side=None, own=False, by="inside"):
        report = {"role": there.role, "at": NOW, "router": "a", "pair": True, "failed": []}
        (tmp_path / "status.json").write_text(json.dumps(report))

        def kernel(*question):
            there.questions.append(question)
            if there.fails:
                raise OSError
            return side and {"address": side, "port": 50000, "opened_from": by, "own": own}

        monkeypatch.setattr(monitor.connection, "ask", kernel)
        asked = {"PATH": "/api/v1/connection", "QUERY": query, "HTTPS": "on", "AUTHORIZATION": "Bearer k"}
        head, _, text = (
            monitor.Monitor(tmp_path, tmp_path / "keys.json", None, lambda: NOW).answer(asked).partition(b"\r\n\r\n")
        )
        code = int(head.split()[1])
        return json.loads(text) if code == 200 else code

    there.ask = ask
    return there


def test_a_sensor_learns_which_device_it_was(sensor):
    said = sensor.ask(side=PHONE)
    assert said == {
        "found": True,
        "inside_address": PHONE,
        "inside_port": 50000,
        "opened_from": "inside",
        "mac": "02:00:00:00:00:61",
        "name": "phone",
        "network": "home",
        "router": None,
    }
    assert sensor.questions == [("tcp", SERVER, 443, None, 41003)]
    assert sensor.ask(QUERY.replace("tcp", "TCP"), side=PHONE) == said  # as Suricata writes it


def test_what_is_not_there_has_the_same_fields(sensor):
    said = sensor.ask()
    assert said.pop("found") is False and set(said.values()) == {None}
    assert said.keys() == sensor.ask(side=PHONE).keys() - {"found"}


@pytest.mark.parametrize(
    ("side", "own", "expected"),
    [
        (SIX, False, ("02:00:00:00:00:61", "phone", "home", None)),  # the one that used it last
        ("10.10.20.8", False, ("02:00:00:00:00:62", None, "devices", None)),
        ("10.10.10.77", False, (None, None, "home", None)),  # it has no lease, and nobody has noticed it yet
        ("10.10.10.3", False, (None, None, "home", "b")),  # the idle router goes out through this one
        (WAN, True, (None, None, None, "a")),
        ("10.10.10.1", True, (None, None, "home", "a")),
        ("2001:db8:0:1::99", False, (None, None, None, None)),
    ],
)
def test_what_is_known_about_an_address_at_home(sensor, side, own, expected):
    said = sensor.ask(side=side, own=own)
    assert tuple(said[part] for part in ("mac", "name", "network", "router")) == expected


def test_a_wireguard_device_has_a_name_and_no_mac_address(sensor):
    said = sensor.ask(side="10.10.77.7")
    assert (said["mac"], said["name"], said["network"]) == (None, "laptop", "(vpn)")


@pytest.mark.parametrize(
    "query",
    [
        "",
        "protocol=tcp",
        QUERY + "&wan_port=1",
        QUERY + "&other=1",
        QUERY.replace("tcp", "icmp"),
        QUERY.replace("443", "65536"),
        QUERY.replace("443", "0"),
        QUERY.replace("443", "٤"),
        QUERY.replace("443", "4" * 500),
        QUERY.replace(SERVER, "name.example"),
        QUERY + "&wan=",
        QUERY + f"&wan={SIX}",
        QUERY.replace(SERVER, THERE),  # IPv6 without the device's address
        QUERY.replace(SERVER, "192.0.2.7%00"),
    ],
)
def test_what_is_no_question_is_refused_before_anybody_is_asked(sensor, query):
    assert sensor.ask(query) == 400
    assert not sensor.questions


def test_an_ipv6_address_may_come_in_either_form(sensor):
    for address in (SIX.upper(), SIX.replace(":", "%3A"), SIX.replace("::", ":0:0:0:")):
        query = QUERY.replace(SERVER, THERE.replace(":", "%3a")) + f"&wan={address}"
        assert sensor.ask(query, side=SIX)["found"]
    assert set(sensor.questions) == {("tcp", THERE, 443, SIX, 41003)}


def test_the_idle_router_does_not_say_that_there_is_nothing(sensor):
    sensor.role = "BACKUP"
    assert sensor.ask(side=PHONE) == 503
    assert not sensor.questions


def test_a_fault_is_not_the_same_as_nothing_there(sensor):
    sensor.fails = True
    assert sensor.ask() == sensor.ask() == 503
    assert len(sensor.questions) == 1  # many questions must not keep a monitoring system waiting
    monitor.silent["until"] = NOW
    sensor.fails = False
    assert sensor.ask(side=PHONE)["found"]


def test_what_ended_can_be_looked_up_as_long_as_what_was_closed(site):
    """The kernel keeps a TCP connection that was closed in the normal way for 120 seconds (nf_conntrack-sysctl.rst)."""
    said = generate.files(site, "a")["/etc/sysctl.d/60-routemox.conf"]
    for name in ("tcp_timeout_close", "udp_timeout"):
        assert f"net.netfilter.nf_conntrack_{name} = 120\n" in said


def test_udp_that_is_in_use_stays_open_for_the_5_minutes_of_rfc_4787(site):
    assert (
        "net.netfilter.nf_conntrack_udp_timeout_stream = 300\n"
        in generate.files(site, "a")["/etc/sysctl.d/60-routemox.conf"]
    )
