"""DNS questions to a server of one's choice, with packets as RFC 1035 describes them."""

import io
import struct
from unittest import mock

import pytest

from routemox import lookup


def text(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def answer(asked, *records, count=None, flags=b"\x81\x80"):
    """records: (kind, data). Each one's name points back to the question."""
    out = asked[:2] + flags + struct.pack(">4H", 1, len(records) if count is None else count, 0, 0) + asked[12:]
    for kind, data in records:
        out += b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 60, len(data)) + data
    return out


def test_addresses_names_and_texts():
    asked = lookup.question("example.com", lookup.A)
    assert lookup.read(answer(asked, (1, bytes([192, 0, 2, 7])), (5, text("x"))), asked, lookup.A) == ["192.0.2.7"]
    asked = lookup.question("example.com", lookup.NS)
    pointing = b"\x03ns1\xc0\x0c"  # "ns1", and then the name in the question
    assert lookup.read(answer(asked, (2, pointing), (2, text("NS.Other.org"))), asked, lookup.NS) == [
        "ns1.example.com",
        "ns.other.org",
    ]
    asked = lookup.question("example.com", lookup.TXT)
    pieces = b"\x03one\x03two"
    assert lookup.read(answer(asked, (16, pieces), (16, b"\x01x")), asked, lookup.TXT) == ["onetwo", "x"]
    assert lookup.read(answer(asked), asked, lookup.TXT) == []


def test_an_address_behind_an_alias_belongs_to_the_other_name():
    asked = lookup.question("www.example.com", lookup.AAAA)
    packet = answer(asked, (5, text("home.example.org")), count=2)
    address = bytes.fromhex("fd00") + bytes(13) + b"\x05"
    packet += text("home.example.org") + struct.pack(">HHIH", lookup.AAAA, 1, 60, 16) + address
    assert lookup.records(packet, asked, lookup.AAAA) == [("home.example.org", "fd00::5")]


class Secure:
    """A server for DNS over TLS, without the TLS: what it says comes with its length first."""

    def __init__(self, says):
        self.says, self.sent = says, b""

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def sendall(self, data):
        self.sent += data

    def makefile(self, _):
        return io.BytesIO(self.says(self.sent[2:]))


@pytest.mark.parametrize(
    ("cut", "expected"), [(None, [("example.com", "10.0.0.5")]), (20, None), (0, None)], ids=("whole", "cut", "nothing")
)
def test_a_question_over_tls(monkeypatch, cut, expected):
    def says(asked):
        packet = answer(asked, (lookup.A, bytes([10, 0, 0, 5])))
        return (struct.pack(">H", len(packet)) + packet)[:cut]

    server, asked_for = Secure(says), []
    monkeypatch.setattr(lookup.socket, "create_connection", lambda where, _: asked_for.append(where) or server)

    class Context:
        def wrap_socket(self, one, server_hostname):
            asked_for.append(server_hostname)
            return one

    monkeypatch.setattr(lookup.ssl, "create_default_context", Context)
    assert lookup.ask_over_tls("example.com", lookup.A, "192.0.2.1", "dns.example", 853) == expected
    assert asked_for == [("192.0.2.1", 853), "dns.example"]
    assert int.from_bytes(server.sent[:2]) == len(server.sent) - 2


def test_a_server_for_dns_over_tls_that_does_not_answer(monkeypatch):
    monkeypatch.setattr(lookup.socket, "create_connection", mock.Mock(side_effect=OSError))
    assert lookup.ask_over_tls("example.com", lookup.A, "192.0.2.1", "dns.example", 853) is None


def test_what_is_no_answer_to_the_question():
    asked = lookup.question("example.com", lookup.A)
    good = answer(asked, (1, bytes([192, 0, 2, 7])))
    other = lookup.question("example.org", lookup.A)
    loop = asked[:2] + good[2:12] + asked[12:] + b"\xc0" + bytes([len(asked)])  # a name that points to itself
    for packet in (
        b"",
        good[:20],
        good[:-1],
        b"zz" + good[2:],
        asked,
        answer(asked[:2] + other[2:], (1, b"abcd")),
        answer(asked, count=9),
        loop,
        answer(asked, (1, b"abc")),
    ):
        assert lookup.read(packet, asked, lookup.A) is None


@pytest.mark.parametrize("name", ["", "a..b", "x" * 64 + ".com"])
def test_what_is_no_name(name):
    with pytest.raises(lookup.Malformed):
        lookup.question(name, lookup.A)


def test_a_question_goes_to_the_server_that_was_named(monkeypatch):
    sent = []

    class Socket:
        def __init__(self, *_):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def settimeout(self, _):
            pass

        def connect(self, to):
            sent.append(to)

        def send(self, asked):
            self.asked = asked

        def recv(self, _):
            return answer(self.asked, (16, b"\x01x"))

    monkeypatch.setattr(lookup.socket, "socket", Socket)
    assert lookup.ask("example.com", lookup.TXT, "192.0.2.53") == ["x"]
    assert sent == [("192.0.2.53", 53)]


def test_the_servers_of_the_nearest_domain():
    known = {("example.com", 2): ["ns1.example.net", "ns2.example.net"], ("ns1.example.net", 1): ["192.0.2.1"]}
    known["com", 2] = ["wrong"]
    asked = []

    def ask(name, kind, server):
        if server == "silent":
            return None
        asked.append(name)
        return known.get((name, kind), [])

    assert lookup.servers("_acme-challenge.router.example.com", ask, ("silent", "9.9.9.9")) == ["192.0.2.1"]
    assert asked[:3] == ["_acme-challenge.router.example.com", "router.example.com", "example.com"]
    assert lookup.servers("router.example.org", ask, ("9.9.9.9",)) == [] and "org" not in asked
