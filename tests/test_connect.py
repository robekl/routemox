"""A server with several addresses, of which some lead nowhere."""

import socket
import time

import pytest

from routemox import connect, download, providers

SIX, FOUR = socket.AF_INET6, socket.AF_INET


@pytest.fixture
def server():
    with socket.create_server(("127.0.0.1", 0)) as s:
        yield s.getsockname()


class Ways:
    """Connections on their way. `lost`: addresses that never answer. `no_way`: those that fail at once."""

    def __init__(self, lost=(), no_way=()):
        self.lost, self.no_way, self.begun, self.kept = lost, no_way, [], []

    def begin(self, family, kind, protocol, where):
        self.begun.append(where[0])
        if where[0] in self.no_way:
            raise OSError("no way")
        if where[0] not in self.lost:
            return connect.begin(family, kind, protocol, where)
        ours, theirs = socket.socketpair()  # with nobody who reads, it is soon not ready to write any more
        ours.setblocking(False)
        with pytest.raises(BlockingIOError):
            while True:
                ours.send(b"x" * 65536)
        self.kept.append((ours, theirs))
        return ours


def known(monkeypatch, *addresses):
    found = [(family, socket.SOCK_STREAM, 6, "", where) for family, where in addresses]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_, **__: found)


@pytest.mark.parametrize("more", [{"lost": range(6)}, {"no_way": range(6)}])
def test_broken_ipv6_costs_a_moment_and_not_one_wait_for_each_address(monkeypatch, server, more):
    six = [f"2001:db8::{i}" for i in range(6)]
    known(monkeypatch, *((SIX, (a, 443, 0, 0)) for a in six), (FOUR, server))
    ways, began = Ways(**{how: [six[i] for i in which] for how, which in more.items()}), time.monotonic()
    s = connect.connect(("x.example", 443), 30, begin=ways.begin)
    assert time.monotonic() - began < 2 * connect.NEXT_SECONDS
    assert s.getpeername() == server and s.gettimeout() == 30
    assert ways.begun == [six[0], server[0]]
    assert all(ours.fileno() == -1 for ours, _ in ways.kept)  # closed
    s.close()


def test_one_that_refuses_is_not_waited_for(monkeypatch, server):
    with socket.create_server(("127.0.0.1", 0)) as gone:
        closed = gone.getsockname()
    known(monkeypatch, (FOUR, closed), (FOUR, server))
    monkeypatch.setattr(connect, "NEXT_SECONDS", 20)
    began = time.monotonic()
    connect.connect(("x.example", 443), 30).close()
    assert time.monotonic() - began < 5


def test_nobody_answers(monkeypatch):
    known(monkeypatch, (SIX, ("2001:db8::1", 443, 0, 0)), (FOUR, ("192.0.2.1", 443)))
    ways, began = Ways(lost=("2001:db8::1", "192.0.2.1")), time.monotonic()
    with pytest.raises(TimeoutError):
        connect.connect(("x.example", 443), 0.5, begin=ways.begin)
    assert 0.4 < time.monotonic() - began < 3
    assert len(ways.kept) == 2 and all(ours.fileno() == -1 for ours, _ in ways.kept)
    with pytest.raises(OSError, match="no way"):
        connect.connect(("x.example", 443), 5, begin=Ways(no_way=("2001:db8::1", "192.0.2.1")).begin)


def test_the_kinds_take_turns_and_the_first_one_stays_first():
    def order(text):
        return "".join(str(kind) for kind, _ in connect.in_turn([(int(c), i) for i, c in enumerate(text)]))

    assert [order(text) for text in ("666644", "4466", "44", "")] == ["646466", "4646", "44", ""]


@pytest.mark.parametrize(
    "ask", [lambda: providers.fetch("https://x.example/a"), lambda: download.fetch("https://x.example/a", 9)]
)
def test_every_request_goes_this_way(monkeypatch, ask):
    asked = []

    def refuse(address, *_):
        asked.append(address)
        raise OSError("no way")

    providers.opener.cache_clear()
    monkeypatch.setattr(connect, "connect", refuse)
    with pytest.raises((providers.Failed, download.Useless)):
        ask()
    providers.opener.cache_clear()
    assert asked == [("x.example", 443)]
