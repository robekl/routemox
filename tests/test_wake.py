"""Wake-on-LAN: the packet, and into which networks it goes."""

import json
import socket

import pytest
from test_change import Pair
from test_control import Service, codes

from routemox import __main__, control, wake

MAC = "02:00:00:00:00:61"
BROADCAST = ("255.255.255.255", wake.PORT)


class Sockets:
    """Remembers what was sent out of which card. Some cards may be missing."""

    def __init__(self, missing=()):
        self.missing, self.sent = missing, []

    def __call__(self, family, kind):
        assert (family, kind) == (socket.AF_INET, socket.SOCK_DGRAM)
        return Socket(self)


class Socket:
    def __init__(self, all_of_them):
        self.all, self.card, self.may = all_of_them, None, False

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def setsockopt(self, level, option, value):
        assert level == socket.SOL_SOCKET
        if option == socket.SO_BROADCAST:
            self.may = value == 1
        else:
            assert option == wake.socket.SO_BINDTODEVICE
            if value.decode() in self.all.missing:
                raise OSError("no such device")
            self.card = value.decode()

    def sendto(self, data, to):
        assert self.may and self.card  # or the kernel refuses it, or sends it into one network only
        self.all.sent.append((self.card, data, to))


@pytest.fixture(autouse=True)
def linux(monkeypatch):
    monkeypatch.setattr(wake.socket, "SO_BINDTODEVICE", 25, raising=False)  # not on every computer


def test_the_packet():
    data = wake.packet(MAC)
    assert len(data) == 102
    assert data == b"\xff" * 6 + b"\x02\0\0\0\0\x61" * 16


def test_it_goes_into_every_network(site):
    sockets = Sockets()
    assert wake.wake(site, MAC, make=sockets) == list(site.networks)
    assert {(card, to) for card, _, to in sockets.sent} == {(n.interface, BROADCAST) for n in site.networks.values()}
    assert {data for _, data, _ in sockets.sent} == {wake.packet(MAC)}


def test_it_goes_only_where_the_device_is_if_that_is_known(site):
    sockets = Sockets()
    assert wake.wake(site, MAC, "guest", sockets) == ["guest"]
    assert {card for card, *_ in sockets.sent} == {site.networks["guest"].interface}
    assert wake.wake(site, MAC, "a network that has gone", Sockets()) == list(site.networks)


def test_one_card_that_is_missing_does_not_stop_the_others(site):
    first, *rest = site.networks.values()
    sockets = Sockets(missing=(first.interface,))
    assert wake.wake(site, MAC, make=sockets) == [n.name for n in rest]
    assert wake.wake(site, MAC, make=Sockets([n.interface for n in site.networks.values()])) == []


def test_on_the_page(tmp_path, raw, monkeypatch):
    service, woken = Service(Pair(tmp_path, raw)), []
    now = service.pair.clock()
    lease = {"hw-address": MAC, "ip-address": "10.10.30.7", "subnet-id": 300, "cltt": now, "valid-lft": 999}
    answers = {"result": 0, "arguments": {"leases": [lease]}}
    monkeypatch.setattr(control.health, "kea", lambda *_, **__: answers)
    monkeypatch.setattr(wake, "wake", lambda site, mac, network: woken.append((mac, network)) or ["home"])
    assert codes(service.ask("wake", "viewer", mac=MAC)) == {"not-allowed"}
    assert service.ask("wake", mac=MAC.upper().replace(":", "-")) == {"ok": {"networks": ["home"]}}
    assert woken == [(MAC, "guest")]
    assert [p["where"] for p in service.ask("wake", mac="tv")["problems"]] == ["mac"]
    assert len(woken) == 1
    answers["result"] = 1  # the DHCP server does not know now
    service.ask("wake", mac=MAC)
    assert woken[-1] == (MAC, None)
    monkeypatch.setattr(wake, "wake", lambda *_: [])
    assert codes(service.ask("wake", mac=MAC)) == {"failed"}


def test_the_command(tmp_path, raw, monkeypatch):
    file = tmp_path / "site.yaml"
    file.write_text(json.dumps(raw))
    monkeypatch.setattr(__main__, "SITE", file)
    for sent, code in ((["home"], 0), ([], 1)):
        monkeypatch.setattr(wake, "wake", lambda site, mac, sent=sent: sent)
        assert __main__.main(["wake", MAC]) == code
    assert __main__.main(["wake", "tv"]) == 1
