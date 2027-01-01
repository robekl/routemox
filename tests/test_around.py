"""The devices that are there before Routemox: their list, and addresses that the routers need. Nobody is asked."""

import argparse
import copy
import ipaddress
import socket

import pytest
from test_installer import FakeHosts, answered, installed, looks

from routemox import apart, settings
from routemox.installer import __main__ as installer
from routemox.installer import around, plan
from routemox.installer.around import Device

WAY_OUT = {"gateway": "192.168.1.1", "network": "192.168.1.0/24", "vlan": None, "card": "vmbr0"}
OLD_ROUTER, PRINTER, PHONE = "00:00:5e:00:53:01", "00:00:5e:00:53:02", "02:00:5e:00:53:03"


def network(**devices):
    """Something to ask instead of real devices. devices: a192_168_1_7=its MAC address"""
    there = {name[1:].replace("_", "."): mac for name, mac in devices.items()}
    asked = []

    def ask(wanted, seconds):
        ((card, addresses),) = wanted.items()
        asked.append((card, list(addresses)))
        return {a: there[a] for a in addresses if a in there}

    ask.asked = asked
    return ask


# ---- who answers


def test_who_answers_is_found_with_the_mac_address(monkeypatch):
    mac = bytes.fromhex("020000000001")

    class Card:
        def __init__(self, *_):
            self.frames = []

        def bind(self, at):
            assert at == ("vmbr0", 0)

        def setblocking(self, _):
            pass

        def getsockname(self):
            return ("vmbr0", 0, 0, 1, mac)

        def send(self, frame):
            wanted = socket.inet_ntoa(frame[38:42])
            assert frame[28:32] == bytes(4)  # no address of its own
            if wanted == "192.168.1.7":
                own = bytes.fromhex(PRINTER.replace(":", ""))
                self.frames.append(
                    mac + own + b"\x08\x06" + b"\0\1\x08\0\6\4\0\2" + own + frame[38:42] + mac + bytes(4)
                )

        def recv(self, _):
            if not self.frames:
                raise BlockingIOError
            return self.frames.pop()

        def close(self):
            pass

    monkeypatch.setattr(apart.socket, "AF_PACKET", 17, raising=False)
    monkeypatch.setattr(apart.socket, "socket", Card)
    assert around.who_has(WAY_OUT, ["192.168.1.7", "192.168.1.8"]) == {"192.168.1.7": PRINTER}


def test_only_the_network_of_the_host_is_asked_and_never_too_much_at_once():
    ask = network(a192_168_1_7=PRINTER, a10_0_0_7=PHONE)
    everyone = [*ipaddress.ip_network(WAY_OUT["network"]).hosts(), "10.0.0.7"]
    assert around.who_has(WAY_OUT, everyone, ask) == {"192.168.1.7": PRINTER}
    assert {card for card, _ in ask.asked} == {"vmbr0"}
    assert max(len(addresses) for _, addresses in ask.asked) == around.AT_ONCE
    assert sum(len(addresses) for _, addresses in ask.asked) == 254


@pytest.mark.parametrize("way_out", [None, {}, {**WAY_OUT, "network": None}, {**WAY_OUT, "card": None}])
def test_a_host_without_a_network_asks_nobody(way_out):
    ask = network()
    assert around.who_has(way_out, ["192.168.1.7"], ask) == {}
    assert ask.asked == []


# ---- the list


def test_the_list_can_be_read_back_and_leaves_out_what_does_not_belong():
    ask = network(
        a192_168_1_1=OLD_ROUTER, a192_168_1_20=PRINTER, a192_168_1_100=PHONE, a192_168_1_9="00:00:5e:00:53:09"
    )
    names = {"192.168.1.20": "Printer_2"}
    text = "\n".join(around.listing(WAY_OUT, (), ask, lambda a: names.get(a, "")))
    assert OLD_ROUTER not in text
    assert PHONE in text  # so that somebody can still choose it
    devices, wrong = around.read(text)
    assert [(d.name, d.mac, d.address) for d in devices] == [
        ("device-005309", "00:00:5e:00:53:09", "192.168.1.9"),
        ("printer-2", PRINTER, "192.168.1.20"),
    ]
    assert wrong == []


def test_the_list_has_this_host_and_its_guests_whatever_their_mac_address():
    """Nobody answers his own question, and older Proxmox versions made up addresses in the way that phones do."""
    guest = "02:00:5e:00:53:10"
    ask = network(a192_168_1_10=guest, a192_168_1_11=PHONE)
    way_out = {**WAY_OUT, "mac": "00:00:5e:00:53:99", "own": ["192.168.1.9", "192.168.1.90"]}
    devices, wrong = around.read("\n".join(around.listing(way_out, {guest}, ask, lambda _: "")))
    assert {(d.mac, d.address) for d in devices} == {
        ("00:00:5e:00:53:99", "192.168.1.9"),
        (guest, "192.168.1.10"),
    }
    assert wrong == []  # also with the second address of the host


@pytest.mark.parametrize(
    "line, found",
    [
        ("printer 00:00:5e:00:53:02 192.168.1.20", ("printer", PRINTER, "192.168.1.20")),
        ("192.168.1.20\t00-00-5E-00-53-02\tPrinter", ("printer", PRINTER, "192.168.1.20")),
        ('"Kim\'s laptop","0000.5e00.5302","192.168.1.20","static"', ("kim-s-laptop", PRINTER, "192.168.1.20")),
        ("00:00:5e:00:53:02;printer", ("printer", PRINTER, None)),
        ("00:00:5e:00:53:02", ("device-005302", PRINTER, None)),
        ("2nd-printer 00:00:5e:00:53:02", ("device-2nd-printer", PRINTER, None)),
        (f"{'x' * 60} 00:00:5e:00:53:02", ("x" * 32, PRINTER, None)),
        ("routemox 00:00:5e:00:53:02", ("routemox-2", PRINTER, None)),
        # a lease file of dnsmasq, as many routers have it
        (
            "1767200000 00:00:5e:00:53:02 192.168.1.20 printer 01:00:00:5e:00:53:02",
            ("printer", PRINTER, "192.168.1.20"),
        ),
        ("1767200000 00:00:5e:00:53:02 192.168.1.20 * *", ("device-005302", PRINTER, "192.168.1.20")),
        ("1,printer,00:00:5e:00:53:02,192.168.1.20", ("printer", PRINTER, "192.168.1.20")),
        ("Printer #2,00:00:5e:00:53:02,192.168.1.20", ("printer-2", PRINTER, "192.168.1.20")),
        ("printer,00:00:5e:00:53:02,192.168.1.20,2001:db8::7", ("printer", PRINTER, "192.168.1.20")),
        ("Name,MAC address,IP address", None),
        ("# printer 00:00:5e:00:53:02", None),
        ("printer 192.168.1.20", None),
        ("printer 00:00:5e:00:53 192.168.1.20", None),
        ("", None),
    ],
)
def test_lines_from_many_routers_are_understood(line, found):
    devices, told = around.read(line)
    assert [(d.name, d.mac, d.address) for d in devices] == ([found] if found else [])
    missing = [("line 1", "no-mac", False)] if not found and line and not line.startswith("#") else []
    assert [(p.where, p.code, p.stops) for p in told] == missing


@pytest.mark.parametrize(
    "second, code",
    [
        (f"tv {PRINTER} 192.168.1.21", "twice"),
        (f"tv {PHONE} 192.168.1.20", "twice"),
        ("tv ff:ff:ff:ff:ff:ff 192.168.1.21", "bad-mac"),
        ("tv 01:00:5e:00:00:01 192.168.1.21", "bad-mac"),
        ("tv 00:00:00:00:00:00 192.168.1.21", "bad-mac"),
    ],
)
def test_what_is_wrong_with_the_list_itself_is_known_before_any_question(second, code):
    _, told = around.read(f"printer {PRINTER} 192.168.1.20\n{second}\n")
    assert [(p.where, p.code, p.stops) for p in told] == [("line 2", code, True)]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_a_file_is_read_however_it_was_saved(encoding):
    text = f"K\u00fcche {PRINTER} 192.168.1.20\r\n"
    devices, told = around.read(around.text_of(text.encode(encoding)))
    assert [(d.mac, d.address) for d in devices] == [(PRINTER, "192.168.1.20")] and told == []
    with pytest.raises(ValueError):
        around.text_of("K\u00fcche".encode("latin-1"))


def test_two_devices_never_get_the_same_name():
    devices, _ = around.read(
        f"tv {PRINTER}\ntv {PHONE}\ntv-2 {OLD_ROUTER}\n{'y' * 40} 00:00:5e:00:53:08\n{'y' * 40} 00:00:5e:00:53:09"
    )
    assert len({d.name for d in devices}) == 5
    assert all(settings.NAME.fullmatch(d.name) for d in devices)


def test_the_devices_get_reservations_that_the_routers_accept():
    answers, _ = answered("1")
    devices = [Device("printer", PRINTER, "192.168.1.200", 1), Device("tv", PHONE, None, 2)]
    before = copy.deepcopy(answers.site)
    site, wrong = around.reserve(answers.site, devices)
    assert wrong == [] and answers.site == before
    found = {r.name: (r.mac, r.address and str(r.address), r.network) for r in settings.check(site).reservations}
    assert found == {"printer": (PRINTER, "192.168.1.200", "home"), "tv": (PHONE, None, "home")}


@pytest.mark.parametrize(
    "address, code",
    [("192.168.1.1", "router-address"), ("192.168.1.3", "router-address"), ("10.0.0.7", "outside-network"),
     ("192.168.1.255", "bad-address"), ("192.168.1.999", "bad-address")],
)  # fmt: skip
def test_a_device_whose_address_cannot_be_kept_keeps_its_name(address, code):
    answers, _ = answered("1")
    devices = [Device("server", OLD_ROUTER, "192.168.1.30", 4), Device("printer", PRINTER, address, 7)]
    site, told = around.reserve(answers.site, devices)
    assert [(p.where, p.code, p.stops) for p in told] == [("line 7", code, False)]  # no answer is lost for it
    found = {r.name: r.address and str(r.address) for r in settings.check(site).reservations}
    assert found == {"server": "192.168.1.30", "printer": None}


# ---- in the install script


def installing(tmp_path, text=None, **more):
    file = tmp_path / "devices.txt"
    if text is not None:
        file.write_text(text)
    given = {"answers": None, "dry_run": True, "yes": True, "devices": file if text is not None else None}
    return argparse.Namespace(**{**given, **more})


def everything_suggested(hosts):
    return installer.Questions(hosts, read=lambda _: "", say=lambda _: None)


def hosts_in(way_out=WAY_OUT, guests=()):
    hosts = FakeHosts()
    hosts.facts["one"] |= {"way_out": way_out, "guests": list(guests)}
    return hosts


@pytest.fixture
def told(monkeypatch):
    found = []
    monkeypatch.setattr(installer, "tell", found.append)
    return found


@pytest.mark.parametrize(
    "text, code, codes",
    [
        (f"Name,MAC,IP\nprinter,{PRINTER},192.168.1.200\n", 0, ["no-mac"]),
        (f"printer {PRINTER} 192.168.1.200\ntv {PRINTER}\n", 1, ["twice"]),
    ],
)
def test_the_file_with_devices_is_used_or_refused(monkeypatch, tmp_path, told, text, code, codes):
    made = []
    monkeypatch.setattr(installer, "list_commands", made.append)
    monkeypatch.setattr(around.apart, "ask", None)
    monkeypatch.setattr(around, "who_has", lambda *_: {})
    hosts = hosts_in()
    questions = everything_suggested(hosts) if code == 0 else None  # wrong ones are noticed before the first question
    assert installer.install(installing(tmp_path, text), hosts, questions) == code
    assert [p.code for p in told] == codes
    assert bool(made) is (code == 0)
    if made:
        (copied,) = (s.stdin for s in made[0] if s.stdin and b"site.yaml" in s.stdin)
        assert PRINTER.encode() in copied and b"192.168.1.200" in copied


@pytest.mark.parametrize(
    "data, code", [(None, "no-such-file"), (b"\xfcber", "not-a-text"), (b"\xff\xfe\x00", "not-a-text")]
)
def test_a_file_that_cannot_be_read_is_told_before_the_questions(tmp_path, told, data, code):
    args = installing(tmp_path, "")
    args.devices.unlink()
    if data:
        args.devices.write_bytes(data)
    assert installer.install(args, hosts_in(), None) == 1
    assert [p.code for p in told] == [code]


def test_an_unfinished_router_is_named_when_the_same_command_is_repeated(tmp_path, told):
    facts = installed()
    facts["one"]["guests"][0]["cards"]["net3"] = "name=setup,bridge=vmbr0"
    args = installing(tmp_path, f"printer {PRINTER}\n")
    assert installer.install(args, FakeHosts(**facts), None) == 1
    assert [p.code for p in told] == ["unfinished"]


@pytest.mark.parametrize("why", ["answers", "router"])
def test_a_list_of_devices_is_only_for_a_new_installation(tmp_path, why):
    args = installing(tmp_path, f"printer {PRINTER}\n", answers=tmp_path / "answers.json" if why == "answers" else None)
    hosts = FakeHosts(**installed()) if why == "router" else hosts_in()
    with pytest.raises(SystemExit):
        installer.install(args, hosts, None)


@pytest.mark.parametrize(
    "setup, busy, again", [("1", "2", True), ("1", "3", False), ("2", "3", True), ("1", "9", False)]
)
def test_other_addresses_are_asked_for_when_a_device_has_one_of_the_routers(setup, busy, again):
    """At once, and not after all the other questions."""
    asked, said = [], []

    def reply(question):
        asked.append(question)
        first = len(asked) == 1
        return (
            setup
            if first
            else "192.168.1.4, 192.168.1.5"
            if "router a and router b" in question and again and said
            else ""
        )

    there = {f"192.168.1.{busy}": PHONE}
    who_has = lambda _, addresses: {a: there[a] for a in map(str, addresses) if a in there}  # noqa: E731
    hosts = hosts_in()

    def say(text):
        if PHONE in text:
            said.append(text)

    answers = installer.Questions(hosts, read=reply, say=say, who_has=who_has).new()
    assert (sum("router a and router b" in question for question in asked) > 1) is again
    assert bool(said) is (busy in "23")  # said all the same, for a second router later
    chosen = answers.site["networks"]["home"].get("router_addresses")
    assert chosen == (["192.168.1.4", "192.168.1.5"] if again else None)


@pytest.mark.parametrize(
    "gateway, there, found",
    [
        ("192.168.1.1", {"a192_168_1_1": OLD_ROUTER}, []),  # the old router will be off
        ("192.168.1.254", {"a192_168_1_254": OLD_ROUTER}, []),
        ("192.168.1.254", {"a192_168_1_1": PRINTER}, ["gateway"]),
        ("192.168.1.1", {"a192_168_1_2": PRINTER}, ["router a"]),
        ("192.168.1.1", {"a192_168_1_3": PRINTER}, []),  # nobody needs it with a single router
    ],
)
def test_a_device_with_an_address_of_the_routers_stops_an_installation_with_given_answers(
    monkeypatch, tmp_path, told, gateway, there, found
):
    ask = network(**there)
    monkeypatch.setattr(around.who_has, "__defaults__", (ask,))
    monkeypatch.setattr(around.in_the_way, "__defaults__", (ask,))
    monkeypatch.setattr(installer, "list_commands", lambda _: None)
    hosts = hosts_in({**WAY_OUT, "gateway": gateway})
    given, _ = answered("1")
    monkeypatch.setattr(installer, "gather", lambda *_: given)
    assert installer.install(installing(tmp_path), hosts, None) == bool(found)
    assert [p.where for p in told if p.code == "device-has-address"] == found


@pytest.mark.parametrize(
    "link_down, there, codes, runs",
    [
        (True, {}, [], True),
        (True, {"a192_168_1_1": OLD_ROUTER}, ["old-router-on"], False),
        (True, {"a192_168_1_3": PRINTER}, ["in-the-way"], False),  # router b is about to be connected
        (False, {"a192_168_1_1": OLD_ROUTER}, [], True),  # that is router a, which works
        (False, {"a192_168_1_2": OLD_ROUTER}, [], True),
        (False, {"a192_168_1_3": PRINTER}, ["in-the-way"], False),  # a lost router b that is back
    ],
)
def test_nobody_may_have_the_addresses_of_the_routers_that_are_connected(
    monkeypatch, told, link_down, there, codes, runs
):
    facts, done = installed(link_down), []
    facts["one"] |= {"way_out": WAY_OUT}
    down = {k: v if "link_down" in v else f"{v},link_down=1" for k, v in facts["one"]["guests"][0]["cards"].items()}
    facts["one"]["guests"][1] |= {"tags": ["routemox"], "cards": down}
    site = {**answered("2")[0].site}
    connected = () if link_down else (100,)
    real = looks({100: "a", 101: "b"}, links={100: "x", 101: "x"}, connected=connected)
    monkeypatch.setattr(installer.update, "look", lambda *a: plan.replace(real(*a), site=site))
    monkeypatch.setattr(installer, "carry_out", lambda steps, hosts: done.extend(steps) or True)
    monkeypatch.setattr(around.in_the_way, "__defaults__", (network(**there),))
    monkeypatch.setattr(around.in_use, "__defaults__", (network(),))
    args = argparse.Namespace(container=[], host=[], dry_run=False, yes=True)
    assert installer.switch(args, FakeHosts(**facts), None, True) == (not runs)
    assert [p.code for p in told] == codes
    assert bool(done) is runs


@pytest.mark.parametrize("words", [("devices",), ("devices", "--dry-run")])
@pytest.mark.parametrize("size, code", [("/24", 0), ("/22", 0), ("/20", "refused"), (None, "refused")])
def test_listing_devices_changes_nothing_and_needs_no_lock(monkeypatch, words, size, code):
    alone = []

    def hosts(alone_=False, **more):
        alone.append(more.get("alone", alone_))
        return hosts_in({**WAY_OUT, "network": size and f"192.168.0.0{size}"})

    monkeypatch.setattr(installer, "Hosts", hosts)
    monkeypatch.setattr(around, "listing", lambda *_: ["x"])
    if code == "refused":
        with pytest.raises(SystemExit):
            installer.main(list(words))
    else:
        assert installer.main(list(words)) == 0
    assert alone == [False]


# ---- one network port


def test_a_host_with_one_network_port_works_in_every_setup():
    """The modem and the home share the port, so the modem has a VLAN of its own."""
    one_port = {"vmbr0": {"vlan_aware": True, "ports": {"nic0": True}, "addresses": ["192.168.1.9"]}}
    for setup, more in (("1", ()), ("2", ()), ("3", ("two",))):
        hosts = FakeHosts()
        for name in ("one", "two"):
            hosts.add(name)
            hosts.facts[name] |= {"bridges": copy.deepcopy(one_port), "addresses": {"vmbr0": []}}
        questions, left = installer.Questions(hosts, say=lambda _: None), iter((setup, *more))
        questions.read = lambda _, left=left: next(left, "")
        real = questions.plug
        questions.plug = lambda question, host, default, vlan=None, real=real, **about: (
            plan.Plug("vmbr0", 900) if about == {"for_modem": True} else real(question, host, default, vlan, **about)
        )
        answers = questions.new()
        assert {p.wan for p in answers.places} == {plan.Plug("vmbr0", 900)}
        assert [p for p in plan.problems(answers, hosts.facts) if p.stops] == []
        assert 900 in answers.site["reserved_vlans"]


def test_of_several_addresses_the_one_that_no_router_needs_is_suggested():
    """An access point with an address of its own, and one that it shares with others."""
    ask = network(a192_168_1_3=PRINTER, a192_168_1_242=PRINTER)
    lines = around.listing(WAY_OUT, (), ask, lambda _: "")
    devices, wrong = around.read("\n".join(lines))
    assert [(d.mac, d.address) for d in devices] == [(PRINTER, "192.168.1.242")] and wrong == []
    assert any(line.startswith("#") and "192.168.1.3" in line and "192.168.1.242" in line for line in lines)
