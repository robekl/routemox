"""Which mDNS packets go to which networks."""

import pytest

from routemox import mdns, settings
from routemox.generate import services
from routemox.generate.common import link_local


def name(text):
    return b"".join(bytes([len(part)]) + part.encode() for part in text.split(".")) + b"\0"


def query(*asked, answers=b"", counts=(0, 0, 0), flags=0):
    """asked: (name as bytes, type, class)"""
    head = [bytes([0, 0, flags, 0]), *(n.to_bytes(2) for n in (len(asked), *counts))]
    return b"".join([*head, *(n + kind.to_bytes(2) + way.to_bytes(2) for n, kind, way in asked), answers])


PTR, ANY, IN, ALONE = 12, 255, 1, 0x8001  # ALONE: "answer to me alone"
PRINTERS = (name("_ipp._tcp.local"), PTR, IN)
QUERY, RESPONSE = query(PRINTERS), bytes((0, 0, 0x84, *bytes(9)))
PHONE, PRINTER, TV = "10.10.10.9", "10.10.10.51", "10.10.21.7"


@pytest.fixture
def chosen(raw):
    """home may reach devices; guest may reach nothing but the printer, which is at home."""
    raw["networks"]["home"]["can_reach"], raw["networks"]["guest"]["can_reach"] = ["devices"], []
    raw["networks"]["devices"]["can_reach"] = []
    raw["exceptions"] = [{"name": "printing", "from": "guest", "to": "printer", "ports": ["tcp/631"]}]

    def make(networks=("home", "devices", "guest")):
        raw["mdns"] = {"enabled": True, "networks": list(networks)}
        return mdns.Passing(services.passing(settings.check(raw), "a"))

    return make


@pytest.mark.parametrize(
    ("network", "sender", "data", "to"),
    [
        ("home", PHONE, QUERY, ["devices"]),
        ("devices", TV, RESPONSE, ["home"]),
        ("devices", TV, QUERY, []),
        ("home", PHONE, RESPONSE, []),  # nobody may see the phone
        ("guest", "10.10.30.9", QUERY, ["home"]),
        ("home", PRINTER, RESPONSE, ["guest"]),
        ("guest", "10.10.30.9", RESPONSE, []),
        ("devices", PRINTER, RESPONSE, ["home"]),  # an address that is not from there
    ],
)
def test_a_device_is_found_only_from_where_it_can_be_reached(chosen, network, sender, data, to):
    assert chosen().on(network, sender, data, 0) == (to, data if to else b"")


NOTHING = ([], b"")


def test_other_networks_are_left_alone(chosen):
    passing = chosen(["home", "devices"])
    assert passing.on("guest", "10.10.30.9", QUERY, 0) == NOTHING
    assert passing.on("home", PRINTER, RESPONSE, 0) == NOTHING


@pytest.mark.parametrize("data", [b"", bytes(11), RESPONSE + bytes(mdns.LARGEST), bytes(12), QUERY[:-1]])
def test_what_is_no_dns_message_goes_nowhere(chosen, data):
    assert chosen().on("home", PHONE, data, 0) == NOTHING


# ---- queries


def test_a_query_loses_everything_but_its_questions():
    """What is known already would tell the guests what is at home, and EDNS may carry a MAC address."""
    known = name("Office Printer._ipp._tcp.local") + bytes(20)
    given = query(PRINTERS, (name("tv.local"), ANY, ALONE), answers=known, counts=(1, 0, 1), flags=mdns.TRUNCATED)
    assert mdns.questions(given) == query(PRINTERS, (name("tv.local"), ANY, IN))


def test_a_name_may_go_on_in_an_earlier_one():
    second = (b"\x04_ftp\xc0\x11", PTR, IN)  # ._tcp.local of the first
    third = (b"\x01x\xc0\x21", ANY, IN)  # the second, which goes on in the first
    assert mdns.questions(query(PRINTERS, second, third)) == query(PRINTERS, second, third)


def chain(length):
    """Questions whose names only point to the one before."""
    return query(
        PRINTERS, *(((0xC000 | (12 if i == 0 else 33 + 6 * (i - 1))).to_bytes(2), PTR, IN) for i in range(length))
    )


def test_a_long_chain_of_names_is_refused_before_it_takes_time():
    assert mdns.questions(chain(mdns.MOST_JUMPS))
    assert mdns.questions(chain(mdns.MOST_JUMPS + 1)) is None


def test_a_name_is_checked_as_it_is_sent():
    """The bit that asks for an answer to one alone is cleared, and a later name may go on just there."""
    tricky = (name("a"), 0x00C0, 0x9001)  # at byte 16: C0 90, which becomes C0 10, a name that goes on in itself
    assert mdns.questions(query(tricky, *[PRINTERS] * 6, (b"\xc0\x10", PTR, IN))) is None
    label = (name("a"), PTR, 0xC00C)  # a pointer that becomes a length
    assert mdns.questions(query(label, (b"\xc0\x11", PTR, IN))) is None


def test_too_many_questions_are_refused():
    assert mdns.questions(query(*[PRINTERS] * mdns.MOST_QUESTIONS))
    assert mdns.questions(query(*[PRINTERS] * (mdns.MOST_QUESTIONS + 1))) is None


def test_no_name_goes_on_in_the_part_that_is_cut_off():
    """The second name goes on inside the first question's type and class, and from there past its own end."""
    first = (name("a"), 0x05FF, IN)  # 5 bytes of a name follow, seen from the type
    assert mdns.questions(query(first, (b"\xc0\x0f", PTR, IN), answers=name("b.local"), counts=(1, 0, 0))) is None


def test_a_device_that_wants_a_name_asks_for_it_everywhere(chosen):
    """Otherwise two devices with the same name would never settle it. But its addresses stay at home."""
    wanted = (name("kims-phone.local"), ANY, ALONE)
    probe = query(wanted, answers=name("kims-phone.local") + bytes(14), counts=(0, 1, 0))
    assert chosen().on("home", PHONE, probe, 0) == (["devices"], query((name("kims-phone.local"), ANY, IN)))


@pytest.mark.parametrize("data", [QUERY, RESPONSE])
def test_other_operations_are_ignored(chosen, data):
    other = data[:2] + bytes([data[2] | 0x08]) + data[3:]
    for network, sender in (("home", PHONE), ("devices", TV)):
        assert chosen().on(network, sender, other, 0) == NOTHING


def test_the_longest_name_passes_and_a_longer_one_does_not():
    longest = b"".join(bytes([63]) + b"a" * 63 for _ in range(3)) + bytes([61]) + b"a" * 61 + b"\0"
    assert len(longest) == mdns.LONGEST_NAME
    assert mdns.questions(query((longest, PTR, IN)))
    assert mdns.questions(query((b"\x01b" + longest, PTR, IN))) is None
    assert mdns.questions(query((longest, PTR, IN), (b"\x01b\xc0\x0c", PTR, IN))) is None


@pytest.mark.parametrize(
    "data",
    [
        bytes(12),  # no question
        bytes((0, 0, 0, 0, 0xFF, 0xFF, *bytes(6))) + QUERY[12:],  # fewer than it says
        query((b"\x40abc\0", PTR, IN)),  # neither a length nor a pointer
        query((b"\x3fabc\0", PTR, IN)),  # longer than the packet
        QUERY[:-1],
        QUERY[:20],
        query((b"\xc0", 0, 0))[:-3],
        query((b"\xc0\x0c", PTR, IN)),  # goes on in itself
        query((b"\x01a\xc0\x0c", PTR, IN)),
        query(PRINTERS, (b"\xc0\x24", PTR, IN)),  # in something later
        query(PRINTERS, (b"\xc0\x04", PTR, IN)),  # in the header
    ],
)
def test_a_damaged_query_is_refused(data):
    assert mdns.questions(data) is None


@pytest.mark.parametrize("cut", range(12, 60))
def test_no_cut_makes_it_fail(cut):
    whole = query(PRINTERS, (b"\x04_ftp\xc0\x11", PTR, IN), (name("a.b.local"), ANY, IN))
    assert mdns.questions(whole[:cut]) == (whole if cut >= len(whole) else None)


# ---- again and again


def test_the_same_packet_does_not_go_round_in_circles(chosen):
    passing = chosen()

    def passes(data, now):
        return passing.on("home", PHONE, data, now) != NOTHING

    assert passes(QUERY, 5.0)
    assert not passes(QUERY, 5.4)
    assert passes(query((name("tv.local"), ANY, IN)), 5.5)
    assert not passes(QUERY, 5.9)
    assert passes(QUERY, 6.1)  # a second after the one that was passed on


def test_nobody_can_keep_others_from_asking(chosen):
    """The usual queries are the same everywhere, and come over IPv6 and IPv4."""
    passing = chosen()
    for network, sender in (("guest", "10.10.30.9"), ("home", "10.10.10.8"), ("home", "fe80::9"), ("devices", TV)):
        passing.on(network, sender, QUERY, 1)
    assert passing.on("home", PHONE, QUERY, 1.1) == (["devices"], QUERY)
    # and what went nowhere does not count: the printer answers over IPv6 first
    assert passing.on("home", "fe80::51", RESPONSE, 2) == NOTHING
    assert passing.on("home", PRINTER, RESPONSE, 2) == (["guest"], RESPONSE)


def test_it_forgets_what_it_has_seen(chosen):
    passing = chosen()
    for i in range(50):
        passing.on("home", PHONE, query((name(f"tv{i}.local"), ANY, IN)), i)
    assert len(passing.seen) <= 2


@pytest.mark.parametrize("router", ["a", "b"])
def test_what_the_other_router_passed_on_is_left_alone(raw, chosen, router):
    """Both are active for a moment. A response that it took to another network does not come from there."""
    chosen()
    site = settings.check(raw)
    passing = mdns.Passing(services.passing(site, router))
    peer = settings.other(router)
    for sender in (str(site.networks["devices"].router(peer)), f"{link_local(peer)}%vlan20"):  # as recvfrom says it
        assert passing.on("devices", sender, RESPONSE, 0) == NOTHING
    assert passing.on("devices", TV, RESPONSE, 0) == (["home"], RESPONSE)


def test_a_single_router_has_no_other_one(raw, chosen):
    chosen()
    assert services.passing(settings.check(raw | {"routers": 1}), "a")["partner"] == []


def test_one_loud_network_does_not_silence_the_others(chosen):
    passing = chosen()
    loud = [passing.on("home", f"10.10.10.{i % 250}", query((name(f"n{i}"), ANY, IN)), 1) for i in range(400)]
    assert sum(found != NOTHING for found in loud) == mdns.MOST_PACKETS
    assert passing.on("devices", TV, RESPONSE, 1.5) != NOTHING
    assert passing.on("home", PHONE, QUERY, 2.1) != NOTHING


def test_large_packets_do_not_fill_the_wifi(chosen):
    passing = chosen()
    sent = [passing.on("devices", TV, RESPONSE + bytes([i]) * 8000, 1)[1] for i in range(100)]
    assert 0 < sum(map(len, sent)) <= mdns.MOST_BYTES
    assert passing.on("devices", TV, RESPONSE, 2) != NOTHING
