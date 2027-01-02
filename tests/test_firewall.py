import re
import struct

import pytest
from conftest import load, problems
from nft import Packet, chain, run

from routemox import change
from routemox.generate import firewall, services

INTERNET = ("wan", "203.0.113.9", "2001:db8:ffff::9")
# one device on each network: interface, IPv4, IPv6
HOME = ("untagged", "10.10.10.80", "2001:db8:0:0::80")
SERVER = ("untagged", "10.10.10.50", "2001:db8:0:0::50")
PRINTER = ("untagged", "10.10.10.51", "2001:db8:0:0::51")
DEVICES = ("vlan20", "10.10.23.80", "2001:db8:0:1::80")
GUEST = ("vlan300", "10.10.30.80", "2001:db8:0:2::80")
CAMERAS = ("vlan40", "10.10.40.80", "2001:db8:0:3::80")


def passes(site, source, to, version=4, **more):
    text = firewall.table(site, "a")
    packet = Packet(
        iif=source[0], src=source[1 if version == 4 else 2], oif=to[0], dst=to[1 if version == 4 else 2], **more
    )
    return run(text, "forward", packet) == "accept"


@pytest.mark.parametrize("version", [4, 6])
@pytest.mark.parametrize(
    "source,to,expected",
    [
        (HOME, INTERNET, True),
        (DEVICES, INTERNET, True),
        (GUEST, INTERNET, True),
        (CAMERAS, INTERNET, False),
        (HOME, DEVICES, True),
        (DEVICES, HOME, False),
        (HOME, GUEST, False),
        (GUEST, HOME, False),
        (GUEST, DEVICES, False),
        (GUEST, CAMERAS, False),
        (HOME, CAMERAS, False),
        (INTERNET, HOME, False),
        (INTERNET, DEVICES, False),
        (INTERNET, GUEST, False),
    ],
)
def test_who_can_reach_what(site, source, to, version, expected):
    assert passes(site, source, to, version, dport=22) is expected


def test_the_idle_router_ignores_what_is_sent_to_the_gateways(site):
    """Before anything else looks at it. Only the cards in the set count, and a firewall that was just loaded has none
    there: an active router must never begin with ignoring its devices."""
    text = firewall.table(site, "a")
    hook, *rules = chain(text, "standby")
    assert "hook prerouting priority raw;" in hook and "policy accept;" in hook
    assert rules == [f"iifname @{firewall.STANDBY} drop"]
    assert f"  set {firewall.STANDBY} {{ type ifname; }}" in text.splitlines()
    cards = set(re.findall(r'"([^"]+)"', firewall.standby(site, active=False)))
    assert cards == firewall.gateway_cards(site) and not cards & {n.interface for n in site.networks.values()}


@pytest.mark.parametrize(
    "address", ["192.168.100.1", "10.99.0.1", "172.20.0.1", "100.64.0.1", "169.254.1.1", "fd00::1"]
)
def test_only_networks_with_the_web_page_reach_private_addresses_behind_the_internet_card(site, address):
    version = 6 if ":" in address else 4
    modem = ("wan", address, address)
    assert site.networks["home"].web_page and not site.networks["guest"].web_page
    assert passes(site, HOME, modem, version, dport=443)
    for source in (GUEST, DEVICES):
        assert not passes(site, source, modem, version, dport=443)
        assert passes(site, source, INTERNET, version, dport=443)
    assert passes(site, GUEST, modem, version, state="established")  # it was open before the rules changed


def test_ping_over_ipv6_from_the_internet_reaches_devices_only_if_somebody_wants_that(raw):
    ping = {"version": 6, "proto": "icmpv6", "icmp": "echo-request"}
    assert not passes(load(raw), INTERNET, HOME, **ping)
    raw["connections"]["main"].setdefault("ipv6", {})["ping_devices"] = True
    site = load(raw)
    for device in (HOME, DEVICES):
        assert passes(site, INTERNET, device, **ping)
        assert not passes(site, INTERNET, device, 6, dport=22)
        assert not passes(site, INTERNET, device, 6, proto="icmpv6", icmp="nd-redirect")
    for device in (GUEST, CAMERAS):  # one has no IPv6, and the other one no internet access
        assert not passes(site, INTERNET, device, **ping)
    raw["networks"]["devices"]["internet"] = False
    assert not passes(load(raw), INTERNET, DEVICES, **ping)
    assert not passes(site, GUEST, HOME, **ping)
    assert not passes(site, INTERNET, HOME, proto="icmp", icmp="echo-request")
    raw["connections"]["main"]["ipv6"]["enabled"] = False
    assert not passes(load(raw), INTERNET, HOME, **ping)


def test_nothing_is_open_between_networks_by_default(raw):
    del raw["exceptions"], raw["networks"]["home"]["can_reach"]
    site = load(raw)
    places = [HOME, DEVICES, GUEST, CAMERAS]
    for source in places:
        for to in places:
            if source is not to:
                assert not any(passes(site, source, to, v, dport=80) for v in (4, 6))


@pytest.mark.parametrize("version", [4, 6])
def test_replies_come_back(site, version):
    assert passes(site, DEVICES, HOME, version, state="established")
    assert not passes(site, HOME, INTERNET, version, state="invalid")


def test_traffic_sent_to_the_shared_gateway_follows_the_same_rules(site):
    # with virtual MACs, packets arrive on the gateway's own interface
    for source in (("gw300", GUEST[1], ""), ("gw20", DEVICES[1], "")):
        assert passes(site, source, INTERNET)
        assert not passes(site, source, HOME)
    assert passes(site, ("gw20v6", "", DEVICES[2]), INTERNET, 6)
    assert not passes(site, ("gw20v6", "", DEVICES[2]), HOME, 6)


@pytest.mark.parametrize("port,expected", [(631, True), (9100, True), (9102, True), (9103, False), (22, False)])
def test_an_exception_opens_only_its_ports(site, port, expected):
    assert passes(site, GUEST, PRINTER, dport=port) is expected
    assert not passes(site, GUEST, PRINTER, dport=port, proto="udp")
    assert not passes(site, GUEST, HOME, dport=port)
    assert not passes(site, DEVICES, PRINTER, dport=port)


def test_an_exception_covers_ipv6_only_for_a_device_with_a_suffix(site):
    assert passes(site, DEVICES, SERVER, 6, dport=443)
    assert not passes(site, DEVICES, HOME, 6, dport=443)
    assert not passes(site, GUEST, PRINTER, 6, dport=631)


def test_an_exception_follows_the_device_when_the_provider_changes_the_block(site):
    assert passes(site, DEVICES, ("untagged", "", "2001:db8:9999:77::50"), 6, dport=443)


def test_a_borrowed_source_address_is_dropped(site):
    assert not passes(site, ("vlan300", HOME[1], ""), INTERNET)
    assert passes(site, GUEST, INTERNET, 6)
    assert not passes(site, GUEST, INTERNET, 6, back="untagged")


def test_port_forward(site):
    text = firewall.table(site, "a")

    def arrives(**more):
        return run(text, "prerouting", Packet(iif="wan", src=INTERNET[1], dst="198.51.100.7", **more))

    assert arrives(dport=443) == "10.10.10.50:8443"
    assert arrives(dport=443, proto="udp") is None
    assert arrives(dport=7777, proto="udp") is None  # turned off
    assert passes(site, INTERNET, SERVER, dport=8443, dnat=True)
    assert not passes(site, INTERNET, SERVER, dport=8443)
    assert run(text, "prerouting", Packet(iif="untagged", src=HOME[1], dst="1.1.1.1", dport=443)) is None


def asks(site, source, to, version=4, proto="udp", dport=53, **more):
    """Where a question ends up: a new place, or None if it goes where it was sent."""
    at = 1 if version == 4 else 2
    packet = Packet(iif=source[0], src=source[at], oif=to[0], dst=to[at], proto=proto, dport=dport, **more)
    return run(firewall.table(site, "a"), "prerouting", packet)


@pytest.fixture
def intercepting(raw):
    def make(**more):
        raw["dns"]["intercept"] = {"enabled": True, **more}
        return load(raw)

    return make


@pytest.mark.parametrize("version", [4, 6])
@pytest.mark.parametrize("proto", ["udp", "tcp"])
def test_questions_to_other_dns_servers_are_answered_here(site, intercepting, version, proto):
    n = site.networks["home"]
    gateway = str(n.gateway if version == 4 else n.gateway_ipv6)
    nowhere = ("", *INTERNET[1:])  # the WAN is down, and there is no route to the internet
    for to in (INTERNET, nowhere):
        assert asks(site, HOME, to, version, proto) is None  # off after install
        assert asks(intercepting(), HOME, to, version, proto) == gateway
    assert asks(intercepting(), HOME, INTERNET, version, proto, dport=853) is None
    arrived = Packet(iif="gw0", src=HOME[1 if version == 4 else 2], dst=gateway, proto=proto, dport=53)
    assert run(firewall.table(site, "a"), "input", arrived) == "accept"


@pytest.mark.parametrize("version", [4, 6])
def test_questions_to_a_dns_server_inside_stay(intercepting, version):
    site = intercepting()
    assert asks(site, DEVICES, SERVER, version) is None
    n = site.networks["home"]
    own = [(n.gateway, n.gateway_ipv6), (n.router("b"), n.router_ipv6("b")), (n.router("a"), "fe80::1")]
    for addresses in own:  # the router's own addresses lead to no card
        assert asks(site, HOME, ("", *map(str, addresses)), version) is None


def test_a_network_without_ipv6_or_internet_is_answered_too(intercepting):
    site = intercepting()
    assert asks(site, GUEST, INTERNET) == str(site.networks["guest"].gateway)
    assert asks(site, CAMERAS, INTERNET) == str(site.networks["cameras"].gateway)
    assert asks(site, GUEST, INTERNET, 6) is None  # there is no address to send it to


@pytest.mark.parametrize("version", [4, 6])
def test_what_is_left_out_may_ask_anyone(intercepting, version):
    site = intercepting(networks_left_out=["devices"], devices_left_out=["server", "printer"])
    assert asks(site, DEVICES, INTERNET, version) is None
    for d in site.intercept.devices_left_out:
        assert asks(site, HOME, INTERNET, version, mac=d.mac) is None  # whatever address it uses
        assert asks(site, DEVICES, INTERNET, version, mac=d.mac) is None
    assert asks(site, HOME, INTERNET, version)


def test_a_device_left_out_is_left_out_in_every_network(intercepting):
    site = intercepting(devices_left_out=["server"])
    [d] = site.intercept.devices_left_out
    assert asks(site, GUEST, INTERNET, mac=d.mac) is None
    assert asks(site, GUEST, INTERNET)


def test_a_question_from_the_internet_is_not_sent_inside(intercepting):
    assert asks(intercepting(), INTERNET, ("", "198.51.100.7", "2001:db8::7")) is None


def test_a_forward_opens_ipv6_for_that_device_and_port_only(site):
    assert passes(site, INTERNET, SERVER, 6, dport=8443)
    assert not passes(site, INTERNET, SERVER, 6, dport=443)
    assert not passes(site, INTERNET, HOME, 6, dport=8443)


def discovers(raw, source, to, networks=("home", "guest"), **more):
    raw["mdns"] = {"enabled": bool(networks), "networks": list(networks)}
    packet = Packet(iif=source[0], src=source[1], oif="", dst=to, proto="udp", **{"sport": 5353, "dport": 5353, **more})
    return run(firewall.table(load(raw), "a"), "input", packet) == "accept"


def test_mdns_is_accepted_only_from_the_chosen_networks(raw):
    to = "224.0.0.251"
    assert discovers(raw, HOME, to)
    assert not discovers(raw, HOME, to, sport=40000)  # the answer would not get to it
    assert not discovers(raw, HOME, to, networks=())
    assert not discovers(raw, HOME, to, networks=("devices", "guest"))
    assert not discovers(raw, (HOME[0], GUEST[1]), to)  # an address from elsewhere
    assert not discovers(raw, INTERNET, to)
    assert not discovers(raw, HOME, "10.10.10.2")
    here = (HOME[0], "fe80::9")
    assert discovers(raw, here, "ff02::fb")
    assert not discovers(raw, here, "ff02::fb", sport=40000)
    assert not discovers(raw, here, "fe80::2")
    assert not discovers(raw, here, "ff02::fb", networks=("devices", "guest"))
    assert not discovers(raw, (HOME[0], HOME[2]), "ff02::fb")


def stranger(site, src, dst="198.51.100.7", proto="tcp", iif="wan", **more):
    return run(
        firewall.table(site, "a"), "strangers", Packet(iif=iif, src=src, dst=dst, proto=proto, dport=443, **more)
    )


NOBODY = [
    "0.1.2.3",
    "127.0.0.1",
    "224.0.0.5",
    "240.0.0.1",
    "255.255.255.255",
    "::1",
    "::ffff:10.0.0.1",
    "100::1",
    "ff02::1",
]
NEIGHBORS = ["10.1.2.3", "172.31.0.1", "192.168.100.1", "100.64.0.1", "169.254.1.1", "192.0.0.1", "198.19.0.1"]


@pytest.mark.parametrize("src", [*NOBODY, *NEIGHBORS, "fd00::1"])
def test_nobody_on_the_internet_has_such_an_address(site, raw, src):
    dst = "2001:db8:0:0::50" if ":" in src else "198.51.100.7"
    assert stranger(site, src, dst) == "drop"
    assert stranger(site, src, dst, state="established") == "accept"
    assert stranger(site, src, dst, state="related") == "accept"  # an error from a router of the provider
    assert stranger(site, src, dst, iif="untagged") is None  # only what comes from the internet
    raw["connections"]["main"]["drop_private_sources"] = False
    assert stranger(load(raw), src, dst) is None


@pytest.mark.parametrize("src", ["1.1.1.1", "11.0.0.1", "172.32.0.1", "100.128.0.1", "223.255.255.254", "192.0.1.1"])
def test_everyone_else_gets_through(site, src):
    assert stranger(site, src) is None


@pytest.mark.parametrize("src", ["2606:4700::1111", "64:ff9b::1.1.1.1", "2001:db8:ffff::1"])
def test_everyone_else_gets_through_with_ipv6(site, src):
    assert stranger(site, src, "2001:db8:0:0::50") is None


FOE = {4: "203.0.113.66", 6: "2001:db8:ffff::66"}


@pytest.mark.parametrize("version", [4, 6])
def test_known_attackers_cannot_open_connections(raw, version):
    foe, dst = FOE[version], {4: "198.51.100.7", 6: "2001:db8:0:0::50"}[version]
    listed = ((f"attackers{version}", foe),)
    raw["connections"]["main"]["drop_private_sources"] = False  # this alone turns the other rules off
    assert stranger(load(raw), foe, dst, sets=listed) == "drop"
    assert stranger(load(raw), foe, dst) is None  # on no list
    assert stranger(load(raw), foe, dst, sets=listed, state="established") == "accept"  # a device asked for it
    assert stranger(load(raw), foe, dst, sets=listed, iif="untagged") is None
    # conntrack does not follow neighbor discovery, and the provider itself could be on a list
    assert stranger(load(raw), foe, dst, sets=listed, state="untracked") is None
    raw["attackers"] = {"allow": [foe]}
    assert stranger(load(raw), foe, dst, sets=listed) is None
    raw["attackers"] = {"allow": ["192.0.2.0/24", "2001:db8:1::/48"]}
    assert stranger(load(raw), foe, dst, sets=listed) == "drop"
    raw["attackers"] = {"spamhaus": False, "dshield": False}
    assert stranger(load(raw), foe, dst, sets=listed) is None
    raw["attackers"]["link"] = "https://list.example/all.txt"
    assert stranger(load(raw), foe, dst, sets=listed) == "drop"


@pytest.mark.parametrize("version", [4, 6])
def test_devices_cannot_reach_networks_of_criminals(raw, version):
    foe, listed = ("wan", FOE[4], FOE[6]), ((f"forbidden{version}", FOE[version]),)

    def sent(source=HOME, to=foe, **more):
        packet = Packet(iif=source[0], src=source[version // 5 + 1], oif=to[0], dst=to[version // 5 + 1], **more)
        return run(firewall.table(load(raw), "a"), "forward", packet), packet.noted

    assert sent(sets=listed) == ("reject", ["suspects", f"reached{version}"])
    assert sent() == ("accept", [])
    assert sent(sets=((f"attackers{version}", FOE[version]),)) == ("accept", [])  # those are only kept out
    assert sent(sets=listed, state="established") == ("accept", [])  # an answer to a connection that was let in
    assert sent(sets=((f"forbidden{version}", DEVICES[version // 5 + 1]),), to=DEVICES) == ("accept", [])
    raw["attackers"] = {"allow": [FOE[version]]}
    assert sent(sets=listed) == ("accept", [])
    raw["attackers"] = {"spamhaus": False}
    assert sent(sets=listed) == ("accept", [])


def test_the_sets_of_attackers_are_always_there(raw):
    """attackers.py fills them whatever is turned on."""
    for a in ({}, {"spamhaus": False, "dshield": False}):
        text = firewall.table(load({**raw, "attackers": a}), "a")
        assert {name for name, *_ in firewall.ATTACKERS} <= set(re.findall(r"^  set (\w+) \{", text, re.M))


def test_behind_another_router_private_neighbors_are_normal(site):
    """This router's own address is private then, and packets for a port forward come from there too."""
    for src in NEIGHBORS:
        assert stranger(site, src, "192.168.1.20") is None
        assert stranger(site, src, "100.64.9.9") is None  # a provider that shares one address between customers
        for dst in ("192.168.5.5", "224.0.0.1", "255.255.255.255"):  # a port forward would accept these too
            assert stranger(site, src, dst, own=False) == "drop"
    for dst in ("fd00::2", "fe80::11", "ff02::1"):  # the second one: the answer to a neighbor solicitation
        assert stranger(site, "fd00::1", dst, proto="icmpv6", state="untracked") is None
    for src in ("127.0.0.1", "240.0.0.1"):
        assert stranger(site, src, "192.168.1.20") == "drop"


def test_sources_are_checked_between_conntrack_and_address_translation(site):
    """Before conntrack, replies would look new. After the translation, the router's own address would be gone."""
    priorities = {"raw": -300, "conntrack": -200, "mangle": -150, "dstnat": -100, "filter": 0}  # nft(8), table 7
    text = firewall.table(site, "a")
    strangers, nat = (
        re.search(r"hook prerouting priority (\w+);", chain(text, n)[0])[1] for n in ("strangers", "prerouting")
    )
    assert priorities["conntrack"] < priorities[strangers] < priorities[nat]


def test_what_the_connection_itself_needs_gets_through(site):
    dhcp = Packet(iif="wan", src="10.0.0.1", dst="198.51.100.7", proto="udp", sport=67, dport=68)
    assert run(firewall.table(site, "a"), "strangers", dhcp) == "accept"
    dhcpv6 = Packet(iif="wan", src="fd00::1", dst="fe80::1", proto="udp", sport=547, dport=546)
    assert run(firewall.table(site, "a"), "strangers", dhcpv6) is None
    for src in ("::", "fe80::2"):  # neighbors and router announcements
        assert stranger(site, src, "ff02::1", proto="icmpv6") is None


def test_inside_addresses_cannot_come_from_the_internet(site):
    spoofed = ("wan", HOME[1], "")
    assert not passes(site, spoofed, SERVER, dport=8443, dnat=True)
    # over IPv6 the way back tells
    assert passes(site, INTERNET, SERVER, 6, dport=8443)
    assert not passes(site, INTERNET, SERVER, 6, dport=8443, back="untagged")


def test_only_ipv4_to_the_internet_is_translated(site):
    text = firewall.table(site, "a")

    def leaves(source, to, version=4):
        i = 1 if version == 4 else 2
        return run(text, "postrouting", Packet(iif="", oif=to[0], src=source[i], dst=to[i]))

    assert leaves(HOME, INTERNET) == "masquerade"
    assert leaves(HOME, INTERNET, 6) is None
    assert leaves(HOME, DEVICES) is None


def reaches_router(site, source, address, router="a", **more):
    packet = Packet(iif=source[0], src=source[2] if ":" in address else source[1], dst=address, **more)
    return run(firewall.table(site, router), "input", packet) == "accept"


@pytest.mark.parametrize("address", ["10.10.30.1", "10.10.30.2"])
def test_a_guest_gets_names_and_time_but_not_the_page(site, address):
    assert reaches_router(site, GUEST, address, proto="udp", dport=53)
    assert reaches_router(site, GUEST, address, dport=53)
    assert reaches_router(site, GUEST, address, proto="udp", dport=123)
    for port in (22, 25, 80, 443, 5351, 8001):
        assert not reaches_router(site, GUEST, address, dport=port)
        assert not reaches_router(site, GUEST, address, proto="udp", dport=port)


def test_the_page_is_open_only_where_and_how_it_is_on(site, raw):
    for address in ("10.10.10.1", "10.10.10.2", "fd12:3456:789a:a::1"):
        assert reaches_router(site, HOME, address, dport=443)
        assert not reaches_router(site, HOME, address, dport=80)
    raw["web_page"] = {"http": {"enabled": True}, "https": {"enabled": False}}
    changed = load(raw)
    assert reaches_router(changed, HOME, "10.10.10.1", dport=80)
    assert not reaches_router(changed, HOME, "10.10.10.1", dport=443)


def test_ssh_is_open_only_for_the_chosen_networks_and_only_while_it_is_on(site, raw):
    for address in ("10.10.10.1", "10.10.10.2", "fd12:3456:789a:a::1"):
        assert reaches_router(site, HOME, address, dport=22)
    assert not reaches_router(site, DEVICES, "10.10.20.1", dport=22)
    assert not reaches_router(site, INTERNET, "203.0.113.9", dport=22)
    raw["ssh"]["enabled"] = False
    assert not reaches_router(load(raw), HOME, "10.10.10.1", dport=22)


def test_a_network_cannot_use_the_routers_address_on_another_network(site):
    for source, address in ((GUEST, "10.10.10.1"), (DEVICES, "10.10.10.1"), (DEVICES, "fd12:3456:789a:a::1")):
        for port in (53, 443, 25):
            assert not reaches_router(site, source, address, dport=port)


def test_answers_of_a_dhcp_server_are_let_in_only_when_one_is_asked(raw):
    def answered(site):
        packet = Packet(iif="wan", src="203.0.113.1", dst="203.0.113.9", proto="udp", sport=67, dport=68)
        return run(firewall.table(site, "a"), "input", packet) == "accept"

    assert answered(load(raw))
    raw["connections"]["main"] |= {"address": "203.0.113.5/29", "gateway": "203.0.113.1"}
    assert not answered(load(raw))


def test_the_idle_routers_page_is_closed_to_a_network_that_may_reach_the_whole_other_one(raw):
    raw["networks"]["devices"]["can_reach"] = ["home"]
    site = load(raw)
    # the active router passes it on, so it arrives at router b on the home network
    through = (HOME[0], DEVICES[1], DEVICES[2])
    assert reaches_router(site, HOME, "10.10.10.3", router="b", dport=443)
    assert not reaches_router(site, through, "10.10.10.3", router="b", dport=443)
    assert not reaches_router(site, through, "fd12:3456:789a:a::3", router="b", dport=443, back=DEVICES[0])


def test_only_the_other_router_takes_part_in_failover(site, raw):
    def heard(site, source, address, router="a"):
        packet = Packet(iif="untagged", src=source, dst=address, proto="112")
        return run(firewall.table(site, router), "input", packet) == "accept"

    assert heard(site, "10.10.10.3", "224.0.0.18")
    assert heard(site, "10.10.10.2", "224.0.0.18", "b")
    assert heard(site, "fe80::3", "ff02::12")
    for source in ("10.10.10.77", "10.10.10.2", "10.10.30.3"):
        assert not heard(site, source, "224.0.0.18")
    assert not heard(site, "fe80::77", "ff02::12")
    assert not heard(load({**raw, "routers": 1}), "10.10.10.3", "224.0.0.18")


def test_while_a_routers_address_changes_the_old_and_the_new_one_count(site, raw):
    """Without that, a network with only IPv4 could have two active routers until both have the new settings."""
    raw["networks"]["home"]["router_addresses"] = ["10.10.10.4", "10.10.10.5"]
    now = load(raw)
    for router, addresses in (("a", ("10.10.10.3", "10.10.10.5")), ("b", ("10.10.10.2", "10.10.10.4"))):
        for one, two in ((site, now), (now, site)):  # also on the way back
            command = firewall.moved(one, two, router)
            assert all(f"{a} timeout {firewall.MOVED_SECONDS}s" in command for a in addresses)
            for s in (one, two):
                text = firewall.table(s, router)
                assert f"set {firewall.MOVED} " in text
                assert f"inet routemox {firewall.MOVED};" in command
                for a in addresses:
                    packet = Packet(iif="untagged", src=a, dst="224.0.0.18", proto="112", sets=addresses)
                    assert run(text, "input", packet) == "accept"
    assert firewall.moved(site, site, "a") is None
    assert firewall.moved(load({**raw, "routers": 1}), load({**raw, "routers": 1}), "a") is None
    assert firewall.MOVED_SECONDS > change.TRY_SECONDS + change.CONFIRM_SECONDS


def test_the_set_of_moved_routers_opens_nothing_but_failover_and_not_to_the_internet(site):
    text = firewall.table(site, "a")
    for iif, proto in (("untagged", "tcp"), ("untagged", "udp"), ("wan", "112")):
        packet = Packet(iif=iif, src="198.51.100.7", dst="224.0.0.18", proto=proto, dport=443, sets=("198.51.100.7",))
        assert run(text, "input", packet) == "drop"


def test_nothing_on_the_router_answers_the_internet(site):
    for port in (22, 25, 53, 80, 123, 443, 3780, 5351, 8001):
        for proto in ("tcp", "udp"):
            for address in ("198.51.100.7", "2001:db8::7", "10.10.10.1"):
                assert not reaches_router(site, INTERNET, address, dport=port, proto=proto)
    assert not reaches_router(site, INTERNET, "198.51.100.7", proto="icmp", icmp="echo-request")


def test_the_provider_can_answer_the_address_requests(site):
    assert reaches_router(site, INTERNET, "198.51.100.7", proto="udp", sport=67, dport=68)
    # some answer from a global address
    assert reaches_router(site, INTERNET, "fe80::1234", proto="udp", sport=547, dport=546)
    provider = ("wan", "", "fe80::99")
    assert reaches_router(site, provider, "fe80::1234", proto="udp", sport=547, dport=546)
    assert not reaches_router(site, INTERNET, "2001:db8::7", proto="udp", sport=547, dport=546)


def test_port_mapping_answers_only_listed_devices(site, raw):
    console = ("vlan20", "10.10.21.52", "")
    assert reaches_router(site, console, "10.10.20.1", proto="udp", dport=5351)
    assert not reaches_router(site, DEVICES, "10.10.20.1", proto="udp", dport=5351)
    raw["port_mapping"]["enabled"] = False
    assert not reaches_router(load(raw), console, "10.10.20.1", proto="udp", dport=5351)


def test_a_device_without_internet_access_opens_no_port(raw):
    console = ("vlan20", "10.10.21.52", "")
    for internet in (True, False):
        raw["networks"]["devices"]["internet"] = internet
        site = load(raw)
        assert reaches_router(site, console, "10.10.20.1", proto="udp", dport=5351) == internet
        conf = services.mapping(site)["/etc/routemox/miniupnpd.conf"].splitlines()
        assert any(line.startswith("allow ") for line in conf) == internet


@pytest.mark.parametrize("state", ["new", "established"])
def test_nat_pmp_gets_no_port_for_longer_than_allowed(raw, state):
    """miniupnpd keeps to the limit for PCP only."""
    raw["port_mapping"]["lifetime_seconds"] = [120, 7200]
    console = ("vlan20", "10.10.21.52", "")

    def asks(payload):
        more = {"proto": "udp", "dport": 5351, "state": state, "payload": payload}
        return reaches_router(load(raw), console, "10.10.20.1", **more)

    def nat_pmp(seconds):
        return struct.pack("!BBHHHI", 0, 2, 0, 6000, 6000, seconds)

    assert asks(nat_pmp(7200)) and asks(nat_pmp(0))  # 0 closes the port again
    assert not asks(nat_pmp(7201)) and not asks(nat_pmp(2**32 - 1))
    assert asks(bytes(2))  # what is the public address?
    assert asks(struct.pack("!BBHI", 2, 1, 0, 2**32 - 1) + bytes(52))  # PCP: miniupnpd shortens it


def test_only_the_partner_is_answered_on_the_link_between_the_routers(site):
    partner, stranger = ("sync", "10.255.255.2", ""), ("sync", "10.255.255.9", "")
    for proto, port in (("tcp", 22), ("tcp", 8001), ("udp", 3780)):
        assert reaches_router(site, partner, "10.255.255.1", proto=proto, dport=port)
        assert not reaches_router(site, stranger, "10.255.255.1", proto=proto, dport=port)
        assert not reaches_router(site, partner, "10.255.255.2", router="b", proto=proto, dport=port)


def test_filter_chains_drop_by_default(site):
    for name in ("input", "forward"):
        assert "policy drop;" in chain(firewall.table(site, "a"), name)[0]


ROUTER_B = ("untagged", "10.10.10.3", "fd12:3456:789a:a::3")


def test_the_other_router_reaches_the_page_and_ssh_for_tailscale(raw):
    def reached(**more):
        site = load({**raw, **more})
        return {p for p in (22, 25, 80, 443) if reaches_router(site, ROUTER_B, "10.10.10.1", dport=p)}

    raw["networks"]["home"] |= {"ssh": False}
    raw["networks"]["home"].pop("email")
    raw["networks"]["devices"] |= {"web_page": True, "ssh": True}
    assert reached() == {443}  # as every device in that network
    on = {"tailscale": {"enabled": True}}
    assert reached(**on) == {22, 443}
    assert reached(**on, ssh={**raw["ssh"], "enabled": False}) == {443}
    site = load({**raw, **on})
    assert not reaches_router(site, HOME, "10.10.10.1", dport=22)  # nobody else in that network
    assert not reaches_router(site, ROUTER_B, "10.10.10.2", dport=22)
    for port in (22, 443):
        assert not reaches_router(site, (GUEST[0], *ROUTER_B[1:]), "10.10.10.1", dport=port)
        assert not reaches_router(site, (INTERNET[0], *ROUTER_B[1:]), "10.10.10.1", dport=port)


def test_a_router_on_its_own_opens_nothing_for_tailscale(raw):
    """There, everything stays inside the router."""
    raw["routers"] = 1
    assert firewall.table(load({**raw, "tailscale": {"enabled": True}}), "a") == firewall.table(load(raw), "a")


def test_tailscale_opens_nothing_to_a_network_that_may_not_open_the_page(raw):
    """A device there could take the other router's address."""
    raw["networks"] = {"guest": raw["networks"].pop("guest"), **raw["networks"]}
    site = load({**raw, "tailscale": {"enabled": True}})
    for port in (22, 443):
        assert not reaches_router(site, (GUEST[0], "10.10.30.3", ""), "10.10.30.1", dport=port)
        assert reaches_router(site, ROUTER_B, "10.10.10.1", dport=port)


# ---- port forwards from inside

PUBLIC = ("wan", "198.51.100.7", "2001:db8:5::7")


def finds(site, source, to=PUBLIC, **more):
    """Where a packet for the router's public address ends up, and with which source."""
    text = firewall.table(site, "a")
    packet = Packet(iif=source[0], src=source[1], dst=to[1], locals=(PUBLIC[1], "10.10.10.1"), **more)
    target = run(text, "prerouting", packet)
    if not target:
        return None
    assert passes(site, source, SERVER, dnat=True, dport=8443) or source is CAMERAS
    after = Packet(iif="", oif="untagged", src=source[1], dst=target.split(":")[0], dport=8443, dnat=True)
    return target, run(text, "postrouting", after)


def test_a_port_forward_works_from_inside_at_the_public_address(site):
    assert finds(site, DEVICES, dport=443) == ("10.10.10.50:8443", None)  # the server sees who it is
    assert finds(site, ("gw20", DEVICES[1], ""), dport=443) == ("10.10.10.50:8443", None)
    # In its own network, the server must answer through the router. The gateway's address moves at a failover.
    assert finds(site, HOME, dport=443) == ("10.10.10.50:8443", "10.10.10.1")


@pytest.mark.parametrize(
    "source, to, more",
    [
        (HOME, PUBLIC, {"dport": 80}),
        (HOME, PUBLIC, {"dport": 443, "proto": "udp"}),
        (HOME, PUBLIC, {"dport": 7777, "proto": "udp"}),  # turned off
        (HOME, ("", "10.10.10.1", ""), {"dport": 443}),  # the router's own page
        (HOME, INTERNET, {"dport": 443}),  # somebody else's server
        (CAMERAS, PUBLIC, {"dport": 443}),  # a network without internet access
    ],
)
def test_nothing_else_is_led_to_the_server(site, source, to, more):
    assert finds(site, source, to, **more) is None


def test_a_translated_connection_passes_and_a_direct_one_still_does_not(site):
    assert passes(site, GUEST, SERVER, dnat=True, dport=8443)
    assert not passes(site, GUEST, SERVER, dport=8443)
    assert not passes(site, CAMERAS, SERVER, dnat=True, dport=8443)


def test_only_translated_connections_get_another_source(site):
    text = firewall.table(site, "a")
    direct = Packet(iif="", oif="untagged", src=HOME[1], dst=SERVER[1], dport=8443)
    assert run(text, "postrouting", direct) is None


def test_it_can_be_turned_off(raw):
    raw["connections"]["main"]["hairpin_nat"] = {"enabled": False}
    site = load(raw)
    assert finds(site, HOME, dport=443) is None
    assert not passes(site, GUEST, SERVER, dnat=True, dport=8443)
    assert run(firewall.table(site, "a"), "prerouting", Packet(iif="wan", src=INTERNET[1], dst=PUBLIC[1], dport=443))


def test_a_network_can_be_left_out(raw):
    raw["connections"]["main"]["hairpin_nat"] = {"networks_left_out": ["guest"]}
    raw["port_forwards"][0]["ipv6"] = True
    site = load(raw)
    for version in ({}, {"version": 6}):
        assert not passes(site, GUEST, SERVER, *version.values(), dnat=not version, dport=8443)
    assert finds(site, GUEST, dport=443) is None
    assert finds(site, HOME, dport=443)
    raw["connections"]["main"]["hairpin_nat"] = {"networks_left_out": ["nowhere"]}
    assert ("connections.main.hairpin_nat.networks_left_out", "unknown-network") in problems(raw)


def test_for_ipv6_the_port_is_open_from_inside_too(raw):
    """There is no translation, so a name with both kinds of address works from inside with both."""
    raw["port_forwards"][0]["ipv6"] = True
    site = load(raw)
    assert passes(site, GUEST, SERVER, 6, dport=8443)
    assert not passes(site, GUEST, SERVER, 6, dport=22)
    assert not passes(site, CAMERAS, SERVER, 6, dport=8443)
    raw["connections"]["main"]["hairpin_nat"] = {"enabled": False}
    assert not passes(load(raw), GUEST, SERVER, 6, dport=8443)


@pytest.mark.parametrize("on, found", [(True, "10.10.10.50"), (False, "10.10.10.1")])
def test_a_forward_of_the_dns_port_counts_more_than_intercepting_it(raw, on, found):
    raw["connections"]["main"]["hairpin_nat"] = {"enabled": on}
    raw["dns"]["intercept"] = {"enabled": True}
    raw["port_forwards"] = [{"name": "dns", "protocol": "udp", "port": 53, "to": "server"}]
    text = firewall.table(load(raw), "a")
    packet = Packet(iif="untagged", src=HOME[1], dst=PUBLIC[1], proto="udp", dport=53, locals=(PUBLIC[1],))
    assert run(text, "prerouting", packet).split(":")[0] == found


# ---- NTP interception


@pytest.fixture
def keeping_time(raw):
    def make(**more):
        raw["time"] = {"intercept": {"enabled": True, **more}}
        return load(raw)

    return make


@pytest.mark.parametrize("version, gateway", [(4, "10.10.10.1"), (6, "fd12:3456:789a:a::1")])
def test_time_is_answered_here_whoever_was_asked(site, keeping_time, version, gateway):
    assert asks(site, HOME, INTERNET, version, dport=123) is None  # off after install
    assert asks(keeping_time(), HOME, INTERNET, version, dport=123) == gateway
    assert asks(keeping_time(), HOME, INTERNET, version, dport=53) is None  # that is a switch of its own
    assert asks(keeping_time(), HOME, INTERNET, version, dport=123, proto="tcp") is None
    assert asks(keeping_time(), HOME, SERVER, version, dport=123) is None
    assert asks(keeping_time(networks_left_out=["home"]), HOME, INTERNET, version, dport=123) is None
    left_out = keeping_time(devices_left_out=["server"])
    [device] = left_out.intercept_time.devices_left_out
    assert asks(left_out, HOME, INTERNET, version, dport=123, mac=device.mac) is None
    assert asks(left_out, HOME, INTERNET, version, dport=123) == gateway


@pytest.mark.parametrize("router", ["10.10.10.2", "10.10.10.3"])
def test_the_other_routers_own_time_server_asks_the_real_ones(keeping_time, router):
    """The idle router reaches the internet through this one."""
    assert asks(keeping_time(), ("untagged", router, ""), INTERNET, dport=123) is None


def test_both_kinds_of_interception_work_side_by_side(raw):
    raw["time"], raw["dns"]["intercept"] = (
        {"intercept": {"enabled": True}},
        {"enabled": True, "networks_left_out": ["home"]},
    )
    site = load(raw)
    assert asks(site, HOME, INTERNET, dport=123) and not asks(site, HOME, INTERNET, dport=53)
    assert asks(site, GUEST, INTERNET, dport=123) and asks(site, GUEST, INTERNET, dport=53)
