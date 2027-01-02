"""A router on its own, and what changes when the second one is added."""

import json

import pytest
from conftest import load, problems
from nft import Packet, run
from test_generate import blocks

from routemox import generate, monitor
from routemox.generate import dns, firewall

KEEPALIVED = "/etc/keepalived/keepalived.conf"
KEA = "/etc/kea/kea-dhcp4.conf"


@pytest.fixture
def alone(raw):
    return load({**raw, "routers": 1})


def test_a_pair_is_the_default(site):
    assert site.pair


@pytest.mark.parametrize("count", [0, 3, "two", True])
def test_only_one_or_two_routers(raw, count):
    assert "routers" in {where for where, _ in problems({**raw, "routers": count})}


def test_there_is_no_router_b(alone):
    with pytest.raises(ValueError):
        generate.files(alone, "b")
    assert "routemox-b" not in {name for name, _ in dns.records(alone)}


def test_its_address_stays_free_for_later(raw):
    raw["routers"] = 1
    raw["reservations"][0]["address"] = "10.10.10.3"
    assert ("reservations[0].address", "router-address") in problems(raw)


def test_a_failed_check_never_takes_the_gateway_away(alone, site):
    for settings, steps_aside in ((alone, False), (site, True)):
        instances = blocks(generate.files(settings, "a")[KEEPALIVED], "vrrp_instance")
        assert instances
        assert all(("track_script" in i["words"]) is steps_aside for i in instances.values())


def test_a_lone_router_starts_active_and_one_of_a_pair_never_does(alone, site):
    # keepalived is active at once only with priority 255 (measured)
    for settings, at_once in ((alone, True), (site, False)):
        text = generate.files(settings, "a")[KEEPALIVED]
        priorities = {line.split()[1] for line in text.splitlines() if line.strip().startswith("priority ")}
        assert (priorities == {"255"}) is at_once


def test_nothing_waits_for_a_partner(alone):
    files = generate.files(alone, "a")
    assert not any("conntrackd" in path for path in files)
    hooks = json.loads(files[KEA])["Dhcp4"]["hooks-libraries"]
    assert not any("high-availability" in h.get("parameters", {}) for h in hooks)


def test_the_unused_link_answers_nobody(alone):
    text = firewall.table(alone, "a")
    for proto, port in (("tcp", 22), ("tcp", 8001), ("udp", 3780)):
        packet = Packet(iif="sync", src="10.255.255.2", dst="10.255.255.1", proto=proto, dport=port)
        assert run(text, "input", packet) == "drop"


def test_adding_the_second_router_changes_nothing_for_devices(alone, site):
    before, after = generate.files(alone, "a"), generate.files(site, "a")
    # addresses, VLANs, the internet connection, shaping, IPv6 announcements, time, email, the page and port mapping
    may_differ = {KEEPALIVED, KEA, "/etc/routemox/firewall.nft", "/etc/unbound/unbound.conf.d/routemox-names.conf"}
    may_differ.add(str(monitor.PLACES))  # the addresses of both routers
    changed = {path for path in before if before[path] != after[path]}
    assert changed == may_differ
    assert set(after) - set(before) == {"/etc/conntrackd/conntrackd.conf", "/etc/ssh/sshd_config.d/routemox.conf"}

    def gateways(files):
        return {
            name: (i["addresses"], i["virtual_router_id"], i["use_vmac"], i["interface"])
            for name, i in blocks(files[KEEPALIVED], "vrrp_instance").items()
        }

    assert gateways(before) == gateways(after)
    # the lease numbers and pools stay, so Kea keeps every lease
    assert json.loads(before[KEA])["Dhcp4"]["subnet4"] == json.loads(after[KEA])["Dhcp4"]["subnet4"]


def test_traffic_rules_are_the_same_with_one_router(alone, site):
    assert firewall.between(alone) == firewall.between(site)
    assert firewall.to_router(alone) == firewall.to_router(site)
