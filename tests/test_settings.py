import ipaddress
import json
from email.headerregistry import Address
from pathlib import Path

import pytest
from conftest import load, problems

from routemox import change, settings
from routemox.installer import ask
from routemox.page_facts import FACTS

SIZES = json.loads((Path(__file__).parent / "data" / "network_sizes.json").read_text())


def test_every_network_has_the_same_three_router_addresses(site):
    for n in site.networks.values():
        first = int(n.subnet.network_address)
        assert [int(a) - first for a in (n.gateway, n.router("a"), n.router("b"))] == [1, 2, 3]


def vrrp_numbers(raw, *networks):
    """networks: (third octet, chosen number or None)"""
    alone = {k: raw[k] for k in ("inside_addresses", "connections")}
    given = {
        f"n{i}": {"vlan": i + 1, "third_octet": octet, "web_page": True, **({"vrrp_id": number} if number else {})}
        for i, (octet, number) in enumerate(networks)
    }
    return [n.vrrp_id for n in settings.check({**alone, "networks": given}).networks.values()]


@pytest.mark.parametrize(
    ("networks", "numbers"),
    [
        ([(10, None), (30, None)], [10, 30]),
        ([(0, None)], [255]),
        ([(0, None), (255, None)], [255, 1]),
        ([(30, None), (130, 30)], [1, 30]),
        ([(30, None), (1, None), (130, 30), (9, 2)], [3, 1, 30, 2]),
        ([(1, 2), (2, 1)], [2, 1]),
        ([(1, 2), (2, None)], [2, 1]),
    ],
)
def test_every_network_has_a_vrrp_number_of_its_own(raw, networks, numbers):
    """The third octet, unless it is 0 or another network has chosen it"""
    assert vrrp_numbers(raw, *networks) == numbers


def test_two_networks_cannot_choose_the_same_vrrp_number(raw):
    raw["networks"]["home"]["vrrp_id"] = raw["networks"]["guest"]["vrrp_id"] = 7
    assert len([where for where, code in problems(raw) if where.endswith(".vrrp_id") and code == "repeated"]) == 1


def test_vrrp_numbers_suffice_for_many_networks(raw):
    moved = [(octet, octet + 128) for octet in range(1, 127)]
    found = vrrp_numbers(raw, *moved, *((octet + 128, None) for octet in range(1, 127)))
    assert len({*found}) == len(found) == 252


def test_a_larger_network_spans_several_third_octets(site):
    devices = site.networks["devices"]
    assert (str(devices.subnet), devices.subnet.num_addresses) == ("10.10.20.0/22", 1024)


@pytest.mark.parametrize("octet,size", SIZES["fits"])
def test_third_octet_fits(octet, size):
    assert settings.octet_fits(octet, size)


@pytest.mark.parametrize("octet,size", SIZES["does_not_fit"])
def test_third_octet_does_not_fit(octet, size):
    assert not settings.octet_fits(octet, size)


def edit(path, value):
    def change(raw):
        *way, last = path
        for step in way:
            raw = raw.setdefault(step, {}) if isinstance(raw, dict) else raw[step]
        if value is None:
            del raw[last]
        else:
            raw[last] = value

    return change


NOTHING_CHOSEN = {"enabled": True, "to": ["a@b.example"], "events": []}
SUFFIX_ONLY = {"name": "tv", "mac": "02:00:00:00:00:77", "address": None, "network": "home", "ipv6_suffix": "::77"}


@pytest.mark.parametrize(
    "path,value,where,code",
    [
        (["networks", "devices", "third_octet"], 21, "networks.devices.third_octet", "not-aligned"),
        (["networks", "devices", "size"], 25, "networks.devices.size", "out-of-range"),
        (["networks", "devices", "size"], 15, "networks.devices.size", "out-of-range"),
        (["networks", "guest", "third_octet"], 22, "networks.guest.third_octet", "overlap"),
        (["networks", "guest", "vlan"], 20, "networks.guest.vlan", "repeated"),
        (["networks", "guest", "vlan"], "untagged", "networks.guest.vlan", "repeated"),
        (["networks", "guest", "vlan"], None, "networks.guest.vlan", "missing"),
        (["networks", "guest", "ipv6_subnet"], 1, "networks.guest.ipv6_subnet", "repeated"),
        (["networks", "guest", "ipv6_subnet"], 256, "networks.guest.ipv6_subnet", "outside-prefix"),
        (["networks", "guest", "can_reach"], ["nowhere"], "networks.guest.can_reach", "unknown-network"),
        (["networks", "guest", "can_reach"], ["guest"], "networks.guest.can_reach", "unknown-network"),
        (["networks", "guest", "internet"], "sometimes", "networks.guest.internet", "wrong-type"),
        (
            ["networks", "guest", "dhcp_pool"],
            ["10.10.30.3", "10.10.30.9"],
            "networks.guest.dhcp_pool",
            "has-router-address",
        ),
        (
            ["networks", "guest", "dhcp_pool"],
            ["10.10.30.9", "10.10.31.9"],
            "networks.guest.dhcp_pool",
            "outside-this-network",
        ),
        (["networks", "guest", "dhcp_pool"], ["10.10.30.9", "10.10.30.8"], "networks.guest.dhcp_pool", "reversed"),
        (["networks", "guest", "lease_minutes"], 4, "networks.guest.lease_minutes", "out-of-range"),
        (["networks", "guest", "lease_minutes"], 10081, "networks.guest.lease_minutes", "out-of-range"),
        (["networks", "guest", "lease_minutes"], 0, "networks.guest.lease_minutes", "out-of-range"),
        (["networks", "guest", "lease_minutes"], "60", "networks.guest.lease_minutes", "wrong-type"),
        (["networks", "guest", "lease_minutes"], 7.5, "networks.guest.lease_minutes", "wrong-type"),
        (["networks", "guest", "color"], "red", "networks.guest.color", "unknown-setting"),
        (["networks", "home", "web_page"], False, "networks", "none-has-web-page"),
        (["networks", "home", "ssh"], False, "networks", "none-has-ssh"),
        (["tailscale"], {"name": "My-House"}, "tailscale.name", "bad-name"),
        (["tailscale"], {"name": "x" * 33}, "tailscale.name", "bad-name"),
        (["tailscale"], {"name": 5}, "tailscale.name", "wrong-type"),
        (["tailscale"], {"key": "tskey-x"}, "tailscale.key", "unknown-setting"),
        (["ssh", "keys"], [], "ssh.keys", "missing"),
        (["ssh", "keys"], ["me"], "ssh.keys", "not-a-key"),
        (["ssh", "keys"], [5], "ssh.keys", "not-a-key"),
        (["ssh", "keys"], ["-----BEGIN OPENSSH PRIVATE KEY-----", "b3Bl", "x"], "ssh.keys", "private-key"),
        (["networks"], {}, "networks", "missing"),
        (["inside_addresses"], "10.10.0.0/20", "inside_addresses", "must-be-16"),
        (["inside_addresses"], "8.8.0.0/16", "inside_addresses", "not-private"),
        (["ipv6_local_prefix"], None, "ipv6_local_prefix", "missing"),
        (["ipv6_local_prefix"], "2001:db8::/48", "ipv6_local_prefix", "must-be-fd-48"),
        (["sync_addresses"], "10.10.99.0/30", "sync_addresses", "overlap"),
        (["connections", "main", "mac"], "03:00:00:00:00:01", "connections.main.mac", "multicast-mac"),
        (["connections", "main", "mac"], None, "connections.main.mac", "missing"),
        (["connections", "main", "shaping", "upload_kbit"], None, "connections.main.shaping.upload_kbit", "missing"),
        (["reservations", 0, "address"], "10.10.10.1", "reservations[0].address", "router-address"),
        (["reservations", 0, "address"], "10.10.10.0", "reservations[0].address", "bad-address"),
        (["reservations", 0, "address"], "10.10.10.255", "reservations[0].address", "bad-address"),
        (["reservations", 0, "address"], "10.10.99.5", "reservations[0].address", "outside-network"),
        (["reservations", 1, "address"], "10.10.10.50", "reservations[1].address", "repeated"),
        (["reservations", 1, "mac"], "02:00:00:00:00:50", "reservations[1].mac", "repeated"),
        (["reservations", 1, "name"], "server", "reservations[1].name", "repeated"),
        (["reservations", 1, "name"], "routemox-a", "reservations[1].name", "router-name"),
        (["reservations", 0], SUFFIX_ONLY, "reservations[0].ipv6_suffix", "no-address"),
        (["reservations", 0, "ipv6_suffix"], "::2", "reservations[0].ipv6_suffix", "out-of-range"),
        (["reservations", 0, "ipv6_suffix"], "2001:db8::50", "reservations[0].ipv6_suffix", "out-of-range"),
        (["reservations", 0, "client_id"], "01:02", "reservations[0].client_id", "one-of-two"),
        (["reservations", 0, "network"], "guest", "reservations[0].network", "other-network"),
        (["reservations", 0, "network"], "nowhere", "reservations[0].network", "unknown-network"),
        (["reservations", 0, "note"], "a\nb", "reservations[0].note", "bad-note"),
        (["reservations", 0, "note"], "a\u2028b", "reservations[0].note", "bad-note"),
        (["reservations", 0, "note"], "a\ud800", "reservations[0].note", "bad-note"),
        (["reservations", 0, "note"], "a\x1bb", "reservations[0].note", "bad-note"),
        (["reservations", 0, "note"], "x" * 201, "reservations[0].note", "bad-note"),
        (["reservations", 0, "note"], 5, "reservations[0].note", "wrong-type"),
        (["exceptions", 0, "ports"], [], "exceptions[0].ports", "empty"),
        (["exceptions", 0, "ports"], ["tcp/0"], "exceptions[0].ports", "out-of-range"),
        (["exceptions", 0, "ports"], ["631"], "exceptions[0].ports", "bad-format"),
        (["exceptions", 0, "from"], "home", "exceptions[0].to", "same-network"),
        (["exceptions", 0, "to"], "nobody", "exceptions[0].to", "unknown-device"),
        (["port_forwards", 1, "ipv6"], True, "port_forwards[1].ipv6", "no-ipv6-suffix"),
        (["port_mapping", "devices"], ["nobody"], "port_mapping.devices", "unknown-device"),
        (["port_mapping", "devices"], [], "port_mapping.devices", "missing"),
        (["port_mapping", "ports"], [80, 65535], "port_mapping.ports", "out-of-range"),
        (["dns", "upstream"], ["9.9.9.9"], "dns.upstream", "unknown-choice"),
        (["dns", "upstream"], ["quad9", "quad9"], "dns.upstream", "repeated"),
        (["dns", "upstream"], [], "dns.upstream", "missing"),
        (["dns", "blocking"], {"allow": ["a b.example"]}, "dns.blocking.allow", "bad-hostname"),
        (["dns", "blocking"], {"block": [5]}, "dns.blocking.block", "bad-hostname"),
        (["dns", "blocking"], {"block": ["10.10.10.9"]}, "dns.blocking.block", "bad-hostname"),
        (["dns", "blocking"], {"block": ["8.0.0.0.10.rpz-client-ip"]}, "dns.blocking.block", "bad-hostname"),
        (["dns", "blocking"], {"block": ["x" * 64 + ".example"]}, "dns.blocking.block", "bad-hostname"),
        (["dns", "blocking"], {"block": ["x." * 115 + "x"]}, "dns.blocking.block", "bad-hostname"),
        (["dns", "blocking"], {"block": ["a.example", "A.example"]}, "dns.blocking.block", "named-twice"),
        (["dns", "blocking"], {"allow": ["a.example"], "block": ["a.example"]}, "dns.blocking.block", "in-both-lists"),
        (["dns", "blocking"], {"list": "x"}, "dns.blocking.list", "unknown-setting"),
        (["dns", "dhcp_names"], {"networks_left_out": ["x"]}, "dns.dhcp_names.networks_left_out", "unknown-network"),
        (["dns", "dhcp_names"], {"enabled": "yes"}, "dns.dhcp_names.enabled", "wrong-type"),
        (["dns", "dhcp_names"], {"devices_left_out": []}, "dns.dhcp_names.devices_left_out", "unknown-setting"),
        (
            ["dns", "intercept"],
            {"networks_left_out": ["x"]},
            "dns.intercept.networks_left_out",
            "unknown-network",
        ),
        (["dns", "intercept"], {"networks_left_out": [["home"]]}, "dns.intercept.networks_left_out", "unknown-network"),
        (["dns", "intercept"], {"devices_left_out": ["nobody"]}, "dns.intercept.devices_left_out", "unknown-device"),
        (["dns", "intercept"], {"devices": []}, "dns.intercept.devices", "unknown-setting"),
        (["time", "intercept"], {"devices_left_out": ["nobody"]}, "time.intercept.devices_left_out", "unknown-device"),
        (["time", "intercept"], {"networks_left_out": ["x"]}, "time.intercept.networks_left_out", "unknown-network"),
        (["time"], {"country": "us"}, "time.country", "unknown-setting"),
        (["time"], {"servers": []}, "time.servers", "missing"),
        (["networks", "guest", "dhcp_pool"], "upper", "networks.guest.dhcp_pool", "needs-larger-network"),
        (["networks", "guest", "dhcp_pool"], "tiny", "networks.guest.dhcp_pool", "unknown-choice"),
        (["dns", "names", 0, "name"], "server", "dns.names[0].name", "repeated"),
        (["dns", "names", 0, "name"], "server.home.arpa", "dns.names[0].name", "repeated"),
        (["dns", "names", 0, "name"], "home.arpa", "dns.names[0].name", "local-domain"),
        (["dns", "names", 0, "name"], "*.Home.Arpa", "dns.names[0].name", "local-domain"),
        (["dns", "names", 0, "name"], "*", "dns.names[0].name", "bad-format"),
        (["dns", "names", 0, "name"], "*.", "dns.names[0].name", "bad-hostname"),
        (["dns", "names", 0, "name"], "a.*.example", "dns.names[0].name", "bad-hostname"),
        (["dns", "names", 0, "name"], "10.10.10.9", "dns.names[0].name", "bad-hostname"),
        (["dns", "names", 0, "name"], 'a.example" x', "dns.names[0].name", "bad-hostname"),
        (["dns", "names", 3, "name"], "home.example.com", "dns.names[3].name", "repeated"),
        (["dns", "names", 4, "name"], "vault.home.example.com", "dns.names[4].name", "repeated"),
        (["dns", "names", 0, "name"], "*.server.home.arpa", "dns.names[0].name", "repeated"),
        (["dns", "names", 0, "name"], "routemox", "dns.names[0].name", "router-name"),
        (["dns", "names", 0, "name"], "Routemox-a.home.arpa", "dns.names[0].name", "router-name"),
        (["dns", "names", 0, "name"], "*.routemox.home.arpa", "dns.names[0].name", "router-name"),
        (["dns", "names", 0, "name"], "*.com", "dns.names[0].name", "bad-hostname"),
        (["dns", "names", 0, "name"], "*.in-addr.arpa", "dns.names[0].name", "bad-hostname"),
        (["dns", "names", 0, "name"], "a.f.ip6.arpa", "dns.names[0].name", "bad-hostname"),
        (["dns", "private_domains"], ["com"], "dns.private_domains", "bad-hostname"),
        (["mdns"], {"enabled": True}, "mdns.networks", "two-networks"),
        (["mdns"], {"enabled": True, "networks": ["home", "home"]}, "mdns.networks", "two-networks"),
        (["mdns"], {"networks": ["home", "x"]}, "mdns.networks", "unknown-network"),
        (["mdns"], {"on": True}, "mdns.on", "unknown-setting"),
        (["dns", "private_domains"], ["a b"], "dns.private_domains", "bad-hostname"),
        (["dns", "private_domains"], ["a.example", "A.example"], "dns.private_domains", "named-twice"),
        (["dns", "private_domains"], "a.example", "dns.private_domains", "wrong-type"),
        (["web_page", "https", "enabled"], False, "web_page", "all-off"),
        (["email", "provider"], None, "email.provider", "missing"),
        (["email"], {"alerts": {"enabled": True, "to": ["a@example.com"]}}, "email.provider", "missing"),
        (["email", "alerts"], {"enabled": True}, "email.alerts.to", "missing"),
        (["email", "alerts"], {"to": ["a"]}, "email.alerts.to", "bad-email"),
        (["email", "alerts"], {"to": ["a@b.example\nBcc: c@d.example"]}, "email.alerts.to", "bad-email"),
        (["email", "alerts"], {"to": [5]}, "email.alerts.to", "bad-email"),
        (["email", "alerts"], {"to": ["a..b@example.com"]}, "email.alerts.to", "bad-email"),
        (["email", "alerts"], {"to": ["a.@example.com"]}, "email.alerts.to", "bad-email"),
        (["email", "alerts"], {"to": ["\u212a@example.com"]}, "email.alerts.to", "bad-email"),  # looks like a K
        (["email", "alerts"], {"to": ["a" * 65 + "@example.com"]}, "email.alerts.to", "bad-email"),
        (["email", "alerts"], {"to": ["a@b.example", "A@b.example"]}, "email.alerts.to", "named-twice"),
        (["email", "alerts"], {"to": [f"a{n}@b.example" for n in range(11)]}, "email.alerts.to", "too-many"),
        (["email", "alerts"], {"sender": "me"}, "email.alerts.sender", "bad-email"),
        (["email", "alerts"], {"events": ["settings"]}, "email.alerts.events", "unknown-choice"),
        (["email", "alerts"], NOTHING_CHOSEN, "email.alerts.events", "choose-one"),
        (["email", "alerts"], {"on": True}, "email.alerts.on", "unknown-setting"),
        (["email", "provider"], "smtp.example.com", "email.provider", "bad-format"),
    ],
)
def test_a_mistake_is_reported_at_its_place(raw, path, value, where, code):
    edit(path, value)(raw)
    assert (where, code) in problems(raw)


def test_the_example_has_no_problems(raw):
    assert problems(raw) == set()


def test_a_mistake_in_a_network_is_not_said_again_for_mdns(raw):
    raw["mdns"] = {"enabled": True, "networks": ["home", "Bad Name"]}
    raw["networks"]["Bad Name"] = raw["networks"].pop("guest")
    raw["exceptions"] = []
    assert {code for _, code in problems(raw)} == {"bad-name"}


def test_a_short_name_and_the_full_one_are_the_same(raw):
    given = (("tv", "10.10.10.9"), ("*.tv.home.arpa", "fd00::9"))
    raw["dns"]["names"] = [{"name": n, "address": a} for n, a in given]
    with pytest.raises(settings.SettingsError) as error:
        settings.check(raw)
    assert [(p.where, p.code) for p in error.value.problems] == [("dns.names[1].name", "repeated")]


def test_a_name_and_all_names_below_it_are_one_record(raw):
    """Unbound has one rule for both."""
    raw["dns"]["names"] = [
        {"name": "*.a.example", "address": "10.10.10.9"},
        {"name": "a.example", "address": "fd00::9"},
    ]
    with pytest.raises(settings.SettingsError) as error:
        settings.check(raw)
    assert [(p.where, p.code) for p in error.value.problems] == [("dns.names[1].name", "repeated")]
    raw["dns"]["names"][1]["name"] = "*.A.example"
    assert settings.check(raw).dns_names[1][0] == "*.a.example"


def test_all_mistakes_are_reported_together(raw):
    raw["networks"]["guest"]["vlan"] = 5000
    raw["reservations"][0]["mac"] = "nonsense"
    raw["email"]["provider"] = "nonsense"
    assert {w for w, _ in problems(raw)} >= {"networks.guest.vlan", "reservations[0].mac", "email.provider"}


# Text that would end one line or string and begin another in some generated file.
BREAKERS = ["x\ny", 'x"y', "x;y", "x{y}", "x#y", "x y\n", "$(x)", "x\\", "../x"]


@pytest.mark.parametrize("breaker", BREAKERS)
@pytest.mark.parametrize(
    "path",
    [
        ["domain"],
        ["connections", "main", "mac"],
        ["reservations", 0, "name"],
        ["reservations", 0, "mac"],
        ["exceptions", 0, "name"],
        ["exceptions", 0, "ports", 0],
        ["port_forwards", 0, "name"],
        ["dns", "names", 0, "name"],
        ["email", "provider"],
        ["web_page", "https", "certificate"],
    ],
)
def test_settings_cannot_carry_extra_configuration(raw, path, breaker):
    edit(path, breaker)(raw)
    assert problems(raw)


@pytest.mark.parametrize("breaker", BREAKERS)
def test_listed_values_cannot_carry_extra_configuration(raw, breaker):
    raw["dns"]["upstream"] = [f"quad9{breaker}"]
    raw["time"] = {"servers": [breaker]}
    assert {w for w, _ in problems(raw)} >= {"dns.upstream", "time.servers"}


@pytest.mark.parametrize("breaker", BREAKERS)
def test_a_network_name_cannot_carry_extra_configuration(raw, breaker):
    raw["networks"][breaker] = {"vlan": 99, "third_octet": 99}
    assert any(c == "bad-name" for _, c in problems(raw))


@pytest.mark.parametrize(
    "text,code",
    [
        ("networks: {a: {vlan: 1}, a: {vlan: 2}}", "repeated-key"),
        ("wan: [", "not-yaml"),
        ("- wan", "not-a-section"),
        ("", "not-a-section"),
        ("wan: !!python/object/apply:os.getcwd []", "not-yaml"),
        ("1: x", "key-not-text"),
    ],
)
def test_a_broken_file_is_refused(text, code):
    with pytest.raises(settings.SettingsError) as error:
        settings.load(text)
    assert code in {p.code for p in error.value.problems}


def test_a_mac_yaml_reads_as_a_number_is_refused(raw):
    # without quotes YAML reads 10:20:30:40:50:59 as a base-60 number
    raw["reservations"][0]["mac"] = 8041850459
    assert ("reservations[0].mac", "wrong-type") in problems(raw)


def test_ipv6_can_be_left_out(raw):
    del raw["ipv6_local_prefix"], raw["reservations"][0]["ipv6_suffix"], raw["port_forwards"][0]["ipv6"]
    for n in raw["networks"].values():
        n.pop("ipv6_subnet", None)
    raw["connections"]["main"]["ipv6"] = {"enabled": False}
    assert load(raw).ipv6_networks == ()


def test_the_example_in_the_documents_is_valid():
    text = (Path(__file__).parent.parent / "docs" / "reference" / "settings.md").read_text()
    site = settings.load(text.split("```yaml\n")[1].split("```")[0])
    assert len(site.networks) == 3


POOLS = json.loads((Path(__file__).parent / "data" / "dhcp_pools.json").read_text())


@pytest.mark.parametrize("case", POOLS)
def test_addresses_handed_out(raw, case):
    """webtest/model.test.mjs uses the same cases."""
    raw["networks"]["guest"] |= {k: case[k] for k in ("third_octet", "size")}
    if case["pool"]:
        raw["networks"]["guest"]["dhcp_pool"] = case["pool"]
    assert [str(a) for a in load(raw).networks["guest"].pool] == [case["first"], case["last"]]


def test_cloudflare_is_the_default_dns_service(raw):
    del raw["dns"]
    assert load(raw).dns_upstream == ("cloudflare",)


def test_a_mistake_is_not_reported_again_everywhere_it_is_used(raw):
    raw["networks"]["guest"]["vlan"] = 9999
    assert problems(raw) == {("networks.guest.vlan", "out-of-range")}
    raw["networks"]["guest"]["vlan"] = 300
    raw["reservations"][0]["mac"] = "nonsense"
    assert problems(raw) == {("reservations[0].mac", "bad-format")}
    raw["reservations"][0]["mac"] = "02:00:00:00:00:50"
    raw["exceptions"][0]["from"] = "nowhere"
    assert problems(raw) == {("exceptions[0].from", "unknown-network")}


# ---- text that means something else to another program


@pytest.mark.parametrize("name", ["internet", "router"])
def test_a_network_cannot_have_a_name_the_firewall_uses(raw, name):
    raw["networks"][name] = {"vlan": 77, "third_octet": 77}
    assert problems(raw) == {(f"networks.{name}", "reserved-name")}


@pytest.mark.parametrize("name", sorted(settings.NOT_PLAIN))
def test_any_network_name_survives_being_written(raw, name):
    raw["networks"][name] = {"vlan": 77, "third_octet": 77}
    assert settings.load(settings.write(raw)) == settings.check(raw)


@pytest.mark.parametrize("address", ["fe80::1%eth0", 'fe80::1%x"\nserver:', "fd00::1%"])
def test_an_address_carries_no_other_text(raw, address):
    raw["dns"] = {"names": [{"name": "nas", "address": address}]}
    with pytest.raises(settings.SettingsError) as error:
        settings.check(raw)
    assert {p.where for p in error.value.problems} == {"dns.names[0].address"}
    raw["dns"] = {}
    raw["ipv6_local_prefix"] = "fd12:3456:789a::%x/48"
    with pytest.raises(settings.SettingsError):
        settings.check(raw)


@pytest.mark.parametrize("value", [["99"], [0], [4095], [True], [[7]]])
def test_reserved_vlans_are_numbers(raw, value):
    raw["reserved_vlans"] = value
    assert ("reserved_vlans", "out-of-range") in problems(raw)


@pytest.mark.parametrize(
    ("key", "value"),
    [("time", {"servers": 5}), ("dns", {"upstream": [["cloudflare"]]}), ("dns", {"upstream": [{"a": 1}]})],
)
def test_nonsense_is_a_problem_and_not_a_crash(raw, key, value):
    raw[key] = value
    assert problems(raw)


@pytest.mark.parametrize("text", ["domain: 2001-99-99", "a: &x [1]\nb: *x", "a: " + "[" * 5000])
def test_a_strange_file_is_refused(text):
    with pytest.raises(settings.SettingsError):
        settings.read(text)


def test_references_are_refused_before_they_grow():
    lines = ["a0: &a0 [x, x, x, x, x, x, x, x]"] + [
        f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 9)}]" for i in range(1, 9)
    ]
    with pytest.raises(settings.SettingsError):
        settings.read("\n".join(lines))


# ---- what counts when a setting is not in the file


def every_default():
    """A site that writes down everything that counts anyway. {place: value} becomes the file's sections."""
    names = {"connections": "main", "networks": "home"}
    raw = {
        "connections": {"main": {"mac": "02:00:00:00:00:01"}},
        "networks": {"home": {"vlan": "untagged", "third_octet": 10, "web_page": True}},
    }
    for at, value in settings.DEFAULTS.items():
        way = at.split(".")
        if way[0] in names and len(way) > 1:
            way[1] = names[way[0]]
        if (
            "[]" in at or at == "networks.*.web_page"
        ):  # an item of a list has tests of its own below; one page is needed
            continue
        section = raw
        for step in way[:-1]:
            section = section.setdefault(step, {})
        section[way[-1]] = value
    return raw


def test_writing_a_default_down_changes_nothing():
    full = every_default()
    bare = {
        "connections": {"main": {"mac": full["connections"]["main"]["mac"]}},
        "networks": {"home": {k: full["networks"]["home"][k] for k in ("vlan", "third_octet", "web_page")}},
    }
    assert settings.check(full) == settings.check(bare)


def test_saving_a_new_installation_unchanged_is_not_a_change():
    network = ipaddress.ip_network("10.10.0.0/24")
    first = ask.first_settings(2, {"mac": "02:00:00:00:00:01"}, network, None, "standard", [])
    page = merged(every_default(), first)  # the page sends every setting
    assert page != first
    assert settings.same(change.meaning(settings.write(first)), change.meaning(settings.write(page)))
    page["dns"]["upstream"] = ["quad9"]
    assert not settings.same(change.meaning(settings.write(first)), change.meaning(settings.write(page)))


def merged(under, over):
    both = {k: merged(under[k], v) if isinstance(v, dict) and k in under else v for k, v in over.items()}
    return {**under, **both}


def test_what_counts_anyway_is_left_out_of_the_file():
    left = settings.trim(every_default())
    home = {"vlan": "untagged", "third_octet": 10, "web_page": True, "size": 24, "dhcp_pool": "standard"}
    assert left.pop("connections") == {"main": {"mac": "02:00:00:00:00:01"}}
    assert left.pop("networks") == {"home": home}
    # and only what decides the devices' addresses stays
    assert set(left) == {k for k in settings.ALWAYS_KEPT if "." not in k}


@pytest.mark.parametrize("key, usual", [("protocol", "tcp"), ("ipv6", False), ("enabled", True)])
def test_defaults_inside_a_list(raw, key, usual):
    forward = {"name": "x", "port": 9, "to": "server"}
    raw["port_forwards"] = [{**forward, key: usual}]
    assert settings.trim(raw)["port_forwards"] == [forward]
    assert settings.check(settings.trim(raw)) == settings.check(raw)


def test_leaving_defaults_out_never_changes_the_meaning(raw):
    raw["networks"]["empty-looking"] = {"vlan": 7, "third_octet": 70, "can_reach": [], "email": False}
    raw["web_page"] = {"http": {"enabled": True}, "https": {"enabled": False, "certificate": "custom"}}
    before = json.dumps(raw)
    small = settings.trim(raw)
    assert json.dumps(raw) == before  # the original is left alone
    assert settings.check(small) == settings.check(raw)
    assert settings.trim(small) == small
    assert small["web_page"] == {"http": {"enabled": True}, "https": {"enabled": False, "certificate": "custom"}}
    assert "can_reach" not in small["networks"]["empty-looking"]


def test_switching_off_keeps_the_other_settings(raw):
    raw["connections"]["main"]["shaping"]["enabled"] = False
    raw["email"]["enabled"] = False
    small = settings.trim(raw)
    assert small["connections"]["main"]["shaping"] == {"upload_kbit": 20000, "download_kbit": 500000}
    assert small["email"] == {"provider": raw["email"]["provider"]}


def test_every_default_is_the_default_of_a_setting_there_is():
    """A misspelled entry in the table would be refused as unknown."""
    assert set(settings.DEFAULTS) >= settings.ALWAYS_KEPT
    settings.check(every_default())


# ---- the internet connection


def fixed(raw, **change):
    raw["connections"]["main"] |= {"address": "203.0.113.5/29", "gateway": "203.0.113.1", **change}
    return raw


def test_a_fixed_internet_address(raw):
    wan = load(fixed(raw)).wan
    assert (str(wan.address), str(wan.gateway)) == ("203.0.113.5/29", "203.0.113.1")
    raw["connections"]["main"] |= {"address": "203.0.113.4/31", "gateway": "203.0.113.5"}  # RFC 3021
    assert load(raw).wan.address.network.prefixlen == 31


@pytest.mark.parametrize(
    "change, field, code",
    [
        ({"address": "203.0.113.5"}, "address", "address-and-size"),
        ({"address": "203.0.113.5/255.255.255.248"}, "address", "address-and-size"),
        ({"address": "203.0.113.5/33"}, "address", "address-and-size"),
        ({"address": "2001:db8::5/64"}, "address", "address-and-size"),
        ({"address": "203.0.113.5/29\nDHCP=yes"}, "address", "address-and-size"),
        ({"address": 5}, "address", "wrong-type"),
        ({"address": "203.0.113.0/29"}, "address", "bad-address"),
        ({"address": "203.0.113.7/29"}, "address", "bad-address"),
        ({"address": "203.0.113.5/32"}, "address", "bad-address"),
        ({"address": "127.0.0.5/8"}, "address", "bad-address"),
        ({"address": "224.0.0.5/24"}, "address", "bad-address"),
        ({"address": "240.0.0.5/24"}, "address", "bad-address"),
        ({"address": "0.0.0.5/8"}, "address", "bad-address"),
        ({"address": "203.0.113.5/7"}, "address", "address-and-size"),
        ({"address": "10.10.77.5/24", "gateway": "10.10.77.1"}, "address", "overlap"),
        ({"address": "10.255.255.9/24", "gateway": "10.255.255.8"}, "address", "overlap"),
        ({"address": None}, "address", "missing"),
        ({"gateway": None}, "gateway", "missing"),
        ({"gateway": "nonsense"}, "gateway", "bad-address"),
        ({"gateway": "203.0.113.5"}, "gateway", "outside-connection"),
        ({"gateway": "203.0.113.9"}, "gateway", "outside-connection"),
        ({"gateway": "203.0.113.7"}, "gateway", "outside-connection"),
    ],
)
def test_a_fixed_address_that_cannot_work(raw, change, field, code):
    assert problems(fixed(raw, **change)) == {(f"connections.main.{field}", code)}


def test_one_internet_connection_and_no_more(raw):
    raw["connections"]["second"] = {"mac": "02:00:00:00:00:02"}
    assert problems(raw) == {("connections", "only-one")}
    raw["connections"] = {}
    assert problems(raw) == {("connections", "missing")}
    raw["connections"] = {"Bad Name": {"mac": "02:00:00:00:00:02"}}
    assert ("connections.Bad Name", "bad-name") in problems(raw)


def test_a_range_outside_its_network_comes_with_the_addresses_that_fit(raw):
    """What devices can have: not the routers' addresses, nor the last one, which means every device."""
    raw["networks"]["guest"]["dhcp_pool"] = ["10.10.30.9", "10.10.31.9"]
    with pytest.raises(settings.SettingsError) as error:
        settings.check(raw)
    [problem] = error.value.problems
    first, last = problem.detail.split("-")
    assert (first, last) == ("10.10.30.4", "10.10.30.254")
    raw["networks"]["guest"]["dhcp_pool"] = [first, last]
    settings.check(raw)


# ---- reservations without an address, and by client ID

ID = "ff:00:00:00:01:00:01"


def codes_of(raw):
    with pytest.raises(settings.SettingsError) as caught:
        settings.check(raw)
    return {(p.where, p.code) for p in caught.value.problems}


def test_a_name_alone_can_be_reserved_in_one_network(raw):
    note = "Kim’s,\u00a02nd floor \U0001f468\u200d\U0001f469"  # as people type and paste it
    raw["reservations"].append({"name": "tv", "mac": "02:00:00:00:00:77", "network": "guest", "note": note})
    tv = settings.check(raw).reservations[-1]
    assert (tv.name, tv.address, tv.network, tv.note) == ("tv", None, "guest", note)


@pytest.mark.parametrize("given", [ID, ID.upper(), "01:02", ":".join(["ab"] * 255)])
def test_a_device_can_be_recognized_by_its_client_id(raw, given):
    raw["reservations"].append({"name": "tv", "client_id": given, "address": "10.10.10.77"})
    tv = settings.check(raw).reservations[-1]
    assert (tv.mac, tv.client_id, tv.network) == (None, given.lower(), "home")


@pytest.mark.parametrize("given", ["", "01", "0102", "01:2", "zz:01", ":".join(["ab"] * 256), 12, ["01:02"]])
def test_what_is_no_client_id(raw, given):
    raw["reservations"].append({"name": "tv", "client_id": given, "address": "10.10.10.77"})
    n = len(raw["reservations"]) - 1
    assert {where for where, _ in codes_of(raw)} == {f"reservations[{n}].client_id"}


def test_one_client_id_has_one_reservation(raw):
    raw["reservations"] += [{"name": f"tv{i}", "client_id": ID, "network": "guest"} for i in range(2)]
    assert codes_of(raw) == {(f"reservations[{len(raw['reservations']) - 1}].client_id", "repeated")}


def test_a_reservation_needs_a_device_and_a_place(raw):
    n = len(raw["reservations"])
    raw["reservations"].append({"name": "tv", "mac": "02:00:00:00:00:77"})
    assert codes_of(raw) == {(f"reservations[{n}].network", "address-or-network")}
    raw["reservations"][-1] = {"name": "tv", "network": "guest"}
    assert codes_of(raw) == {(f"reservations[{n}].mac", "missing")}


@pytest.mark.parametrize(
    "use, where",
    [
        (lambda s: s["exceptions"][0].update(to="tv"), "exceptions[0].to"),
        (lambda s: s["port_forwards"][0].update(to="tv", ipv6=False), "port_forwards[0].to"),
        (lambda s: s["port_mapping"].update(devices=["tv"]), "port_mapping.devices"),
        (lambda s: s["reservations"][-1].update(ipv6_suffix="::77"), "reservations[{n}].ipv6_suffix"),
    ],
)
def test_rules_need_a_device_with_an_address(raw, use, where):
    raw["reservations"].append({"name": "tv", "mac": "02:00:00:00:00:77", "network": "guest"})
    settings.check(raw)
    use(raw)
    assert codes_of(raw) == {(where.format(n=len(raw["reservations"]) - 1), "no-address")}


def test_a_device_left_out_of_dns_interception_needs_a_mac_address_only(raw):
    raw["reservations"].append({"name": "tv", "mac": "02:00:00:00:00:77", "network": "guest"})
    raw["dns"]["intercept"] = {"enabled": True, "devices_left_out": ["tv"]}
    settings.check(raw)
    raw["reservations"][-1] = {"name": "tv", "client_id": ID, "network": "guest"}
    assert codes_of(raw) == {("dns.intercept.devices_left_out", "no-mac")}


@pytest.mark.parametrize(
    "address", ["a@b.example", "First.Last+tag@mail.example.com", "x'y@example.com", "a" * 64 + "@b.example"]
)
def test_an_address_that_is_accepted_can_be_written_into_a_mail(address):
    assert settings.ADDRESS.fullmatch(address)
    assert Address(addr_spec=address).addr_spec == address


def test_a_broken_network_is_the_only_problem_when_it_is_the_one_with_ssh(raw):
    raw["networks"]["home"]["vlan"] = 5000
    assert ("networks", "none-has-ssh") not in problems(raw)
    assert ("networks.home.vlan", "out-of-range") in problems(raw)


def test_tailscale_is_a_way_in_for_ssh(raw):
    raw["networks"]["home"]["ssh"] = False
    raw["tailscale"] = {"enabled": True}
    assert load(raw).ssh_keys
    raw["tailscale"]["enabled"] = False
    assert ("networks", "none-has-ssh") in problems(raw)


def test_a_key_for_ssh_counts_once_and_only_while_ssh_is_on(raw):
    [key] = raw["ssh"]["keys"]
    assert load(raw).ssh_keys == (key,)
    raw["ssh"]["keys"] = [f"  {key} "]  # pasted with spaces around it
    assert load(raw).ssh_keys == (key,)
    raw["ssh"]["keys"] = [key, key.replace("laptop", "another name")]
    assert problems(raw) == {("ssh.keys", "same-key")}
    raw["ssh"] = {"enabled": False, "keys": [key]}
    assert load(raw).ssh_keys == ()
    del raw["ssh"], raw["networks"]["home"]["ssh"]
    assert load(raw).ssh_keys == ()


def test_a_private_key_is_reported_once(raw):
    raw["ssh"]["keys"] = ["-----BEGIN OPENSSH PRIVATE KEY-----", *["b3BlbnNzaC1rZXk"] * 5]
    with pytest.raises(settings.SettingsError) as caught:
        load(raw)
    assert [p.code for p in caught.value.problems] == ["private-key"]


def test_there_is_a_limit_for_keys(raw):
    raw["ssh"]["keys"] *= settings.MOST_KEYS + 1
    assert ("ssh.keys", "too-many") in problems(raw)


def test_the_routers_can_have_other_addresses(raw):
    """The usual ones are free for devices then, and IPv6 stays the same."""
    usual = load(raw)
    raw["networks"]["home"]["router_addresses"] = ["10.10.10.254", "10.10.10.9"]
    raw["reservations"].append({"name": "old", "mac": "02:00:00:00:00:77", "address": "10.10.10.2"})
    site = load(raw)
    home = site.networks["home"]
    assert [str(home.router(r)) for r in settings.ROUTERS] == ["10.10.10.254", "10.10.10.9"]
    assert [home.router_ipv6(r) for r in settings.ROUTERS] == [
        usual.networks["home"].router_ipv6(r) for r in settings.ROUTERS
    ]
    assert str(site.networks["guest"].router("a")) == "10.10.30.2"
    raw["reservations"][-1]["address"] = "10.10.10.9"
    with pytest.raises(settings.SettingsError) as found:
        load(raw)
    assert [(p.where, p.code) for p in found.value.problems] == [
        (f"reservations[{len(raw['reservations']) - 1}].address", "router-address")
    ]


def test_the_page_and_the_program_agree_on_the_usual_addresses(raw):
    home = load(raw).networks["home"]
    assert [int(home.router(r)) - int(home.subnet[0]) for r in settings.ROUTERS] == FACTS["router_hosts"]


def test_an_own_dhcp_range_may_start_where_the_routers_no_longer_are(raw):
    guest = raw["networks"]["guest"]
    guest |= {"router_addresses": ["10.10.30.250", "10.10.30.251"], "dhcp_pool": ["10.10.30.2", "10.10.30.249"]}
    load(raw)
    guest["dhcp_pool"][1] = "10.10.30.250"
    with pytest.raises(settings.SettingsError) as found:
        load(raw)
    assert [(p.where, p.code) for p in found.value.problems] == [("networks.guest.dhcp_pool", "has-router-address")]


@pytest.mark.parametrize(
    ("addresses", "code"),
    [
        (["10.10.30.5"], "wrong-type"),
        ("10.10.30.5", "wrong-type"),
        (["10.10.30.5", "no"], "bad-address"),
        (["10.10.30.5", 6], "bad-address"),
        (["10.10.30.5", "fd12::6"], "bad-address"),
        (["10.10.30.5", "10.10.31.6"], "outside-this-network"),
        (["10.10.30.0", "10.10.30.5"], "outside-this-network"),
        (["10.10.30.5", "10.10.30.255"], "outside-this-network"),
        (["10.10.30.5", "10.10.30.1"], "gateway-address"),
        (["10.10.30.5", "10.10.30.5"], "two-addresses"),
        (["10.10.30.5", "10.10.30.50"], "in-dhcp-range"),
    ],
)
def test_wrong_addresses_for_the_routers_are_refused(raw, addresses, code):
    raw["networks"]["guest"]["router_addresses"] = addresses
    assert problems(raw) == {("networks.guest.router_addresses", code)}


def test_a_wrong_router_address_is_the_only_problem_with_an_own_range(raw):
    raw["networks"]["guest"] |= {"router_addresses": ["10.10.30.9"] * 2, "dhcp_pool": ["10.10.30.2", "10.10.30.8"]}
    assert problems(raw) == {("networks.guest.router_addresses", "two-addresses")}


def test_tailscale_needs_https(raw):
    raw["tailscale"] = {"enabled": True}
    assert problems(raw) == set()
    raw["web_page"] = {"https": {"enabled": False}, "http": {"enabled": True}}
    assert problems(raw) == {("tailscale.enabled", "needs-https")}
    raw["tailscale"]["enabled"] = False
    assert problems(raw) == set()
