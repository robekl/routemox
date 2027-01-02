import configparser
import ipaddress
import json
import os
import re
import shlex
import signal
import subprocess
from pathlib import Path

import pytest
from conftest import SITE, load

from routemox import __main__, attackers, generate, monitor, ondemand, settings
from routemox.__main__ import COMMANDS
from routemox.generate import dns, failover, firewall, services


class Unit(configparser.RawConfigParser):
    """A systemd file as {section: {key: [values]}}."""

    def __init__(self, text):
        self.data = {}
        section = None
        for line in text.splitlines():
            if line.startswith("["):
                section = self.data.setdefault(line.strip("[]"), {})
            elif "=" in line and not line.startswith("#"):
                key, _, value = line.partition("=")
                section.setdefault(key, []).append(value)

    def __getitem__(self, section):
        return self.data[section]


@pytest.fixture(params=["a", "b"])
def router(request):
    return request.param


@pytest.fixture
def files(site, router):
    return generate.files(site, router)


def network(files, name):
    return Unit(files[f"/etc/systemd/network/{name}.network"])


def test_the_internet_side_waits_until_the_router_is_active(files):
    unit = network(files, "10-wan")
    assert unit["Link"]["ActivationPolicy"] == ["manual"]
    assert unit["Link"]["MACAddress"] == ["02:00:00:00:00:01"]
    assert unit["DHCPv4"]["SendRelease"] == unit["DHCPv6"]["SendRelease"] == ["no"]


@pytest.mark.parametrize("ipv6", [True, False])
def test_a_fixed_internet_address_is_not_asked_for(raw, router, ipv6):
    raw["connections"]["main"] |= {"address": "203.0.113.5/29", "gateway": "203.0.113.1", "ipv6": {"enabled": ipv6}}
    if not ipv6:
        del raw["port_forwards"][0]["ipv6"]
    files = generate.files(load(raw), router)
    unit = network(files, "10-wan")
    assert unit["Network"]["Address"] == ["203.0.113.5/29"]
    assert unit["Network"]["DHCP"] == ["ipv6" if ipv6 else "no"]
    assert unit["Route"] == {"Gateway": ["203.0.113.1"], "Metric": ["100"]}
    assert "DHCPv4" not in unit.data
    assert unit["Link"]["ActivationPolicy"] == ["manual"]


def test_both_routers_ask_the_provider_in_exactly_the_same_way(site):
    path = "/etc/systemd/network/10-wan.network"
    assert generate.files(site, "a")[path] == generate.files(site, "b")[path]


def test_router_addresses(files, router):
    last = {"a": 2, "b": 3}[router]
    assert network(files, "20-untagged")["Network"]["Address"] == [
        f"10.10.10.{last}/24",
        f"fd12:3456:789a:a::{last}/64",
        f"fe80::{last}/64",
    ]
    assert network(files, "20-vlan20")["Network"]["Address"][0] == f"10.10.20.{last}/22"
    assert network(files, "20-vlan300")["Network"]["Address"] == [f"10.10.30.{last}/24"]


def test_vlans_sit_on_the_inside_card(files):
    assert network(files, "10-inside")["Network"]["VLAN"] == ["vlan20", "vlan300", "vlan40"]
    for vlan in ("20", "300", "40"):
        assert Unit(files[f"/etc/systemd/network/10-vlan{vlan}.netdev"])["VLAN"]["Id"] == [vlan]


def test_each_network_takes_its_own_part_of_the_providers_block(files):
    assert network(files, "20-untagged")["DHCPPrefixDelegation"]["SubnetId"] == ["0x0"]
    assert network(files, "20-vlan20")["DHCPPrefixDelegation"]["SubnetId"] == ["0x1"]
    assert "DHCPPrefixDelegation" not in network(files, "20-vlan300").data


def test_the_idle_router_goes_out_through_one_network_with_internet(raw, router):
    raw["networks"]["home"]["internet"] = False
    files = generate.files(load(raw), router)
    ways = [p for p, t in files.items() if p.endswith(".network") and "Route" in Unit(t).data]
    assert ways == ["/etc/systemd/network/20-vlan20.network"]


def test_nothing_listens_on_the_card_that_carries_every_vlan(raw, router):
    """The DHCP server there would see requests from every network."""
    for vlan in ("untagged", 10):
        raw["networks"]["home"]["vlan"] = vlan
        site = load(raw)
        files = generate.files(site, router)
        assert "inside" not in {i for n in site.networks.values() for i in n.interfaces}
        assert "inside" not in json.loads(files["/etc/kea/kea-dhcp4.conf"])["Dhcp4"]["interfaces-config"]["interfaces"]
        unit = network(files, "10-inside")["Network"]
        # at most one that is only valid on the cable, for VRRP
        assert all(ipaddress.ip_interface(a).is_link_local for a in unit.get("Address", []))
        carried = [*unit["VLAN"], *unit.get("MACVLAN", [])]
        assert sorted(carried) == sorted(n.interface for n in site.networks.values())


# ---- shaping


def test_shaping(files, raw, router):
    commands = [c.split() for c in files["/etc/routemox/shaping.tc"].splitlines() if not c.startswith("#")]
    speed = {c[3]: c[c.index("bandwidth") + 1] for c in commands if "cake" in c}
    assert speed == {"wan": "20000kbit", "ifb4wan": "500000kbit"}
    raw["connections"]["main"]["shaping"]["enabled"] = False
    off = generate.files(load(raw), router)
    assert all(line.startswith("#") for line in off["/etc/routemox/shaping.tc"].splitlines())
    assert not any("ifb" in p for p in off)


# ---- keepalived


def blocks(text, kind):
    found = {}
    for m in re.finditer(rf"^{kind} (\w+) \{{\n(.*?)^\}}", text, re.S | re.M):
        body = m[2]
        found[m[1]] = {
            "addresses": re.search(r"virtual_ipaddress \{(.*?)\}", body, re.S)[1].split()
            if "virtual_ip" in body
            else [],
            **dict(line.split(maxsplit=1) for line in map(str.strip, body.splitlines()) if len(line.split()) == 2),
            "words": body.split(),
        }
    return found


def test_failover_moves_every_gateway_together(files, site):
    text = files["/etc/keepalived/keepalived.conf"]
    instances = blocks(text, "vrrp_instance")
    group = blocks(text, "vrrp_sync_group")["ROUTER"]["words"]
    assert len(instances) == len(site.networks) + len(site.ipv6_networks)
    assert all(name in group for name in instances)
    shared = {a for i in instances.values() for a in i["addresses"]}
    assert {f"{n.gateway}/{n.subnet.prefixlen}" for n in site.networks.values()} <= shared


def test_neither_router_takes_over_while_the_other_is_active(files):
    for i in blocks(files["/etc/keepalived/keepalived.conf"], "vrrp_instance").values():
        assert i["state"] == "BACKUP"
        assert "nopreempt" in i["words"]


def test_two_active_routers_agree_on_which_one_stays(site):
    """With equal priorities each address family decides by address, and both could give up."""
    found = {}
    for router in site.routers:
        text = generate.files(site, router)["/etc/keepalived/keepalived.conf"]
        found[router] = {int(i["priority"]) for i in blocks(text, "vrrp_instance").values()}
    (a,), (b,) = found["a"], found["b"]
    # one that nobody inside answers gives way, whichever it is
    assert b < a < 254
    assert a + 10 * failover.ALONE < b
    assert a + 10 * failover.ASIDE < -153


def test_an_update_waits_for_a_healthy_partner(files):
    path = "/etc/systemd/system/apt-daily-upgrade.service.d/routemox.conf"
    assert "ExecCondition" in Unit(files[path])["Service"].keys()


def test_an_update_of_the_firewall_program_leaves_the_rules_in_place(files):
    """An empty value takes away Debian's command (systemd.service(5))."""
    found = Unit(files["/etc/systemd/system/nftables.service.d/routemox.conf"])
    assert found["Service"]["ExecStop"] == [""]


def test_a_router_speaks_from_the_address_the_other_ones_firewall_expects(site):
    for router in site.routers:
        text = generate.files(site, router)["/etc/keepalived/keepalived.conf"]
        sources = {i["mcast_src_ip"] for i in blocks(text, "vrrp_instance").values()}
        rules = firewall.table(site, settings.other(router))
        assert len(sources) == len(site.networks) + 1
        accepted = [line for line in rules.splitlines() if "l4proto 112" in line]
        assert all(any(f"saddr {s} " in line for line in accepted) for s in sources)


def test_keepalived_finds_its_ipv6_address_on_the_card_it_sends_from(files):
    """It sends from the card below a macvlan, and cannot if the address is not there (measured)."""
    netdevs = {p: Unit(t) for p, t in files.items() if p.endswith(".netdev")}
    macvlans = {u["NetDev"]["Name"][0] for u in netdevs.values() if u["NetDev"]["Kind"] == ["macvlan"]}
    for i in blocks(files["/etc/keepalived/keepalived.conf"], "vrrp_instance").values():
        if ":" in i["mcast_src_ip"]:
            assert i["interface"] not in macvlans
            name = next(p for p, t in files.items() if p.endswith(".network") and f"Name={i['interface']}\n" in t)
            assert f"{i['mcast_src_ip']}/64" in Unit(files[name])["Network"]["Address"]


def test_the_shared_link_local_address_comes_first(files):
    instances = blocks(files["/etc/keepalived/keepalived.conf"], "vrrp_instance")
    v6 = [i["addresses"] for i in instances.values() if any(":" in a for a in i["addresses"])]
    assert len(v6) == 2
    assert all(ipaddress.ip_interface(a[0]).is_link_local for a in v6)


def test_only_the_card_that_has_an_address_answers_for_it(files):
    """Without VLANs, two cards get the question for the gateway's address (Linux, ip-sysctl, arp_ignore)."""
    assert "net.ipv4.conf.all.arp_ignore = 1" in files["/etc/sysctl.d/60-routemox.conf"].splitlines()


def test_switches_hear_the_gateways_mac_address_before_they_forget_it(files):
    found = re.search(
        r"global_defs \{[^}]*^\s*vrrp_garp_master_refresh (\d+)$", files["/etc/keepalived/keepalived.conf"], re.M
    )
    assert 2 * int(found[1]) < 300  # one may get lost


def test_virtual_router_numbers_and_interface_names(files):
    instances = blocks(files["/etc/keepalived/keepalived.conf"], "vrrp_instance").values()
    names = [i["use_vmac"] for i in instances]
    assert len(set(names)) == len(names)
    assert all(len(n) <= 15 for n in names)  # the kernel's limit
    v4 = [i["virtual_router_id"] for i in instances if "." in i["addresses"][0]]
    assert len(set(v4)) == len(v4)


def test_connection_copies_go_to_the_partner(files, router):
    words = files["/etc/conntrackd/conntrackd.conf"].split()
    mine, partner = ("10.255.255.1", "10.255.255.2") if router == "a" else ("10.255.255.2", "10.255.255.1")
    assert words[words.index("IPv4_Destination_Address") + 1] == partner
    assert words[words.index("IPv4_address") + 1] == mine


# ---- DHCP


def test_dhcp(files, site, router):
    kea = json.loads(files["/etc/kea/kea-dhcp4.conf"])["Dhcp4"]
    ids = [s["id"] for s in kea["subnet4"]]
    assert ids == [4095, 20, 300, 40]
    for s, n in zip(kea["subnet4"], site.networks.values(), strict=True):
        assert s["subnet"] == str(n.subnet)
        assert {o["data"] for o in s["option-data"]} == {str(n.gateway)}
        first, last = (ipaddress.ip_address(a) for a in s["pools"][0]["pool"].split(" - "))
        assert n.router("b") < first < last < n.subnet.broadcast_address
    reserved = {r["hostname"]: r["ip-address"] for s in kea["subnet4"] for r in s["reservations"]}
    assert reserved == {"server": "10.10.10.50", "printer": "10.10.10.51", "console": "10.10.21.52"}


def test_a_device_cannot_ask_for_an_address_of_another_network(files, site):
    """With a class, Kea leaves out a subnet for a device that is not in this class, whatever the device asks for."""
    kea = json.loads(files["/etc/kea/kea-dhcp4.conf"])["Dhcp4"]
    cards = {c["name"]: re.fullmatch(r"pkt\.iface == '(\S+)'", c["test"])[1] for c in kea["client-classes"]}
    assert sorted(cards.values()) == sorted(n.interface for n in site.networks.values())
    for s in kea["subnet4"]:
        assert [cards[c] for c in s["client-classes"]] == [s["interface"]]


def test_reservations_by_client_id_and_without_an_address(raw):
    raw["reservations"] += [
        {"name": "tv", "client_id": "FF:01:02", "network": "guest"},
        {"name": "phone", "mac": "02:00:00:00:00:77", "network": "guest"},
        {"name": "box", "client_id": "01:02", "address": "10.10.10.78", "note": "not for the DHCP server"},
    ]
    site = settings.check(raw)
    files = generate.files(site, "a")
    kea = json.loads(files["/etc/kea/kea-dhcp4.conf"])["Dhcp4"]
    assert kea["host-reservation-identifiers"] == ["hw-address", "client-id"]  # in this order, as in leases.owner
    by = {n: s["reservations"] for n, s in zip(raw["networks"], kea["subnet4"], strict=True)}
    assert by["guest"] == [
        {"client-id": "ff:01:02", "hostname": "tv"},
        {"hw-address": "02:00:00:00:00:77", "hostname": "phone"},
    ]
    assert by["home"][-1] == {"client-id": "01:02", "ip-address": "10.10.10.78", "hostname": "box"}
    fixed = {name for name, _ in dns.records(site)}
    assert "box" in fixed
    assert not {"tv", "phone"} & fixed


@pytest.mark.parametrize("minutes", [5, 60, 10080])
def test_each_network_has_its_own_lease_time(raw, minutes):
    raw["networks"]["guest"]["lease_minutes"] = minutes
    kea = json.loads(generate.files(settings.check(raw), "a")["/etc/kea/kea-dhcp4.conf"])["Dhcp4"]
    names = list(raw["networks"])
    found = {name: s["valid-lifetime"] for name, s in zip(names, kea["subnet4"], strict=True)}
    usual = settings.DEFAULTS["networks.*.lease_minutes"] * 60
    assert found == {name: minutes * 60 if name == "guest" else usual for name in names}
    # Kea keeps to it only if no other limits are given anywhere
    assert not [k for s in (kea, *kea["subnet4"]) for k in s if k in ("min-valid-lifetime", "max-valid-lifetime")]


def test_the_dhcp_servers_agree_on_everything_but_who_they_are(site):
    both = [json.loads(generate.files(site, r)["/etc/kea/kea-dhcp4.conf"]) for r in ("a", "b")]
    names = [
        h["parameters"]["high-availability"][0].pop("this-server-name")
        for kea in both
        for h in kea["Dhcp4"]["hooks-libraries"]
        if "high-availability" in h.get("parameters", {})
    ]
    assert len(set(names)) == 2
    assert both[0] == both[1]


# ---- DNS


def test_names(site):
    found = {}
    for name, address in dns.records(site):
        found.setdefault(name, set()).add(str(address))
    assert found["server"] == {"10.10.10.50", "fd12:3456:789a:a::50"}
    assert found["printer"] == {"10.10.10.51"}
    assert found["nas"] == {"10.10.10.200"}
    assert found["routemox"] == {"10.10.10.1", "fd12:3456:789a:a::1"}
    assert found["routemox-b"] == {"10.10.10.3"}


def test_a_large_network_has_every_reverse_zone(site):
    assert {f"{i}.10.10.in-addr.arpa." for i in (20, 21, 22, 23)} <= set(dns.zones(site))


def test_questions_leave_only_encrypted_and_to_a_checked_name(files):
    text = files["/etc/unbound/unbound.conf.d/routemox.conf"]
    assert re.search(r"^  forward-tls-upstream: yes$", text, re.M)
    found = re.findall(r"^  forward-addr: (\S+)@(\d+)#(\S+)$", text, re.M)
    assert len(found) == text.count("forward-addr:")
    assert {port for _, port, _ in found} == {"853"}
    assert {name for *_, name in found} == {"cloudflare-dns.com", "dns.quad9.net"}


def test_dns_listens_only_inside(files, site):
    text = files["/etc/unbound/unbound.conf.d/routemox.conf"]
    inside = [n.subnet for n in site.networks.values()] + [n.local_ipv6 for n in site.ipv6_networks]
    for address in re.findall(r"^  interface: (\S+)$", text, re.M):
        ip = ipaddress.ip_address(address)
        assert ip.is_loopback or any(ip.version == net.version and ip in net for net in inside)


OWN = [("*.home.example.com", "10.10.10.50"), ("vault.home.example.com", "10.10.10.51")]
OWN += [("www.example.com", "10.10.10.52"), ("*.home.example.com", "fd00::50"), ("a.b.home.arpa", "10.10.10.53")]


@pytest.fixture
def own(raw):
    raw["dns"]["names"] = [{"name": n, "address": a} for n, a in OWN]
    return settings.check(raw)


@pytest.mark.parametrize(
    ("name", "record"),
    [
        ("home.example.com", "*.home.example.com"),
        ("a.b.home.example.com", "*.home.example.com"),
        ("vault.home.example.com", "vault.home.example.com"),
        ("x.vault.home.example.com", "vault.home.example.com"),  # it says that there is nothing below it
        ("www.example.com", "www.example.com"),
        ("x.www.example.com", None),
        ("example.com", None),
        ("nothome.example.com", None),
    ],
)
def test_which_record_answers_for_a_name(own, name, record):
    assert dns.decides(own, name) == record


@pytest.mark.parametrize(
    ("name", "way"),
    [
        ("home.example.com", "redirect"),
        ("vault.home.example.com", "static"),
        ("www.example.com", "transparent"),
        ("a.b.home.arpa", "static"),  # nothing in the local domain is ever asked for upstream
    ],
)
def test_what_is_below_an_own_name(own, name, way):
    assert dns.way(own, name) == way


def test_each_own_name_has_one_zone_and_all_its_addresses(own):
    text = dns.names(own)
    for name in {n.removeprefix("*.") for n, _ in OWN}:
        found = re.findall(rf'local-data: "{re.escape(name)}\. A+ (\S+)"', text)
        assert sorted(found) == sorted(a for n, a in OWN if n.removeprefix("*.") == name)
    assert all("." not in name for name, _ in dns.records(own))
    zones = re.findall(r'local-zone: "(\S+)"', text)
    assert len(zones) == len(set(zones))
    assert {f"{n.removeprefix('*.')}." for n, _ in OWN} <= set(zones)


def test_the_local_domain_answers_for_its_names_and_not_a_record_above_it(raw):
    raw |= {"domain": "home.example.com"}
    raw["dns"]["names"] = [{"name": "*.example.com", "address": "10.10.10.9"}]
    site = settings.check(raw)
    assert dns.decides(site, "nas.home.example.com") is None
    assert dns.decides(site, "nas.example.com") == "*.example.com"


def test_a_full_name_in_the_local_domain_is_the_short_one(raw):
    raw["dns"]["names"] = [{"name": "NAS.home.arpa", "address": "10.10.10.9"}]
    assert settings.check(raw).dns_names[0][0] == "nas"


def test_only_chosen_domains_may_have_private_addresses(raw):
    raw["dns"]["private_domains"] = ["Lab.example.com"]
    found = re.findall(r'private-domain: "(\S+)"', dns.server(settings.check(raw), "a"))
    assert found == ["lab.example.com"]
    raw["dns"]["private_domains"] = []
    assert re.findall(r"^ *private-domain:", dns.server(settings.check(raw), "a"), re.M) == []


# ---- services


def test_email_goes_only_to_the_provider_and_only_from_chosen_networks(files):
    main = dict(line.split(" =", 1) for line in files["/etc/postfix/main.cf"].splitlines() if " =" in line)
    main = {k: v.strip() for k, v in main.items()}
    assert main["relayhost"] == "[smtp.example.com]:587"
    assert main["smtp_tls_security_level"] == "secure"
    assert main["mydestination"] == ""
    senders = [ipaddress.ip_network(s.strip().replace("[", "").replace("]", "")) for s in main["mynetworks"].split(",")]

    def may_send(address):
        ip = ipaddress.ip_address(address)
        return any(ip.version == s.version and ip in s for s in senders)

    assert may_send("10.10.10.80")
    assert may_send("10.10.22.80")
    assert may_send("fd12:3456:789a:a::80")
    assert not may_send("10.10.30.80")
    assert not may_send("203.0.113.9")
    # what someone reaches through Tailscale looks like a connection from the router itself
    assert not may_send("127.0.0.1")
    assert not may_send("::1")


def test_optional_services_are_absent_when_off(raw, router):
    raw["email"]["enabled"] = raw["port_mapping"]["enabled"] = raw["ssh"]["enabled"] = False
    optional = ("postfix", "mapping", "miniupnpd", "routemox-ssh", "routemox/ssh")
    assert not [p for p in generate.files(load(raw), router) if any(word in p for word in optional)]


@pytest.mark.parametrize("https,http", [(True, False), (False, True), (True, True)])
def test_the_page_listens_as_chosen(raw, router, https, http):
    raw["web_page"] = {"https": {"enabled": https, "certificate": "custom"}, "http": {"enabled": http}}
    words = [
        line.strip(" ;").split()
        for line in generate.files(load(raw), router)["/etc/nginx/conf.d/routemox.conf"].splitlines()
    ]
    ports = {(w[1].rpartition(":")[2], "ssl" in w) for w in words if w and w[0] == "listen"}
    assert ports == {p for p, on in ((("443", True), https), (("80", False), http)) if on}
    assert any(w and w[0] == "ssl_certificate" for w in words) is https


def server_for(text, port, host):
    """The part of nginx's file that answers for this name (ngx_http_core_module, "server_name"): the name itself, then
    one that begins with a dot or "*.", then the expressions, or else the default."""
    parts = [part for part in text.split("server {")[1:] if re.search(rf"^  listen {port}[ ;]", part, re.M)]
    known = [(name.strip('"'), part) for part in parts for name in re.findall(r"^  server_name (.*);$", part, re.M)]
    for fits in (
        lambda name: name in (host, f".{host}"),
        lambda name: name[:2] == "*." and host.endswith(name[1:]) or name[0] == "." and host.endswith(name),
        lambda name: name[0] == "~" and re.search(name[1:], host),
    ):
        if found := [part for name, part in known if fits(name)]:
            assert len(found) == 1, "nginx would ignore one of them"
            return found[0]
    return next(part for part in parts if re.search(rf"^  listen {port} .*default_server;", part, re.M))


def test_over_http_the_page_answers_only_under_names_that_nobody_else_can_point_at_it(raw):
    """A web page elsewhere could give its own name the address of the router (DNS rebinding). Over HTTPS, the browser
    compares the name with the certificate, so any name may be used, such as one in a certificate of one's own."""
    raw["web_page"] = {"http": {"enabled": True}}
    raw["dns"]["names"] = [
        {"name": "router.example.com", "address": "10.10.10.1"},
        {"name": "six.example.com", "address": "fd12:3456:789a:a::1"},
        {"name": "*.lab.example.com", "address": "10.10.10.2"},
        {"name": "nas.example.com", "address": "10.10.10.9"},
    ]
    site = load(raw)
    assert str(site.networks["home"].gateway_ipv6) == "fd12:3456:789a:a::1"
    text = generate.files(site, "a")["/etc/nginx/conf.d/routemox.conf"]
    ours = ["10.10.10.1", "[fd12:3456:789a::1]", "routemox", "localhost", f"routemox-a.{site.domain}", site.domain]
    ours += [
        "routemox.tail1234.ts.net",
        "router.example.com",
        "six.example.com",
        "lab.example.com",
        "a.lab.example.com",
    ]
    others = [
        "evil.example",
        "nas.example.com",
        "10.10.10.1.evil.example",
        f"{site.domain}.evil.example",
        "ts.net.evil",
    ]
    for host in ours + others:
        there = server_for(text, 80, host)
        assert ("return 421" in there, "proxy_pass" in there) == (host in others, host in ours), host
        assert "proxy_pass" in server_for(text, 443, host), host


def test_the_longest_name_fits_into_the_table_of_nginx(files):
    """Each takes its length and up to 19 bytes more (ngx_hash.h), and must fit into one bucket."""
    size = re.search(r"^server_names_hash_bucket_size (\d+);$", files["/etc/nginx/conf.d/routemox.conf"], re.M)
    assert int(size[1]) >= 253 + 19


def test_without_http_no_name_is_refused(raw):
    text = generate.files(load(raw), "a")["/etc/nginx/conf.d/routemox.conf"]
    assert "return 421" not in text and "server_name " not in text


@pytest.mark.parametrize("http", [False, True])
def test_a_page_named_like_the_local_domain_keeps_its_certificate(raw, http):
    raw |= {"domain": "home.example.org", "dns_provider": {"service": "cloudflare"}}
    certificate = {"certificate": "lets-encrypt", "name": "home.example.org", "terms_accepted": True}
    raw["web_page"] = {"http": {"enabled": http}, "https": certificate}
    text = generate.files(load(raw), "a")["/etc/nginx/conf.d/routemox.conf"]
    for port in (443, 80)[: 1 + http]:
        assert "lets-encrypt.pem" in server_for(text, port, "home.example.org")
        assert "lets-encrypt.pem" not in server_for(text, port, "routemox-a.home.example.org")


def test_signing_in_is_limited_for_each_device(files):
    lines = [line.strip(" ;").split() for line in files["/etc/nginx/conf.d/routemox.conf"].splitlines()]
    zone = next(w for w in lines if w and w[0] == "limit_req_zone")
    assert zone[1] == "$binary_remote_addr"
    start = lines.index(["location", "=", "/api/sign-in", "{"])
    inside = lines[start : lines.index(["}"], start)]
    # each device, and all together, because one device can have any number of addresses
    keys = {
        z.partition("=")[2].split(":")[0]: key for w in lines if w and w[0] == "limit_req_zone" for key, z in [w[1:3]]
    }
    used = {keys[w[1].partition("=")[2]].startswith("$") for w in inside if w[0] == "limit_req"}
    assert used == {True, False}
    # with one of its own, a location would lose those of the server (nginx, "proxy_set_header")
    assert not any(w[0] == "proxy_set_header" for w in inside)


def test_monitoring_systems_reach_only_the_program_without_rights(raw):
    """And nginx passes on nothing but what that program needs."""
    raw["web_page"] = {"http": {"enabled": True}, "https": {"certificate": "lets-encrypt", "name": "r.example.org"}}
    raw["web_page"]["https"]["terms_accepted"] = True
    raw["dns_provider"] = {"service": "cloudflare"}
    text = generate.files(load(raw), "a")["/etc/nginx/conf.d/routemox.conf"]
    for port, host in ((443, "10.10.10.1"), (443, "r.example.org"), (80, "10.10.10.1")):
        locations = r"^  location (~|=) (\S+) \{\n(.*?)^  \}"
        found = {
            (kind, what): inside
            for kind, what, inside in re.findall(locations, server_for(text, port, host), re.S | re.M)
            if "scgi_pass" in inside
        }
        (_, pattern), (kind, exact) = found
        assert (kind, exact) == ("=", "/api/v1/connection")
        for path in (*monitor.WAYS, "/api/v1/", "/api/v1/../state"):
            assert re.search(pattern, path)
        for path in ("/api/state", "/metrics2", "/metrics/", "/api/v1", "/static/api/v1/", "/x/metrics"):
            assert not re.search(pattern, path)
        zones = {re.search(r"limit_req zone=(\w+)", inside)[1] for inside in found.values()}
        assert len(zones) == 2  # many alerts at once take nothing from a monitoring system
        assert all(f"zone={zone}:" in text for zone in zones)
    for inside in found.values():
        said = [line.strip(" ;").split(" ", 1) for line in inside.splitlines()]
        assert dict(said)["scgi_pass"] == f"unix:{ondemand.MONITOR_SOCKET}"
        assert {"scgi_pass_request_headers": "off", "scgi_pass_request_body": "off"}.items() <= dict(said).items()
        assert "proxy_pass" not in inside and "limit_except GET" in inside and "limit_req zone=" in inside
        assert "access_log off;" in inside  # a monitoring system asks all day
        passed = dict(rest.split(" ", 1) for word, rest in said if word == "scgi_param")
        assert passed.pop("CONTENT_LENGTH") == "0" and passed.pop("SCGI") == "1"  # SCGI, section 3
        about = {"PATH": "$uri", "QUERY": "$args", "HTTPS": "$https", "AUTHORIZATION": "$http_authorization"}
        assert passed == about


def test_port_forwards_come_before_mappings_that_devices_ask_for(site):
    """The chain with the lower number is first, and what it translates is not translated again (nft(8), "priority")."""

    def when(text, chain):
        found = re.search(rf"chain {chain} {{\s+type nat hook prerouting priority dstnat(?: \+ (\d+))?;", text)
        return int(found[1] or 0)

    loaded = [text for text in services.mapping(site).values() if "hook prerouting" in text]
    assert loaded
    assert all(when(firewall.table(site, "a"), "prerouting") < when(text, "prerouting") for text in loaded)


def test_a_name_on_the_internet_never_leads_to_the_device_itself_or_to_a_private_network(files):
    text = files[next(p for p, t in files.items() if "private-address:" in t)]
    kept = [ipaddress.ip_network(a) for a in re.findall(r"private-address: (\S+)", text)]
    for bad in ("10.1.2.3", "127.0.0.1", "192.168.1.1", "::", "::1", "::ffff:10.1.2.3", "fd00::1", "fe80::1"):
        address = ipaddress.ip_address(bad)
        assert any(address in n for n in kept if n.version == address.version), bad
    for good in ("1.1.1.1", "2606:4700::1"):
        address = ipaddress.ip_address(good)
        assert not any(address in n for n in kept if n.version == address.version), good


def test_port_mapping_is_the_restricted_form(files):
    conf = [line for line in files["/etc/routemox/miniupnpd.conf"].splitlines() if not line.startswith("#")]
    options = dict(line.split("=", 1) for line in conf if "=" in line)
    assert {k: options[k] for k in ("enable_upnp", "secure_mode", "pcp_allow_thirdparty")} == {
        "enable_upnp": "no",
        "secure_mode": "yes",
        "pcp_allow_thirdparty": "no",
    }
    rules = [line.split() for line in conf if line.split()[0] in ("allow", "deny")]
    assert [r[0] for r in rules] == ["allow", "deny"]
    assert rules[0][2] == "10.10.21.52/32"
    assert rules[1][1:] == ["0-65535", "0.0.0.0/0", "0-65535"]


@pytest.mark.parametrize("given", [[60, 60], [60, 100], [60, 120], [7200, 7200], [120, 7200], [86400, 86400]])
def test_miniupnpd_starts_with_every_permitted_time(raw, given):
    """It wants at least 120 seconds, and a longest time above the shortest."""
    raw["port_mapping"]["lifetime_seconds"] = given
    lines = generate.files(load(raw), "a")["/etc/routemox/miniupnpd.conf"].splitlines()
    shortest, longest = (int(line.split("=")[1]) for line in lines if line.startswith(("min_life", "max_life")))
    assert 120 <= shortest < longest


def announced(text):
    result = {}
    for m in re.finditer(r"^interface (\S+) \{\n(.*?)^\};", text, re.S | re.M):
        prefixes = re.findall(r"prefix (\S+) \{\s+AdvValidLifetime (\d+);\s+AdvPreferredLifetime (\d+);", m[2])
        result[m[1]] = {
            "router": int(re.search(r"AdvDefaultLifetime (\d+);", m[2])[1]),
            "prefixes": {p: (int(v), int(q)) for p, v, q in prefixes},
        }
    return result


def test_without_provider_ipv6_devices_are_not_sent_to_the_ipv6_internet(site):
    for interface in announced(services.radvd(site)).values():
        assert interface["router"] == 0
        assert len(interface["prefixes"]) == 1


def test_a_replaced_block_is_withdrawn_at_once(site):
    old = services.Announced("home", ipaddress.ip_network("2001:db8:1::/64"), current=False)
    new = services.Announced("home", ipaddress.ip_network("2001:db8:2::/64"))
    home = announced(services.radvd(site, (old, new)))["gw0v6"]
    assert home["router"] > 0
    assert home["prefixes"]["2001:db8:1::/64"] == (0, 0)  # RFC 9096, section 3.5
    assert home["prefixes"]["2001:db8:2::/64"] == (5400, 2700)  # the same, section 4
    assert home["router"] == 2700
    assert announced(services.radvd(site, (old, new)))["gw20v6"]["router"] == 0


def test_each_program_has_a_name_of_its_own_in_the_journal(files):
    """systemd takes that of the command, and all of them would be called python3."""
    for path, text in files.items():
        if "python3 -m" in text:
            assert Unit(text)["Service"]["SyslogIdentifier"] == [Path(path).stem], path


def test_programs_that_read_what_others_send_have_no_rights(files):
    for name in ("web", "monitor", "mdns", "logs"):
        service = Unit(files[f"/etc/systemd/system/routemox-{name}.service"])["Service"]
        assert {"DynamicUser=yes", "CapabilityBoundingSet=", "SystemCallFilter=@system-service"} <= {
            f"{key}={value}" for key, values in service.items() for value in values
        }, name
        assert all(len(values) == 1 for key, values in service.items() if key != "Environment"), name


def test_announcements_let_phones_sleep_and_are_still_heard_in_time(site):
    """RFC 7772, section 4: about 7 an hour. Some get lost in Wi-Fi, so several must fit into the router's lifetime."""
    text = services.radvd(site, (services.Announced("home", ipaddress.ip_network("2001:db8:1::/64")),))
    least, most = (int(re.search(rf"{w}RtrAdvInterval (\d+);", text)[1]) for w in ("Min", "Max"))
    assert 3600 / ((least + most) / 2) < 8
    assert 3 <= least <= 0.75 * most  # radvd.conf(5)
    assert announced(text)["gw0v6"]["router"] >= 4 * most


def test_systemd_holds_the_sockets_of_the_page_and_starts_its_programs(files):
    paths = {"web": ondemand.WEB_SOCKET, "control": ondemand.CONTROL_SOCKET, "monitor": ondemand.MONITOR_SOCKET}
    for name, path in {**paths, "connection": ondemand.CONNECTION_SOCKET}.items():
        held, service = (Unit(files[f"/etc/systemd/system/routemox-{name}.{kind}"]) for kind in ("socket", "service"))
        assert held["Socket"]["ListenStream"] == [path]
        assert held["Socket"]["TriggerLimitIntervalSec"] == ["0"]
        assert "Accept" not in held["Socket"]
        assert held["Install"]["WantedBy"] == ["sockets.target"]
        assert "Install" not in service.data
        assert service["Service"]["Restart"] == ["on-failure"]  # "always" would start it again when nobody needs it
        assert service["Unit"]["StartLimitIntervalSec"] == ["0"]
    for name in paths:
        held = Unit(files[f"/etc/systemd/system/routemox-{name}.socket"])["Socket"]
        assert (held["SocketMode"], held["SocketGroup"]) == (["0660"], ["www-data"])
    held = Unit(files["/etc/systemd/system/routemox-connection.socket"])["Socket"]
    assert held["SocketMode"] == ["0660"]
    [group], [makes_it] = held["SocketGroup"], held["ExecStartPre"]
    assert group != "www-data" and f"g {group} -" in makes_it
    users = {name.rpartition("/")[2] for name, text in files.items() if "DynamicUser=yes" in text}
    assert f"{group}.service" not in users  # systemd.exec(5), "DynamicUser="
    assert Unit(files["/etc/systemd/system/routemox-web.service"])["Unit"]["Wants"] == ["routemox-control.service"]
    web = Unit(files["/etc/systemd/system/routemox-web.service"])["Service"]
    assert web["SupplementaryGroups"] == ["www-data"]
    watcher = Unit(files["/etc/systemd/system/routemox-monitor.service"])["Service"]
    for service in (web, watcher):  # they read what comes from the network, so they have no rights
        assert (service["DynamicUser"], service["PrivateNetwork"]) == (["yes"], ["yes"])
        assert (service["CapabilityBoundingSet"], service["RestrictAddressFamilies"]) == ([""], ["AF_UNIX"])
        assert "RuntimeDirectory" not in service  # it would remove the socket when the program ends
    assert watcher["SupplementaryGroups"] == [group]  # nor may this one ask the program that changes settings
    unit = Unit(files["/etc/systemd/system/routemox-monitor.service"])["Unit"]
    assert unit["Wants"] == unit["After"] == ["routemox-connection.socket"]  # which makes that group first
    looks = Unit(files["/etc/systemd/system/routemox-connection.service"])["Service"]
    assert looks["CapabilityBoundingSet"] == looks["AmbientCapabilities"] == ["CAP_NET_ADMIN"]
    assert (looks["DynamicUser"], looks["RestrictAddressFamilies"]) == (["yes"], ["AF_UNIX AF_NETLINK"])
    assert watcher["StateDirectory"] == [services.MONITOR_STATE.removeprefix("var/lib/")]


def test_the_firewall_does_not_depend_on_the_lists_of_attackers(files):
    service = Unit(files["/etc/systemd/system/nftables.service.d/routemox.conf"])["Service"]
    lists, devices = service["ExecStartPost"]
    assert lists.startswith("-") and devices.startswith("-")  # a failure does not count (systemd.service(5))
    assert lists.split()[-1] == f"/{attackers.ELEMENTS}"
    assert devices.split()[-1] in COMMANDS


@pytest.mark.parametrize(("running", "state"), [(True, "stopping"), (False, "stopping"), (True, "running")])
def test_a_shutdown_ends_a_running_update_and_waits_for_it(files, tmp_path, running, state):
    service = Unit(files["/etc/systemd/system/unattended-upgrades.service.d/routemox.conf"])["Service"]
    assert service["ExecStart"] == ["", "/bin/true"]  # Debian's own command is taken away
    assert (service["Type"], service["RemainAfterExit"]) == (["oneshot"], ["yes"])  # or it would stop at once
    script = shlex.split(service["ExecStop"][0])[-1].replace("$$", "$").replace("/run/", f"{tmp_path}/")
    # apt's lock is one of fcntl(2), which has nothing to do with those of flock(2)
    calls = [words.split() for words in re.findall(r"flock ([^;|}]*)", script)]
    assert calls and all("--fcntl" in words and f"{tmp_path}/unattended-upgrades.lock" in words for words in calls)
    (tmp_path / "systemctl").write_text(f"#!/bin/sh\necho {state}\nexit 1\n")
    (tmp_path / "systemctl").chmod(0o755)
    (tmp_path / "calls").touch()
    # stands in for the lock of a running update: only the call that waits gets it
    (tmp_path / "flock").write_text(
        f'#!/bin/sh\necho "$@" >>{tmp_path}/calls\ncase "$*" in *--nonblock*) exit {int(running)};; esac\n'
    )
    (tmp_path / "flock").chmod(0o755)
    update = subprocess.Popen(["sleep", "60"])  # noqa: S607
    try:
        (tmp_path / "unattended-upgrades.pid").write_text(str(update.pid))
        path = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}
        assert subprocess.run(["sh", "-c", script], env=path, check=False).returncode == 0  # noqa: S603, S607
        if running and state == "stopping":
            assert update.wait(5) == -signal.SIGTERM
        else:  # the number may belong to another program by now, or the update restarts this service itself
            assert update.poll() is None
    finally:
        update.kill()
        update.wait()
    waited = [line for line in (tmp_path / "calls").read_text().splitlines() if "--nonblock" not in line]
    assert len(waited) == (running and state == "stopping")


def test_ssh_answers_only_the_partner_link(files, router):
    listen = Unit(files["/etc/systemd/system/ssh.socket.d/routemox.conf"])["Socket"]["ListenStream"]
    # the empty value first clears Debian's "every address"
    assert listen == ["", {"a": "10.255.255.1:22", "b": "10.255.255.2:22"}[router]]


def words(text):
    return dict(line.split(" ", 1) for line in text.splitlines() if line and not line.startswith("#"))


def test_people_sign_in_over_ssh_with_their_keys_only(files, router, site):
    listen = Unit(files["/etc/systemd/system/routemox-ssh.socket"])["Socket"]["ListenStream"]
    own = {"a": "2", "b": "3"}[router]
    # home is the only network that may
    assert set(listen) == {a for n in ("1", own) for a in (f"10.10.10.{n}:22", f"[fd12:3456:789a:a::{n}]:22")}
    said = words(files["/etc/routemox/ssh/config"])
    assert (said["AuthenticationMethods"], said["AllowUsers"]) == ("publickey", "root")
    assert said["AuthorizedKeysFile"] in files
    keys = [k for k in files[said["AuthorizedKeysFile"]].splitlines() if not k.startswith("#")]
    assert tuple(keys) == site.ssh_keys


def test_ssh_answers_at_one_gateway_for_tailscale(raw, router):
    """Whatever networks may use SSH. The firewall keeps it closed for devices."""

    def listen():
        text = generate.files(settings.check(raw), router)["/etc/systemd/system/routemox-ssh.socket"]
        return {a.rpartition(":")[0] for a in Unit(text)["Socket"]["ListenStream"]}

    raw["networks"]["home"]["ssh"], raw["networks"]["devices"]["ssh"] = False, True
    assert "10.10.10.1" not in listen()
    raw["tailscale"] = {"enabled": True}
    assert {"10.10.10.1", "10.10.20.1"} <= listen()
    assert "10.10.30.1" not in listen()


def test_what_starts_a_session_reads_the_right_file_and_cannot_be_blocked_for_long(files):
    said = words(files["/etc/routemox/ssh/config"])
    assert (said["PermitRootLogin"], said["UsePAM"]) == ("prohibit-password", "no")
    assert "StrictModes" not in said
    service = Unit(files["/etc/systemd/system/routemox-ssh@.service"])
    [start] = service["Service"]["ExecStart"]
    assert start.startswith("-/usr/sbin/sshd ")
    assert start.split()[1:] == ["-i", "-f", "/etc/routemox/ssh/config"]
    for key, value in (
        ("StandardInput", "socket"),
        ("KillMode", "process"),
        ("RuntimeDirectory", "sshd"),
        ("RuntimeDirectoryPreserve", "yes"),
    ):
        assert service["Service"][key] == [value]
    assert service["Unit"]["CollectMode"] == ["inactive-or-failed"]
    socket = Unit(files["/etc/systemd/system/routemox-ssh.socket"])
    for key, value in (
        ("Accept", "yes"),
        ("FreeBind", "yes"),
        ("TriggerLimitIntervalSec", "0"),
        ("MaxConnectionsPerSource", "10"),
    ):
        assert socket["Socket"][key] == [value]
    assert socket["Install"]["WantedBy"] == ["sockets.target"]


def test_the_link_between_the_routers_takes_no_key_of_a_person(files):
    link, people = (words(files[f"/etc/{p}"]) for p in ("ssh/sshd_config.d/routemox.conf", "routemox/ssh/config"))
    for key in ("AuthorizedKeysFile", "HostKey"):
        assert link[key] != people[key]
    assert link["PermitRootLogin"] == "forced-commands-only"


# ---- command line


def test_command_line(tmp_path, raw, capsys):
    import yaml

    good, bad = tmp_path / "good.yaml", tmp_path / "bad.yaml"
    good.write_text(yaml.safe_dump(SITE, sort_keys=False))
    raw["networks"]["guest"]["third_octet"] = 999
    bad.write_text(yaml.safe_dump(raw, sort_keys=False))
    assert __main__.main(["check", str(good)]) == 0
    capsys.readouterr()
    assert __main__.main(["settings", str(good)]) == 0  # an older version's, before going back to it
    assert settings.write(json.loads(capsys.readouterr().out)) == settings.write(settings.read(good.read_text()))
    assert __main__.main(["check", str(bad)]) == 1
    out = tmp_path / "out"
    assert __main__.main(["generate", str(bad), "--router", "a", "--out", str(out)]) == 1
    assert not out.exists()
    assert __main__.main(["generate", str(good), "--router", "a", "--out", str(out)]) == 0
    written = {"/" + str(p.relative_to(out)) for p in out.rglob("*") if p.is_file()}
    assert written == set(generate.files(load(SITE), "a"))


def test_one_ipv4_network_needs_no_failover_group(raw, router):
    raw["networks"] = {"home": {"vlan": "untagged", "third_octet": 0, "web_page": True, "email": True}}
    for key in ("reservations", "exceptions", "port_forwards", "port_mapping", "ssh"):
        del raw[key]
    text = generate.files(load(raw), router)["/etc/keepalived/keepalived.conf"]
    assert blocks(text, "vrrp_sync_group") == {}
    (instance,) = blocks(text, "vrrp_instance").values()
    assert "notify" in instance


def test_every_change_of_role_is_reported_once(files):
    text = files["/etc/keepalived/keepalived.conf"]
    assert "notify" in blocks(text, "vrrp_sync_group")["ROUTER"]
    assert not any("notify" in i for i in blocks(text, "vrrp_instance").values())


def time_sources(raw, time):
    """{pool: how many of its servers are used}"""
    text = generate.files(load({**raw, "time": time}), "a")["/etc/chrony/chrony.conf"]
    lines = [line.split() for line in text.splitlines()]
    assert not any(words[:1] in (["server"], ["peer"]) for words in lines)
    return {words[1]: int(words[words.index("maxsources") + 1]) for words in lines if words[:1] == ["pool"]}


def test_the_usual_time_servers_are_three_of_routemoxs_own_pool(raw):
    assert time_sources(raw, {}) == {"routemox.pool.ntp.org": 3}


def test_own_time_servers_replace_the_usual_ones(raw):
    assert time_sources(raw, {"servers": ["ntp.example.com"]}) == {"ntp.example.com": 4}


def test_dhcp_keeps_trying_a_card_that_is_not_up_yet(files):
    cards = json.loads(files["/etc/kea/kea-dhcp4.conf"])["Dhcp4"]["interfaces-config"]
    assert cards["service-sockets-max-retries"] > 0 and not cards.get("service-sockets-require-all")


def test_the_routers_never_update_on_the_same_day(site):
    path = "/etc/systemd/system/apt-daily-upgrade.timer.d/routemox.conf"
    timers = [Unit(generate.files(site, r)[path])["Timer"] for r in ("a", "b")]
    days = [set(t["OnCalendar"][1].split()[0].split(",")) for t in timers]
    assert days[0].isdisjoint(days[1])
    # the first, empty line takes Debian's daily time away, and a missed update is not caught up at the next start
    assert all(t["OnCalendar"][0] == "" and t["Persistent"] == ["no"] for t in timers)


@pytest.mark.parametrize("router", "ab")
def test_the_sync_address_is_there_before_the_link_is(site, router):
    """A new router beside another one starts while its sync link is disconnected, and conntrackd needs the address."""
    text = generate.files(site, router)["/etc/systemd/network/10-sync.network"]
    lines = text.split("[Network]")[1].splitlines()
    assert "ConfigureWithoutCarrier=yes" in lines
    assert f"Address={site.sync_address(router)}/{site.sync.prefixlen}" in lines
    assert not any(line.startswith(("DHCP=yes", "IPv6AcceptRA=yes", "IgnoreCarrierLoss=no")) for line in lines)
