"""Devices that were there before Routemox keep the addresses that they have."""

import io
import json
import re

import pytest
from conftest import load
from test_installer import installed

from routemox import __main__, leases, machine, settings
from routemox.installer import around, plan

PHONE, TV = "00:00:5e:00:53:01", "00:00:5e:00:53:02"


class Kea:
    """What the DHCP server does with leases"""

    def __init__(self, *there, refuses=()):
        self.leases, self.refuses = {lease["ip-address"]: lease for lease in there}, refuses

    def __call__(self, command, **given):
        if command == "lease4-get-all":
            return {"result": 0, "arguments": {"leases": list(self.leases.values())}} if self.leases else {"result": 3}
        assert command == "lease4-update" and given.pop("force-create") is True  # or it only changes what is there
        if given["ip-address"] in self.refuses:
            return {"result": 1}
        self.leases[given["ip-address"]] = given
        return {"result": 0}


def who(kea):
    return {a: lease["hw-address"] for a, lease in kea.leases.items() if lease.get("state", 0) == 0}


def held(kea):
    return {a for a, lease in kea.leases.items() if lease.get("state") == leases.DECLINED}


@pytest.fixture
def home(raw):
    return load(raw).networks["home"]


def test_a_device_gets_a_lease_for_the_address_that_it_has(raw, home):
    kea, found = Kea(), [[PHONE, str(home.pool[0])], [TV, str(home.pool[1])]]
    leases.keep(load(raw), found, kea)
    assert who(kea) == {address: mac for mac, address in found}
    for lease in kea.leases.values():
        assert lease["subnet-id"] == 4095
        assert (
            lease["valid-lft"] >= 86400 > home.lease_minutes * 60
        )  # it still counts on the time of the existing router
    before = dict(kea.leases)
    leases.keep(load(raw), found, kea)  # asked twice, and an older lease of the same device may end soon
    assert kea.leases == before


def test_who_gets_none(raw, home):
    site = load(raw)
    fixed = next(r for r in site.reservations if r.address and r.mac and r.network == "home")
    for mac, address in (
        (PHONE, home.gateway),
        (PHONE, home.router("b")),
        (PHONE, home.pool[1] + 1),
        (PHONE, "192.0.2.5"),
        (PHONE, fixed.address),
        (fixed.mac, home.pool[0]),  # it is to get its reserved one
    ):
        kea = Kea()
        leases.keep(site, [[mac, str(address)]], kea)
        assert kea.leases == {}, address


def test_a_device_whose_name_is_reserved_keeps_its_address(raw, home):
    raw["reservations"].append({"name": "laptop-two", "mac": PHONE, "network": "home"})
    kea = Kea()
    leases.keep(load(raw), [[PHONE, str(home.pool[0])]], kea)
    assert who(kea) == {str(home.pool[0]): PHONE}


def test_what_the_network_says_counts_more_than_an_older_lease(raw, home):
    """Somebody went back to the existing router for a while."""
    address = str(home.pool[0])
    kea = Kea({"ip-address": address, "hw-address": TV})
    leases.keep(load(raw), [[PHONE, address]], kea)
    assert who(kea) == {address: PHONE}


@pytest.mark.parametrize("count", [2, leases.FEW])
def test_addresses_of_which_nobody_knows_the_owner_are_held_and_given_to_nobody(raw, home, count):
    """A media player answers for a computer that sleeps. Kea would give it the address of that computer."""
    addresses = [str(home.pool[0] + n) for n in range(count)]
    kea = Kea()
    leases.keep(load(raw), [[TV, a] for a in addresses], kea)
    assert who(kea) == {} and held(kea) == set(addresses)
    assert TV not in {lease["hw-address"] for lease in kea.leases.values()}
    shown = leases.valid(load(raw), [{**lease, "cltt": 1} for lease in kea.leases.values()], 2)
    assert shown == []  # nobody is here with them


@pytest.mark.parametrize("its", ["outside the range", "reserved"])
def test_a_device_that_has_an_address_elsewhere_does_not_get_that_of_a_sleeping_computer(raw, home, its):
    address, player = str(home.pool[0]), str(home.pool[1] + 1)
    if its == "reserved":
        player = str(home.pool[1])
        raw["reservations"].append({"name": "player", "mac": TV, "address": player})
    kea = Kea()
    leases.keep(load(raw), [[TV, player], [TV, address]], kea)
    assert who(kea) == {} and held(kea) == {address}


def test_a_device_that_answers_for_everybody_does_not_fill_the_range(raw, home):
    kea = Kea()
    found = [[TV, str(home.pool[0] + n)] for n in range(1, 60)]
    leases.keep(load(raw), [*found, [PHONE, str(home.pool[0])]], kea)
    assert who(kea) == {str(home.pool[0]): PHONE} and held(kea) == set()
    assert leases.to_keep(load(raw), found)[2] > 50


def test_it_is_said_if_the_dhcp_server_refuses(raw, home):
    address = str(home.pool[0])
    good, bad = (leases.keep(load(raw), [[PHONE, address]], Kea(refuses=r)) for r in ((), (address,)))
    numbers = [[int(n) for n in re.findall(r"\d+", said)] for said in (good, bad)]
    assert numbers == [[1], [0, 1]]  # how many keep it, and how many were refused


@pytest.mark.parametrize("size, asks", [(24, True), (22, True), (16, False)])
def test_the_whole_network_is_asked_if_that_is_possible(size, asks):
    asked = []

    def ask(wanted, seconds):
        asked.extend(a for some in wanted.values() for a in some)
        return {"192.168.0.77": PHONE} if "192.168.0.77" in asked[-64:] else {}

    way_out = {
        "network": f"192.168.0.0/{size}",
        "card": "vmbr0",
        "gateway": "192.168.0.1",
        "mac": TV,
        "own": ["192.168.0.9"],
    }
    found = around.in_use(way_out, ask)
    assert found == ({"192.168.0.77": PHONE, "192.168.0.9": TV} if asks else {})
    assert bool(asked) is asks
    assert around.in_use(None, ask) == around.in_use({"gateway": "192.168.0.1", "network": None}, ask) == {}


def test_the_routers_learn_it_before_they_are_connected():
    facts = installed()
    [step] = plan.keep_leases(facts, {"192.168.1.77": PHONE})
    assert json.loads(step.stdin) == [[PHONE, "192.168.1.77"]]
    assert step.command[:3] == ("pct", "exec", str(facts["one"]["guests"][0]["id"]))
    assert plan.keep_leases(facts, {}) == []


def test_the_command_that_the_install_script_runs(raw, monkeypatch, tmp_path, capsys):
    site, kea = tmp_path / "site.yaml", Kea()
    site.write_text(settings.write(raw))
    monkeypatch.setattr(__main__, "SITE", site)
    monkeypatch.setattr(__main__.health, "kea", kea)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps([[PHONE, str(load(raw).networks["home"].pool[0])]])))
    assert not __main__.main(["keep-leases"])
    assert capsys.readouterr().out.startswith(machine.NOTE) and len(kea.leases) == 1  # the install script shows it
