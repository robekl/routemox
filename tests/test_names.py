"""DNS names for DHCP clients: who gets which name, and how they get into a running Unbound and out of it."""

import contextlib
import os
import re
import subprocess
import time

import pytest

from routemox import health, names, settings
from routemox.change import Refused
from routemox.generate import dns
from routemox.handover import Refusal

NOW = 1_800_000_000
DOMAIN = "home.arpa"
SUBNET = {"home": 4095, "devices": 200, "guest": 300}


def lease(name, address, network="home", mac=1, ago=100, state=0, lasts=14400):
    return {
        **{
            "hostname": name,
            "ip-address": address,
            "subnet-id": SUBNET[network],
            "hw-address": f"02:00:00:00:99:{mac:02x}",
        },
        **{"cltt": NOW - ago, "valid-lft": lasts, "state": state},
    }


class Unbound:
    """What the real one does with these commands (tests/real_programs.sh asks that one)."""

    def __init__(self, site, root=None):
        self.root = root
        self.site, self.asked, self.fails, self.questions = site, [], False, 0
        self.reload()

    def reload(self):
        self.data = []
        for line in dns.names(self.site).splitlines():
            if m := re.fullmatch(r'\s*local-data: "(\S+) (?:(\d+) IN )?(A|AAAA) (\S+)"', line):
                self.data.append((m[1], int(m[2] or 3600), m[3], m[4]))
            elif m := re.fullmatch(r'\s*local-data-ptr: "(\S+) (\S+)"', line):
                self.data.append((dns.ipaddress.ip_address(m[1]).reverse_pointer + ".", 3600, "PTR", m[2]))
        self.start = list(self.data)

    def __call__(self, *command, seconds, given):
        program, what = command
        assert program == "unbound-control"
        self.asked.append(what)
        out = ""
        if self.fails:
            return subprocess.CompletedProcess(command, 1, "", "no answer")
        if what == "list_local_data":
            out = f"{DOMAIN}.\t30\tIN\tSOA\tlocalhost. nobody.invalid. 1 3600 1200 604800 30\n"
            out += "".join(f"{o}\t{t}\tIN\t{k}\t{v}\n" for o, t, k, v in self.data)
        elif what == "local_datas_remove":
            for line in given.splitlines():
                if " " in line:  # one record
                    owner, _, _, kind, value = line.split()
                    kept = [r for r in self.data if (r[0], r[2], r[3]) != (owner, kind, value)]
                    assert len(kept) == len(self.data) - 1
                else:
                    kept = [r for r in self.data if r[0] != line]
                self.data = kept
        elif what == "reload_keep_cache":
            self.reload()
        elif what == "status":
            assert health.loading(time.time(), self.root / health.LOADING.lstrip("/"))
        else:
            assert what == "local_datas"
            for line in given.splitlines():
                owner, ttl, _, kind, value = line.split()
                assert (owner, int(ttl), kind, value) not in self.data
                self.data.append((owner, int(ttl), kind, value))
        return subprocess.CompletedProcess(command, 0, out, "")

    def code(self, name):
        self.questions += 1
        return None if self.fails else 0 if f"{name}." in {owner for owner, *_ in self.data} else 3

    def added(self):
        """{name: address}, after checking that each has its way back."""
        new = [r for r in self.data if r not in self.start]
        found = {o.removesuffix(f".{DOMAIN}."): v for o, _, k, v in new if k == "A"}
        back = {o: v for o, _, k, v in new if k == "PTR"}
        assert back == {names.backwards(a): f"{n}.{DOMAIN}." for n, a in found.items()}
        return found


class Place:
    def __init__(self, raw, root):
        self.site, self.now, self.leases, self.root = settings.check(raw), NOW, [], root
        self.unbound = Unbound(self.site, root)
        self.kea_works, self.times = True, 0
        given = {"run": self.unbound, "root": root, "clock": lambda: self.now, "code": self.unbound.code}
        self.names = names.Names(self.site, self.ask, **given)

    def ask(self):
        self.times += 1
        if not self.kea_works:
            raise ConnectionRefusedError
        return self.leases

    def look(self, *leases, later=names.FULL_SECONDS):
        if leases:
            self.leases = list(leases)
        self.now += later
        self.names.look()
        return self.unbound.added()

    def touch(self, name):
        file = self.root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("x")
        os.utime(file, ns=(self.now, self.now + file.stat().st_mtime_ns))


@pytest.fixture
def place(raw, tmp_path):
    return Place(raw, tmp_path)


def holders(raw, *leases):
    site = settings.check(raw)
    return {n: d["address"] for n, d in names.holders(site, list(leases), NOW).items()}


@pytest.mark.parametrize(
    ("said", "name"),
    [
        ("laptop", "laptop"),
        ("LAPTOP", "laptop"),
        ("Kim-s--laptop", "kim-s-laptop"),
        ("my_pc", "my-pc"),
        ("-tv-", "tv"),
        ("7", "7"),
        ("x" * 80, "x" * 63),
        ("x" * 62 + "-y", "x" * 62),
        ("", None),
        ("---", None),
        ("WPAD", None),
        ("isatap", None),
        ("localhost", None),
    ],
)
def test_what_a_device_calls_itself_becomes_a_valid_name_or_none(said, name):
    assert names.label(said) == name


def test_a_record_of_ours_beside_one_from_the_settings_takes_nothing_with_it(place):
    beside = (f"server.{DOMAIN}.", names.TTL, "A", "10.10.10.140")
    place.unbound.data.append(beside)
    place.names.look()
    assert beside not in place.unbound.data
    assert set(place.unbound.start) <= set(place.unbound.data)


def test_of_two_addresses_only_the_old_one_goes(place):
    place.look(lease("tv", "10.10.10.120"))
    place.unbound.data.append((f"tv.{DOMAIN}.", names.TTL, "A", "10.10.10.140"))
    assert place.look() == {"tv": "10.10.10.120"}
    assert len([r for r in place.unbound.data if r[0] == f"tv.{DOMAIN}."]) == 1


@pytest.mark.parametrize("said", ["laptop", "laptop.", "laptop.home.arpa", "laptop.elsewhere.example."])
def test_only_the_first_part_counts(raw, said):
    assert holders(raw, lease(said, "10.10.10.120")) == {"laptop": "10.10.10.120"}


def test_a_guest_cannot_take_a_name_from_home(raw):
    guest = lease("laptop", "10.10.30.120", "guest", mac=1, ago=1)
    home = lease("laptop", "10.10.10.120", mac=2, ago=5000)
    for both in ((guest, home), (home, guest)):
        assert holders(raw, *both) == {"laptop": "10.10.10.120"}
    assert holders(raw, guest) == {"laptop": "10.10.30.120"}


def test_a_guest_with_the_mac_address_of_a_device_at_home_does_not_get_its_name(raw):
    home, guest = lease("laptop", "10.10.10.50"), lease("laptop", "10.10.30.50", "guest", ago=1)
    other = lease("something", "10.10.30.50", "guest", ago=1)
    for both in ((guest, home), (home, guest)):
        assert holders(raw, *both) == {"laptop": "10.10.10.50"}
    assert holders(raw, home, other) == {"laptop": "10.10.10.50", "something": "10.10.30.50"}


def test_in_one_network_the_device_that_asked_last_has_the_name(raw):
    old, new = lease("tv", "10.10.10.120", mac=1, ago=5000), lease("tv", "10.10.10.121", mac=2, ago=10)
    for both in ((old, new), (new, old)):
        assert holders(raw, *both) == {"tv": "10.10.10.121"}


def test_names_from_the_settings_are_never_given_away(raw):
    given = ("nas", "3d-printer.home.arpa", "*.cloud.home.arpa", "*.b.c.home.arpa", "tv.example.com")
    raw["dns"]["names"] = [{"name": n, "address": "10.10.10.9"} for n in given]
    taken = sorted(dns.local_names(settings.check(raw)))
    assert {"routemox", "routemox-a", "server", "nas", "3d-printer", "cloud"} <= set(taken)
    assert "b" not in taken
    leases = [lease(name, f"10.10.10.{120 + i}", mac=i) for i, name in enumerate(taken)]
    assert holders(raw, *leases, lease("tv", "10.10.10.200", mac=99)) == {"tv": "10.10.10.200"}


def test_no_name_without_a_lease_that_counts(raw):
    ended, declined = lease("a", "10.10.10.120", ago=20000), lease("b", "10.10.10.121", mac=2, state=1)
    reserved = {**lease("c", "10.10.10.122"), "hw-address": settings.check(raw).reservations[0].mac}
    assert holders(raw, ended, declined, reserved) == {}


def test_off_or_a_network_left_out(raw):
    leases = lease("tv", "10.10.10.120"), lease("phone", "10.10.30.120", "guest", mac=2)
    raw["dns"]["dhcp_names"] = {"networks_left_out": ["guest"]}
    assert holders(raw, *leases) == {"tv": "10.10.10.120"}
    raw["dns"]["dhcp_names"] = {"enabled": False}
    assert holders(raw, *leases) == {}


# ---- reservations for a name only

PHONE = {"name": "phone", "mac": "02:00:00:00:99:05", "network": "home"}


def test_a_reserved_name_follows_the_lease_whatever_the_device_calls_itself(raw):
    raw["reservations"].append(PHONE)
    assert holders(raw, lease("other", "10.10.10.120", mac=5)) == {"phone": "10.10.10.120"}
    assert holders(raw, lease("phone", "10.10.10.121", mac=6)) == {}, "nobody else gets it, also when it is away"
    both = lease("phone", "10.10.10.121", mac=6, ago=1), lease("", "10.10.10.120", mac=5)
    assert holders(raw, *both) == {"phone": "10.10.10.120"}


def test_a_reserved_name_counts_in_its_network_only(raw):
    raw["reservations"].append(PHONE)
    assert holders(raw, lease("x", "10.10.30.120", "guest", mac=5)) == {}, "a guest may have copied the MAC address"
    both = lease("x", "10.10.30.120", "guest", mac=5, ago=1), lease("x", "10.10.10.120", mac=5, ago=500)
    assert holders(raw, *both) == {"phone": "10.10.10.120"}


@pytest.mark.parametrize("off", [{"enabled": False}, {"networks_left_out": ["home"]}])
def test_a_reserved_name_does_not_depend_on_names_for_everyone(raw, off, tmp_path):
    raw["dns"]["dhcp_names"] = off
    raw["reservations"].append(PHONE)
    leases = lease("x", "10.10.10.120", mac=5), lease("tv", "10.10.10.121", mac=6)
    assert holders(raw, *leases) == {"phone": "10.10.10.120"}
    assert Place(raw, tmp_path).look(*leases) == {"phone": "10.10.10.120"}


def test_a_device_known_by_its_client_id_may_change_its_mac_address(raw):
    raw["reservations"].append({"name": "phone", "client_id": "ff:01:02", "network": "home"})
    for mac in (5, 6):
        asked = {**lease("x", "10.10.10.120", mac=mac), "client-id": "FF:01:02"}
        assert holders(raw, asked) == {"phone": "10.10.10.120"}
    old, new = (
        {**lease("x", f"10.10.10.{n}", mac=n, ago=ago), "client-id": "ff:01:02"} for n, ago in ((7, 500), (8, 1))
    )
    assert holders(raw, old, new) == holders(raw, new, old) == {"phone": "10.10.10.8"}, "the newest lease counts"
    assert holders(raw, {**lease("tv", "10.10.10.120", mac=5), "client-id": "ff:01:03"}) == {"tv": "10.10.10.120"}
    assert holders(raw, lease("tv", "10.10.10.120", mac=5)) == {"tv": "10.10.10.120"}


# ---- into Unbound


def test_names_come_change_and_go(place):
    assert place.look(lease("tv", "10.10.10.120")) == {"tv": "10.10.10.120"}
    assert place.look(lease("tv", "10.10.10.130")) == {"tv": "10.10.10.130"}
    assert place.look(lease("set", "10.10.10.130")) == {"set": "10.10.10.130"}
    assert place.look(lease("set", "10.10.10.130", state=2)) == {}
    assert set(place.unbound.start) <= set(place.unbound.data)


def test_nothing_is_written_when_nothing_changed(place):
    place.look(lease("tv", "10.10.10.120"))
    place.unbound.asked.clear()
    place.look()
    assert place.unbound.asked == ["list_local_data"]


def test_a_name_ends_with_its_lease_even_if_the_dhcp_server_is_silent(place):
    place.look(lease("tv", "10.10.10.120", ago=0, lasts=3600))
    place.kea_works = False
    assert place.look(later=1800) == {"tv": "10.10.10.120"}
    assert place.look(later=1800) == {}


def test_without_any_answer_yet_the_names_from_before_stay(place):
    place.look(lease("tv", "10.10.10.120"))
    place.names = names.Names(place.site, place.ask, run=place.unbound, root=place.root, code=place.unbound.code)
    place.names.clock = lambda: place.now  # the watch service has started again
    place.kea_works = False
    assert place.look(later=1) == {"tv": "10.10.10.120"}
    place.kea_works = True
    assert place.look(lease("pc", "10.10.10.121"), later=1) == {"pc": "10.10.10.121"}  # at once


def test_a_silent_dhcp_server_is_asked_again_soon(place):
    place.look(lease("tv", "10.10.10.120"))
    place.kea_works = False
    place.touch(names.LEASES)
    place.look(later=1)
    place.kea_works = True
    assert place.look(lease("pc", "10.10.10.121"), later=1) == {"pc": "10.10.10.121"}


def test_unbound_gives_back_the_memory_of_many_removed_names(place, monkeypatch):
    monkeypatch.setattr(names, "MOST_REMOVED", 6)
    changing = False

    @contextlib.contextmanager
    def lock():
        if changing:
            raise Refused(Refusal("busy"))
        yield

    place.names.lock = lock
    for i in range(4):
        assert place.look(lease(f"tv{i}", "10.10.10.120")) == {f"tv{i}": "10.10.10.120"}
    changing = True
    assert place.look(lease("tv4", "10.10.10.120")) == {"tv4": "10.10.10.120"}
    assert "reload_keep_cache" not in place.unbound.asked
    changing = False
    assert place.look() == {"tv4": "10.10.10.120"}
    place.look()
    assert place.unbound.asked.count("reload_keep_cache") == 1


def test_an_address_with_a_record_of_its_own_keeps_it(raw, tmp_path):
    raw["dns"]["names"] = [{"name": "nas", "address": "10.10.10.120"}]
    place = Place(raw, tmp_path)
    place.leases = [lease("box", "10.10.10.120")]
    place.names.look()
    back = [(k, v) for o, _, k, v in place.unbound.data if o == names.backwards("10.10.10.120")]
    assert back == [("PTR", f"nas.{DOMAIN}.")]
    assert (f"box.{DOMAIN}.", names.TTL, "A", "10.10.10.120") in place.unbound.data
    place.look(lease("box", "10.10.10.121"))
    assert set(place.unbound.start) <= set(place.unbound.data)


def test_after_an_older_program_or_other_settings_only_our_records_go(place):
    left = (f"old.{DOMAIN}.", names.TTL, "A", "10.10.10.140")
    place.unbound.data.append(left)
    strange = (f"tv.{DOMAIN}.", 3600, "A", "10.10.10.141")  # settings that this program does not know yet
    place.unbound.data.append(strange)
    place.names.leases = place.leases = [lease("tv", "10.10.10.120")]
    place.names.look()
    assert left not in place.unbound.data
    assert [r for r in place.unbound.data if r[0] == f"tv.{DOMAIN}."] == [strange]


def test_a_new_lease_is_noticed_at_once(place):
    place.look(lease("tv", "10.10.10.120"))
    place.times = 0
    place.look(later=1)
    assert place.times == 0
    place.touch(names.LEASES)
    assert set(place.look(lease("tv", "10.10.10.120"), lease("pc", "10.10.10.121", mac=2), later=1)) == {"tv", "pc"}
    place.look(later=1)
    assert place.times == 1


def test_an_unbound_that_forgot_the_names_gets_them_back_at_once(place):
    place.look(later=1)
    place.look(later=1)
    assert place.unbound.questions == 0  # there was nothing to forget
    place.look(lease("tv", "10.10.10.120"))
    place.unbound.reload()
    assert place.look(later=1) == {"tv": "10.10.10.120"}
    place.unbound.asked.clear()
    place.unbound.fails = True  # it is reading a long list: no answer does not mean that it forgot
    place.look(later=1)
    assert place.unbound.asked == []


def test_a_silent_unbound_is_asked_again_soon_and_said_once(place, capsys):
    place.unbound.fails = True
    for _ in range(3):
        place.look(lease("tv", "10.10.10.120"), later=1)
    assert len(place.unbound.asked) == 3
    assert len(capsys.readouterr().out.splitlines()) == 1
    place.unbound.fails = False
    assert place.look(later=1) == {"tv": "10.10.10.120"}


def test_a_clock_that_goes_back_does_not_stop_it(place):
    place.look(lease("tv", "10.10.10.120", lasts=10**8))
    place.look(later=1)
    place.times = 0
    place.look(later=-(10**6))
    assert place.times == 1


def test_no_record_from_the_settings_looks_like_one_of_ours(raw):
    raw["dns"]["names"] = [{"name": "nas", "address": "10.10.10.9"}]
    unbound = Unbound(settings.check(raw))
    assert unbound.data
    assert names.TTL not in {seconds for _, seconds, _, _ in unbound.data} | {dns.NEGATIVE_SECONDS}


def test_the_domain_may_have_capitals(raw, tmp_path):
    raw["domain"] = "Home.Arpa"
    place = Place(raw, tmp_path)
    place.look(lease("tv", "10.10.10.120"))
    place.look(later=names.FULL_SECONDS)
    assert place.unbound.asked.count("local_datas") == 1
