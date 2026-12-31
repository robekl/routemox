"""What is done to a running router when settings change."""

import copy
import time

import pytest
from conftest import load

from routemox import __main__, apply, attackers, generate, health, link, settings, setup


def plan(before, after, active=True):
    was, now = load(before), load(after)
    old, new = generate.files(was, "a"), generate.files(now, "a")
    return [" ".join(c) for c in apply.steps(old, new, was, now, active, "a")]


def in_order(done, *wanted):
    places = [done.index(w) for w in wanted]
    return places == sorted(places)


def test_the_same_settings_touch_no_service(raw):
    assert plan(raw, copy.deepcopy(raw)) == ["ACTION remove-old-files"]


def test_a_reservation_leaves_everything_but_dhcp_and_dns_alone(raw):
    after = copy.deepcopy(raw)
    after["reservations"].append({"name": "tv", "mac": "02:00:00:00:00:60", "address": "10.10.10.60"})
    done = {d for d in plan(raw, after) if not d.startswith("TEST")}
    assert done - {"systemctl start unbound"} == {
        *("ACTION remove-old-files", "ACTION reload-dhcp", "unbound-control reload_keep_cache"),
    }


def test_a_port_forward_only_touches_the_firewall(raw):
    after = copy.deepcopy(raw)
    after["port_forwards"][1]["enabled"] = True
    file = "--file /etc/nftables.conf"
    assert plan(raw, after) == [
        *(f"TEST nft --check {file}", "ACTION note-attackers", f"nft {file}", "ACTION load-attackers"),
        "ACTION load-blocked",
        "ACTION remove-old-files",
    ]


@pytest.mark.parametrize("news", [{"dshield": False}, {"link": "https://list.example/a.txt"}, {"allow": ["1.2.3.4"]}])
def test_a_list_less_or_more_counts_at_once(raw, news):
    """Also if the rules stay as they are"""
    for before, after in ((raw, {**raw, "attackers": news}), ({**raw, "attackers": news}, raw)):
        assert "ACTION load-attackers" in plan(before, after)


def test_a_routers_new_address_is_expected_as_soon_as_the_new_firewall_is_there(raw):
    after = copy.deepcopy(raw)
    after["networks"]["home"]["router_addresses"] = ["10.10.10.4", "10.10.10.5"]
    for before, then in ((raw, after), (after, raw)):
        done = plan(before, then)
        load_it = done.index("nft --file /etc/nftables.conf")
        expects = next(d for d in done if d.startswith("nft flush"))
        assert "10.10.10.3 " in expects and "10.10.10.5 " in expects
        assert load_it < done.index(expects)
        assert load_it < done.index("networkctl reload") < done.index("systemctl reload keepalived")


def test_before_the_other_router_changes_this_one_expects_its_new_address(raw):
    after = copy.deepcopy(raw)
    after["networks"]["home"]["router_addresses"] = ["10.10.10.4", "10.10.10.5"]
    for router, theirs, own in (("a", ("3", "5"), ("2", "4")), ("b", ("2", "4"), ("3", "5"))):
        ran = []
        applier = apply.Applier(router, run=lambda *command, ran=ran: ran.append(command))
        applier.expect(settings.write(raw), settings.write(after))
        [(program, command)] = ran
        assert program == "nft"
        assert all(f"10.10.10.{n} timeout" in command for n in theirs)
        assert not any(f"10.10.10.{n} timeout" in command for n in own)
        applier.expect(settings.write(raw), settings.write(raw))
        assert len(ran) == 1


def test_the_module_for_policy_zones_is_always_there(raw):
    """Unbound stops when a reload takes it away (measured, 1.26.3)."""
    for enabled in (True, False):
        raw["dns"]["blocking"] = {"enabled": enabled}
        assert "respip" in generate.files(load(raw), "a")["/etc/unbound/unbound.conf.d/routemox.conf"]


def test_mdns_starts_stops_and_learns_new_rules(raw):
    on, other = copy.deepcopy(raw), copy.deepcopy(raw)
    on["mdns"] = {"enabled": True, "networks": ["home", "guest"]}
    other["mdns"] = {"enabled": True, "networks": ["home", "devices"]}
    unit = "routemox-mdns.service"
    for before, after, step in (
        (raw, on, f"systemctl enable --now {unit}"),
        (on, raw, f"systemctl disable --now {unit}"),
        (on, other, "systemctl restart routemox-mdns"),
    ):
        assert [d for d in plan(before, after) if "mdns" in d] == [step]
    assert not [d for d in plan(on, copy.deepcopy(on)) if "mdns" in d]


def test_a_blocked_name_does_not_load_the_long_list_again(raw):
    """That holds up some answers for more than a second (measured)."""
    after = copy.deepcopy(raw)
    after["dns"]["blocking"] = {"allow": ["a.example"], "block": ["b.example"]}
    done = [d for d in plan(raw, after) if not d.startswith("TEST")]
    zones = [f"unbound-control auth_zone_reload {name}" for name in ("allow.rpz.", "block.rpz.")]
    assert sorted(done) == sorted(["ACTION remove-old-files", *zones])


def test_turning_the_blacklist_off_frees_its_memory(raw):
    """After a reload, Unbound would keep it (measured, 1.26.3). Turned on, it needs no restart."""
    after = copy.deepcopy(raw)
    after["dns"]["blocking"] = {"enabled": False}
    off, on = ([d for d in plan(*way) if "unbound" in d and "TEST" not in d] for way in ((raw, after), (after, raw)))
    assert off == ["systemctl restart unbound"]
    assert on == ["systemctl start unbound", "unbound-control reload_keep_cache"]  # also if the restart failed before
    for one in (raw, after):
        one["dns"]["blocking"] = {**one["dns"].get("blocking", {}), "block": ["mine.example"]}  # these stay
    assert [d for d in plan(raw, after) if "unbound" in d and "TEST" not in d] == off


def test_a_new_network_is_there_before_keepalived_needs_it(raw):
    after = copy.deepcopy(raw)
    after["networks"]["lab"] = {"vlan": 50, "third_octet": 50}
    done = plan(raw, after)
    wanted = ["networkctl reload", "ACTION wait-for-networks", "systemctl reload keepalived"]
    assert in_order(done, *wanted)
    for program, use in (
        ("keepalived", "systemctl reload keepalived"),
        ("kea-dhcp4", "ACTION restart-dhcp"),
    ):
        test = next(d for d in done if d.startswith(f"TEST {program}"))
        assert in_order(done, "ACTION wait-for-networks", test, use)
    # it cannot listen on a new address without a restart
    assert "systemctl restart unbound" in done
    assert "systemctl restart conntrackd" in done


@pytest.mark.parametrize(("active", "routers", "wanted"), [(True, 2, True), (False, 2, False), (True, 1, False)])
def test_only_the_active_router_of_a_pair_needs_help_to_stay_active(raw, active, routers, wanted):
    """keepalived makes the whole group idle when a network joins it (measured)."""
    raw["routers"] = routers
    after = copy.deepcopy(raw)
    after["networks"]["lab"] = {"vlan": 50, "third_octet": 50}
    done = plan(raw, after, active)
    assert ("ACTION stay-active" in done) == wanted
    if wanted:
        assert in_order(done, "ACTION wait-for-networks", "ACTION stay-active", "systemctl reload keepalived")
    # IPv6 on an existing network is one more address to look after; one network less is none
    assert "ACTION stay-active" not in plan(after, raw, active)


@pytest.mark.parametrize(
    ("change", "wanted"), [({"vrrp_id": 200}, True), ({"lease_minutes": 99, "vrrp_id": 30}, False)]
)
def test_a_new_vrrp_number_needs_the_same_help(raw, change, wanted):
    """keepalived 2.3.3 knows a network by its card and its number (`vrrp_exist`)."""
    assert settings.check(raw).networks["guest"].vrrp_id == 30
    after = copy.deepcopy(raw)
    after["networks"]["guest"] |= change
    after["networks"]["guest"]["third_octet"] += 0 if wanted else 1
    assert ("ACTION stay-active" in plan(raw, after)) == wanted


def test_the_top_priority_lasts_only_for_a_moment(router, raw, monkeypatch):
    root, ran, go = router
    monkeypatch.setattr(apply, "STAY_SECONDS", 0)
    file = root / "etc/keepalived/keepalived.conf"
    seen = []
    monkeypatch.setattr(apply, "role", lambda root: "MASTER")
    raw = copy.deepcopy(raw)
    raw["networks"]["cameras"]["ipv6_subnet"] = 5
    real = apply.write
    monkeypatch.setattr(apply, "write", lambda path, data: (seen.append(data.count(b"priority 255")), real(path, data)))
    go(raw)
    assert seen[0] > 0
    assert seen[1] == 0
    assert file.read_text() == generate.files(load(raw), "a")["/etc/keepalived/keepalived.conf"]


def test_keepalived_lets_go_of_a_network_before_it_is_removed(raw):
    after = copy.deepcopy(raw)
    del after["networks"]["cameras"]
    done = plan(raw, after)
    assert in_order(done, "systemctl reload keepalived", "ACTION remove-old-files", "ip link delete vlan40")


@pytest.mark.parametrize("active", [True, False])
def test_the_idle_router_never_starts_what_only_the_active_one_runs(raw, active):
    after = copy.deepcopy(raw)
    after["port_mapping"]["ports"] = [2000, 3000]
    after["connections"]["main"]["mac"] = "02:00:00:00:00:09"
    after["connections"]["main"]["shaping"]["upload_kbit"] = 5000
    done = plan(raw, after, active)
    for command in ("systemctl restart miniupnpd", "networkctl up wan", "tc -batch /etc/routemox/shaping.tc"):
        assert (command in done) == active


def test_what_is_switched_off_is_stopped(raw):
    after = copy.deepcopy(raw)
    after |= {
        "connections": {"main": {"mac": raw["connections"]["main"]["mac"], "ipv6": {"enabled": False}}},
        "port_mapping": {},
        "email": {},
    }
    del after["ipv6_local_prefix"], after["reservations"][0]["ipv6_suffix"], after["port_forwards"][0]["ipv6"]
    for network in after["networks"].values():
        network.pop("ipv6_subnet", None)
        network.pop("email", None)
    done = plan(raw, after)
    wanted = {"systemctl stop miniupnpd", "systemctl stop radvd", "systemctl disable --now postfix.service"}
    assert wanted | {"ACTION stop-shaping"} <= set(done)
    assert "systemctl enable --now postfix.service" in plan(after, raw)


@pytest.fixture
def router(tmp_path, raw):
    """A router in a folder, set up with the example settings, and a way to change them."""
    site = load(raw)
    setup.write_files(generate.files(site, "a"), tmp_path)
    ran = []

    def go(after, fails=None):
        def run(*command):
            ran.append(command)
            return type(
                "Done", (), {"returncode": int(command[0] == fails), "stdout": addresses(load(after)), "stderr": ""}
            )

        applier = apply.Applier("a", tmp_path, run)
        act = applier.act
        applier.act = lambda action, *rest: None if action == "reload-dhcp" else act(action, *rest)
        return applier.apply(settings.write(raw), settings.write(after))

    return tmp_path, ran, go


def test_a_new_firewall_gets_the_lists_of_attackers_again(router, raw, monkeypatch):
    root, ran, go = router
    after = copy.deepcopy(raw)
    after["port_forwards"][1]["enabled"] = True
    assert go(after) == []
    assert ("nft", "--file", str(root / attackers.ELEMENTS)) in ran
    noted = "add element inet routemox suspects { 02:00:00:00:00:01 }"
    monkeypatch.setattr(attackers, "memory", lambda run: [noted])
    ran.clear()
    assert go({**after, "domain": "x.example", "port_mapping": {"enabled": False}}) == []
    words = [" ".join(map(str, c)) for c in ran]
    assert words.index("nft --file /etc/nftables.conf") < words.index(f"nft {noted}")
    monkeypatch.undo()
    # without them, everything else goes on
    assert go(raw, fails="none") == []
    (root / attackers.ELEMENTS).unlink()
    (root / attackers.ELEMENTS).mkdir()
    assert go(after) == []


def addresses(site):
    """What `ip` shows once every card is ready."""
    v4 = [f"{n.router('a')}/{n.subnet.prefixlen}" for n in site.networks.values()]
    v6 = [f"{n.router_ipv6('a')}/64" for n in site.ipv6_networks]
    return " ".join([*v4, *v6, "fe80::52:4dff:fe58:1/64"])


def test_a_network_counts_only_once_its_ipv6_address_can_be_used(site):
    """Otherwise keepalived gives up every gateway address (measured)."""
    ready = addresses(site)
    network = site.networks["devices"]
    shown = {
        ready: True,
        "": False,
        f"{ready} tentative": False,
        ready.replace("fe80::", "2001:db8::"): False,
        ready.replace(str(network.router("a")), "10.0.0.1"): False,
    }
    for text, usable in shown.items():
        run = lambda *command, text=text: type("Done", (), {"returncode": 0, "stdout": text, "stderr": ""})  # noqa: E731
        assert apply.Applier("a", run=run).has_addresses(network) == usable


def test_only_changed_files_are_written(router, raw):
    """`networkctl reload` sets up every card whose file has a new date."""
    root, _, go = router
    before = {p: p.stat().st_mtime_ns for p in root.rglob("*") if p.is_file()}
    raw = copy.deepcopy(raw)
    raw["port_forwards"][1]["enabled"] = True
    assert go(raw) == []
    changed = {str(p.relative_to(root)) for p, t in before.items() if not p.exists() or p.stat().st_mtime_ns != t}
    assert changed == {"etc/routemox/firewall.nft", "var/lib/routemox/files.json"}


def test_a_file_a_program_refuses_stops_everything_before_any_reload(router, raw):
    _, ran, go = router
    raw = copy.deepcopy(raw)
    raw["port_forwards"][1]["enabled"] = True
    assert go(raw, fails="nft") == ["nft"]
    assert [c[1] for c in ran] == ["--check"]


def test_a_removed_network_leaves_no_files(router, raw):
    root, _, go = router
    raw = copy.deepcopy(raw)
    del raw["networks"]["cameras"]
    assert go(raw) == []
    assert not list(root.rglob("*vlan40*"))
    assert list(root.rglob("*vlan20*"))


def test_settle_waits_and_then_says_what_is_wrong(site):
    answers = iter([False, False, *[True] * 99])
    assert apply.settle(site, (), {"dns": lambda: next(answers)}, seconds=5, steady=0.3) == []
    assert apply.settle(site, (), {"dns": lambda: False, "dhcp": lambda: True}, seconds=0.3) == ["dns"]


def test_something_that_works_only_for_a_moment_does_not_count(site):
    answers = iter([True, True, *[False] * 99])
    assert apply.settle(site, (), {"failover": lambda: next(answers)}, seconds=0.6, steady=0.5) == ["failover"]


# ---- the link


def test_the_shared_key_can_only_run_one_command(tmp_path):
    folder = tmp_path / link.FOLDER
    folder.mkdir(parents=True)
    (folder / "key").write_text("private")
    (folder / "key").chmod(0o644)
    (folder / "key.pub").write_text("ssh-ed25519 AAAA someone@somewhere\n")
    link.set_up(tmp_path)
    assert (folder / "authorized_keys").read_text().startswith(f'restrict,command="{link.ANSWER}" ')
    assert link.ANSWER.split()[1:] == ["answer"]  # and nothing else can be asked with this key
    assert "answer" in __main__.COMMANDS
    assert (folder / "known_hosts").read_text().split() == ["*", "ssh-ed25519", "AAAA"]
    assert (folder / "key").stat().st_mode & 0o077 == 0


def test_an_unknown_router_is_never_trusted():
    options = link.command("10.255.255.2", "history")
    assert "StrictHostKeyChecking=yes" in options
    assert options[-2:] == ("root@10.255.255.2", "history")


def test_the_settings_file_comes_last(router, raw):
    """If the power fails before every step is done, the old text is still there, and all of it is done again."""
    root, _, go = router
    file = root / setup.SITE
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text("old")
    raw = copy.deepcopy(raw)
    raw["port_forwards"][1]["enabled"] = True
    go(raw, fails="nft")
    assert file.read_text() == "old"
    other = copy.deepcopy(raw) | {"time": {"servers": ["ntp.example.com"]}}
    assert go(other, fails="systemctl")
    assert file.read_text() == "old"
    go(raw)
    assert file.read_text() == settings.write(raw)


@pytest.mark.parametrize(
    ("refuses", "left_alone"),
    [
        ("unbound-checkconf", "unbound"),
        ("nginx", "nginx"),
        ("keepalived", "keepalived"),
        ("kea-dhcp4", "kea-dhcp4-server"),
    ],
)
def test_going_back_does_every_other_step_when_a_program_refuses_its_file(
    router, raw, monkeypatch, refuses, left_alone
):
    """It still runs with the old settings. Loading a file it refuses would stop it (happened in the lab)."""
    root, ran, _ = router
    (root / "etc/routemox").mkdir(exist_ok=True)
    after = copy.deepcopy(raw)
    after["port_forwards"][1]["enabled"] = True

    def run(*command):
        ran.append(command)
        code = int(command[0] == refuses)
        return type("Done", (), {"returncode": code, "stdout": addresses(load(after)), "stderr": ""})

    reloaded = ("systemctl", "reload", "kea-dhcp4-server")  # it is asked directly
    monkeypatch.setattr(apply.health, "kea", lambda command: ran.append(reloaded) or {"result": 0})
    applier = apply.Applier("a", root, run)
    # settings that are not understood any more: every step is needed
    assert refuses in applier.apply("what: is this", settings.write(after), carry_on=True)
    assert (root / setup.SITE).read_text() == settings.write(after)
    used = {c[-1] for c in ran if c[:2] in (("systemctl", "reload"), ("systemctl", "restart"))}
    assert left_alone not in used
    assert {"nginx", "keepalived", "kea-dhcp4-server", "unbound", "chrony"} - used == {left_alone}
    assert ("nft", "--file", "/etc/nftables.conf") in ran


def test_every_test_says_what_it_protects(raw):
    after = copy.deepcopy(raw)
    after["networks"]["lab"] = {"vlan": 50, "third_octet": 50}
    after["web_page"] = {"http": {"enabled": True}}
    tested = {d.split()[1] for d in plan(raw, after) if d.startswith("TEST")}
    assert tested == set(apply.TESTED)


def test_a_certificate_nginx_refuses_counts_as_failed(router, raw):
    root, ran, _ = router

    def run(*command):
        ran.append(command)
        return type("Done", (), {"returncode": int(command == ("nginx", "-t")), "stdout": "", "stderr": ""})

    text = settings.write(raw)
    assert apply.Applier("a", root, run).apply(text, text, ("tls/custom.crt",)) == ["nginx"]
    assert ("systemctl", "reload", "nginx") not in ran


def test_a_command_that_hangs_counts_as_failed():
    from routemox import machine

    assert machine.run("sleep", "5", seconds=0.1).returncode != 0


@pytest.mark.parametrize(
    ("hold", "runs", "restarted"),
    [("-26", False, False), ("-26", True, True), ("-1", True, True), ("-1", False, True), ("0", False, True)],
)
@pytest.mark.parametrize("new_network", [True, False])
def test_a_dhcp_server_that_is_stopped_on_purpose_stays_stopped(
    router, raw, monkeypatch, new_network, hold, runs, restarted
):
    """After giving up because both routers were active. The other one's would stop answering otherwise."""
    root, _, _ = router
    (root / "run").mkdir(exist_ok=True)
    after = copy.deepcopy(raw)
    if new_network:
        after["networks"]["lab"] = {"vlan": 50, "third_octet": 50}
    else:
        after["reservations"].append({"name": "tv", "mac": "02:00:00:00:00:60", "address": "10.10.10.60"})
    ran = []

    def run(*command):
        ran.append(command)
        code = int("is-active" in command and not runs)
        return type("Done", (), {"returncode": code, "stdout": addresses(load(after)), "stderr": ""})

    reloads = []
    monkeypatch.setattr(apply.health, "kea", lambda command: reloads.append(command) or {"result": 0})
    applier = apply.Applier("a", root, run)
    (root / "run/routemox-hold").write_text(f"{hold}\n")
    assert applier.apply(settings.write(raw), settings.write(after)) == []
    restarts = [c for c in ran if c[:2] == ("systemctl", "restart") and "kea" in c[2]]
    assert bool(restarts or reloads) == restarted
    assert any(c[:2] == ("kea-dhcp4", "-T") for c in ran)


def test_the_health_check_knows_when_the_dns_server_loads(tmp_path, raw):
    """With the blacklist, some questions then wait for more than a second."""
    after, seen, ran = copy.deepcopy(raw), {}, []
    after["reservations"].append({"name": "tv", "mac": "02:00:00:00:00:60", "address": "10.10.10.60"})

    def run(*command, **_):
        ran.append(" ".join(command))
        seen[ran[-1]] = health.loading(time.time(), tmp_path / health.LOADING.lstrip("/"))
        return type("Done", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    applier = apply.Applier("a", tmp_path, run)
    applier.act = lambda *_: None
    (tmp_path / setup.SITE).parent.mkdir(parents=True)
    assert applier.apply(settings.write(raw), settings.write(after)) == []
    assert seen == {
        "unbound-checkconf": False,
        "kea-dhcp4 -T /etc/kea/kea-dhcp4.conf": False,
        "systemctl start unbound": True,
        RELOAD: True,
        STATUS: True,
    }
    assert ran[ran.index(RELOAD) + 1] == STATUS  # it waits until everything is read
    assert not health.loading(time.time(), tmp_path / health.LOADING.lstrip("/"))


RELOAD, STATUS = "unbound-control reload_keep_cache", "unbound-control status"


def test_ssh_is_turned_on_and_off_and_open_sessions_go_on(raw):
    off, more, key = (copy.deepcopy(raw) for _ in range(3))
    off["ssh"]["enabled"] = False
    more["networks"]["guest"]["ssh"] = True
    key["ssh"]["keys"] = [key["ssh"]["keys"][0].replace("laptop", "x")]
    assert "systemctl enable --now routemox-ssh.socket" in plan(off, raw)
    assert "systemctl disable --now routemox-ssh.socket" in plan(raw, off)
    assert "systemctl restart routemox-ssh.socket" in plan(raw, more)  # it listens on the new network too
    for before, after in ((raw, key), (raw, more), (raw, off), (off, raw)):
        assert not any("routemox-ssh@" in c or "ssh.socket" in c.split() for c in plan(before, after))
    assert not any("ssh" in c for c in plan(raw, key))  # each connection reads the keys anew


def test_tailscale_is_set_up_again_only_when_something_about_it_changes(raw):
    on, name, moved = (copy.deepcopy(raw) for _ in range(3))
    for settings_ in (on, name, moved):
        settings_["tailscale"] = {"enabled": True}
    name["tailscale"]["name"] = "house"
    moved["networks"]["home"]["third_octet"] = 11
    moved["reservations"], moved["exceptions"], moved["port_forwards"] = [], [], []
    moved["port_mapping"] = {"enabled": False}
    moved["dns"]["names"] = []
    base = copy.deepcopy(moved)
    base["networks"]["home"]["third_octet"] = 10
    service = "routemox-tailscale.service"
    assert f"systemctl enable --now {service}" in plan(raw, on)
    off = plan(on, raw)
    assert off.index("ACTION remove-old-files") < off.index("ACTION stop-tailscale")
    assert not any(service in command for command in off)  # one that hangs would make the change fail
    again = f"systemctl restart --no-block {service}"  # it may take long, and the change must not wait for it
    assert again in plan(on, name) and again in plan(base, moved)
    other = copy.deepcopy(on)
    other["domain"] = "lan.example"
    for before, after in ((on, other), (raw, on), (on, raw)):
        assert again not in plan(before, after)
