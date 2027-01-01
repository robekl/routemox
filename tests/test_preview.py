"""The preview of a change: it says what would happen, and changes nothing."""

import ast
import copy
import inspect
import json

import pytest
from conftest import SITE, load
from test_change import Pair
from test_control import Service, codes
from test_offsite import THEIRS as HOST_KEY

from routemox import apply, change, effects, settings


def changed(edit):
    raw = copy.deepcopy(SITE)
    edit(raw)
    return load(raw)


def noticed(edit, router="a"):
    return [code for code, _ in effects.of(load(SITE), changed(edit), router)]


@pytest.mark.parametrize(
    "edit, wanted",
    [
        (lambda r: None, []),
        (lambda r: r["connections"]["main"].update(mac="02:00:00:00:00:09"), ["internet", "modem"]),
        (lambda r: r["connections"]["main"].update(address="203.0.113.5/29", gateway="203.0.113.1"), ["internet"]),
        (lambda r: r["port_forwards"][0].update(port=8080), []),
        (lambda r: r["reservations"][0].update(note="x"), []),
        (lambda r: r.update(time={"servers": ["ntp.example.com"]}), ["restart-ntp"]),
        (lambda r: r["networks"]["guest"].update(lease_minutes=60), []),
    ],
)
def test_what_people_would_notice(edit, wanted):
    assert noticed(edit) == wanted


def without_ipv6(raw):
    del raw["networks"]["home"]["ipv6_subnet"]
    for forward in raw["port_forwards"]:
        forward["ipv6"] = False


def everything_on(raw):
    raw["ssh"] = {"enabled": True, "keys": [HOST_KEY]}
    raw["web_page"] = {"http": {"enabled": True}, "https": {"enabled": True}}
    raw["tailscale"] = {"enabled": True}
    raw["mdns"] = {"enabled": True, "networks": ["home", "guest"]}
    raw["port_mapping"] = {"enabled": True, "devices": [raw["reservations"][0]["name"]]}
    raw["networks"]["home"].update(ssh=True, web_page=True)
    raw["networks"]["guest"].update(ssh=True, web_page=True, email=True)


@pytest.mark.parametrize(
    "edit, code, about",
    [
        (lambda r: r["ssh"].update(enabled=False), "ssh-off", ""),
        (lambda r: r["web_page"]["http"].update(enabled=False), "http-off", ""),
        (lambda r: r.update(tailscale={}, web_page={**r["web_page"], "https": {"enabled": False}}), "https-off", ""),
        (lambda r: r["tailscale"].update(enabled=False), "tailscale-off", ""),
        (lambda r: r["mdns"].update(enabled=False), "discovery-off", ""),
        (lambda r: r["port_mapping"].update(enabled=False), "mapping-off", ""),
        (lambda r: r["email"].update(enabled=False), "mail-off", ""),
        (lambda r: r["networks"]["guest"].pop("ssh"), "ssh-closed", "guest"),
        (lambda r: r["networks"]["guest"].pop("web_page"), "page-closed", "guest"),
        (lambda r: r["networks"]["guest"].pop("email"), "mail-closed", "guest"),
        (lambda r: r["networks"]["guest"].update(internet=False), "no-internet", "guest"),
        (without_ipv6, "no-ipv6", "home"),
    ],
)
def test_what_is_turned_off_is_said(edit, code, about):
    """No service may have to restart for it, and still somebody is cut off. The other way round, nobody loses
    anything."""
    was, raw = changed(everything_on), copy.deepcopy(SITE)
    everything_on(raw)
    edit(raw)
    now = load(raw)
    assert (code, about) in effects.of(was, now, "a")
    assert code not in dict(effects.of(now, was, "a"))


def test_what_did_not_work_before_is_no_loss():
    def edit(raw, **more):
        everything_on(raw)
        raw["ssh"]["enabled"] = raw["email"]["enabled"] = False
        raw["networks"]["guest"].update(more)

    was, now = changed(edit), changed(lambda raw: edit(raw, ssh=False, email=False))
    assert not {"ssh-closed", "mail-closed"} & set(dict(effects.of(was, now, "a")))


def test_another_name_for_a_network_cuts_nobody_off():
    def edit(raw):
        raw["networks"]["visitors"] = raw["networks"].pop("cameras")

    text = json.dumps(SITE).replace('"cameras"', '"visitors"')
    assert "network-gone" not in dict(effects.of(load(SITE), load(json.loads(text)), "a"))


def test_another_certificate_of_ones_own_is_said():
    site = changed(lambda r: r.update(web_page={"https": {"enabled": True, "certificate": "custom"}}))
    assert effects.of(site, site, "a") == []
    assert ("certificate", "") in effects.of(site, site, "a", change.CUSTOM)


def test_the_preview_knows_the_files_that_would_change(service, monkeypatch):
    seen, a = [], service.pair.a
    monkeypatch.setattr(effects, "of", lambda was, now, router, files: seen.append(set(files)) or [])
    a.changes.propose(a.raw, "kim", files={change.CUSTOM[0]: "bmV3"}, preview=True)
    assert seen == [{change.CUSTOM[0]}]


def test_another_range_or_vlan_names_the_network():
    found = effects.of(load(SITE), changed(lambda r: r["networks"]["guest"].update(third_octet=99, vlan=99)), "a")
    assert {("other-addresses", "guest"), ("other-vlan", "guest")} <= set(found)
    assert "page-moves" not in dict(found)


def test_the_new_address_of_the_page_is_said():
    def bare(octet):
        raw = {k: SITE[k] for k in ("connections", "inside_addresses", "ipv6_local_prefix") if k in SITE}
        return load({**raw, "networks": {"home": {**SITE["networks"]["home"], "third_octet": octet, "can_reach": []}}})

    found = effects.of(bare(10), bare(98), "a")
    assert dict(found)["page-moves"] == "10.10.98.1"
    codes = [code for code, _ in found]
    assert codes.index("page-moves") < codes.index("restart-dns")  # what matters most comes first


def test_a_network_that_goes_is_named():
    def edit(raw):
        del raw["networks"]["cameras"]

    assert ("network-gone", "cameras") in effects.of(load(SITE), changed(edit), "a")


def test_every_step_that_there_can_be_is_known():
    """Read from the code that makes the steps, so a new one cannot be forgotten here."""
    tree = ast.parse(inspect.getsource(apply.steps))
    kinds = ("ACTION", "TEST", "systemctl", "networkctl", "nft", "sysctl", "tc", "ip", "conntrackd", "unbound-control")
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Tuple) and node.elts and isinstance(node.elts[0], ast.Constant):
            if node.elts[0].value in kinds:
                values = {
                    "SERVICE": apply.tailscale.SERVICE,
                    "WAN": apply.WAN,
                    "UNIT": apply.logs.UNIT,
                    "name": "x",
                    "moved": "x",
                }

                def words(part, values=values):
                    if isinstance(part, ast.Constant):
                        return [part.value]
                    if isinstance(part, ast.IfExp):
                        return [part.body.value, part.orelse.value]
                    return [values.get(getattr(part, "attr", getattr(part, "id", None)), "something")]

                options = [()]
                for part in node.elts:
                    options = [(*o, w) for o in options for w in words(part)]
                found |= set(options)
    assert len(found) > 25
    for step in found:
        assert effects.of_step(step) in (None, *effects.ORDER), step


def test_an_unknown_step_is_not_passed_over():
    with pytest.raises(StopIteration):
        effects.of_step(("systemctl", "restart", "something-new"))
    with pytest.raises(StopIteration):
        effects.of_step(("ACTION", "something-new"))


# ---- on the page


@pytest.fixture
def service(tmp_path, raw):
    return Service(Pair(tmp_path, raw))


def everything(folder):
    return {f: f.read_bytes() for f in sorted(folder.rglob("*")) if f.is_file()}


def test_a_preview_changes_nothing_and_says_what_would(service, tmp_path):
    a = service.pair.a
    new = a.raw
    new["networks"]["guest"]["third_octet"] = 99
    new["dns"].setdefault("blocking", {})["enabled"] = False
    version, before = service.ask("state")["ok"]["version"], everything(tmp_path)
    answer = service.ask("change", settings=new, version=version, preview=True)["ok"]
    assert everything(tmp_path) == before
    assert a.applier.used == [] and not a.changes.pending() and not service.control.job
    wheres = {tuple(c["where"]): (c["before"], c["after"]) for c in answer["changes"]}
    assert wheres[("networks", "guest", "third_octet")] == (30, 99)
    assert {"code": "other-addresses", "about": "guest"} in answer["effects"]
    assert answer["refused"] == []


def test_a_preview_says_why_it_is_not_possible(service):
    a = service.pair.a
    a.other.up = False
    service.pair.clock.now += 60
    a.report("status", {"role": "MASTER", "at": service.pair.clock()})
    new = a.raw
    new["port_forwards"] = []
    version = service.ask("state")["ok"]["version"]
    answer = service.ask("change", settings=new, version=version, preview=True)["ok"]
    assert {r["code"] for r in answer["refused"]} == {"silent"}
    new["domain"] = "not a domain"
    assert service.ask("change", settings=new, version=version, preview=True)["problems"]
    assert codes(service.ask("change", "viewer", settings=new, version=version, preview=True)) == {"not-allowed"}


def test_a_change_of_ssh_access_needs_no_password_for_a_preview(service):
    new = service.pair.a.raw
    new["ssh"] = {"enabled": False}
    for n in new["networks"].values():
        n.pop("ssh", None)
    version = service.ask("state")["ok"]["version"]
    given = {"settings": new, "version": version}
    if change.ssh_access(settings.write(new)) != change.ssh_access(service.pair.a.site.read_text()):
        assert codes(service.ask("change", **given)) == {"password-first"}
    assert "changes" in service.ask("change", **given, preview=True)["ok"]


def test_undo_going_back_and_restoring_can_be_looked_at_too(service, tmp_path):
    a = service.pair.a
    first = a.site.read_text()
    new = a.raw
    new["port_forwards"] = []
    a.changes.begin()
    a.changes.propose(new, "kim")
    a.changes.confirm()
    service.pair.beat()
    entries = a.changes.history.entries()
    before = everything(tmp_path)
    for action, given in (
        ("undo", {"number": entries[-1].id}),
        ("back", {"number": entries[0].id}),
        ("restore", {"text": first}),
    ):
        answer = service.ask(action, **given, version=service.ask("state")["ok"]["version"], preview=True)["ok"]
        assert {c["where"][0] for c in answer["changes"]} == {"port_forwards"}, action
    assert everything(tmp_path) == before
