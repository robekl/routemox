"""The certificate from Let's Encrypt: when it is asked for, how the name is proved, and how it gets to both routers.

`uacme` is a pretend one here, which behaves as its manual says. The certificates are real ones, made with openssl.
"""

import base64
import copy
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import SITE, load, problems
from nft import Packet, run
from test_change import Pair
from test_control import PASSWORD, Service, codes
from test_public_name import NAME, TOKEN, Net

from routemox import __main__, acme, change, event_text, generate, live, lookup, providers, public_name, setup, timeline
from routemox.generate import dns, firewall

PAGE = "router.example.com"


VPN = {
    "enabled": True,
    "third_octet": 77,
    "devices": [{"name": "phone", "public_key": base64.b64encode(b"\1" * 32).decode(), "host": 2}],
}


def with_certificate(service="cloudflare", **more):
    raw = copy.deepcopy(SITE)
    raw["dns_provider"] = {"service": service}
    raw["web_page"] = {
        "https": {"enabled": True, "certificate": "lets-encrypt", "name": PAGE, "terms_accepted": True, **more}
    }
    return raw


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    """made(name, days, issuer): a certificate and its key as text. Without an issuer, it is signed by itself."""
    folder, known = tmp_path_factory.mktemp("made"), {}

    def openssl(*words):
        subprocess.run(("openssl", *words), check=True, capture_output=True, cwd=folder)  # noqa: S603, S607 - our own

    ec = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes")
    openssl("req", "-x509", *ec, "-days", "400", "-subj", "/CN=test CA", "-keyout", "ca.key", "-out", "ca.crt")

    def make(name, days=90, signed=True, again=0):
        if (name, days, signed, again) not in known:
            (folder / "ext").write_text(f"subjectAltName=DNS:{name}\n")
            if signed:
                openssl("req", "-new", *ec, "-subj", f"/CN={name}", "-keyout", "key", "-out", "csr")
                by = ("-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial")
                openssl("x509", "-req", "-in", "csr", *by, "-days", str(days), "-extfile", "ext", "-out", "crt")
            else:
                more = ("-addext", f"subjectAltName=DNS:{name}", "-keyout", "key", "-out", "crt")
                openssl("req", "-x509", *ec, "-days", str(days), "-subj", f"/CN={name}", *more)
            known[name, days, signed, again] = tuple((folder / f).read_text() for f in ("crt", "key"))
        return known[name, days, signed, again]

    return make


class Uacme:
    """And systemctl. what: a certificate and key to give, or a number to return."""

    def __init__(self, what):
        self.what, self.asked, self.saw, self.proof, self.says = what, [], {}, None, "why"
        self.reloads = 0

    def __call__(self, command, *words, **_):
        if command == "systemctl":
            self.reloads += words == ("reload", "nginx")
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if command == "nft":
            return SimpleNamespace(returncode=1, stdout="", stderr="")
        assert command == "uacme"
        folder, test = Path(words[words.index("-c") + 1]), "-s" in words
        self.asked.append((words[-1] if "new" in words else "issue", test, words))
        assert "new" not in words or "-y" in words  # or it waits for a key press: are the terms accepted?
        code = 0
        if "new" in words:
            (folder / "private").mkdir(parents=True)
            (folder / "private/key.pem").write_text("test account" if test else "account")
        else:
            name = words[-1]
            self.saw = {str(p.relative_to(folder)): p.read_text() for p in folder.rglob("*.pem")}
            # as uacme does it: neither "done" nor "failed" follows if "begin" was refused
            if self.proof and self.proof("begin"):
                self.proof("done")
            elif self.proof:
                return SimpleNamespace(returncode=2, stdout="", stderr="declined")
            if isinstance(self.what, int):
                code = self.what
            else:
                (folder / "private" / name).mkdir(parents=True, exist_ok=True)
                (folder / name).mkdir(exist_ok=True)
                (folder / name / "cert.pem").write_text(self.what[0])
                (folder / "private" / name / "key.pem").write_text(self.what[1])
        return SimpleNamespace(returncode=code, stdout="", stderr=self.says)


@pytest.fixture
def pair(tmp_path, made):
    pair = Pair(tmp_path, copy.deepcopy(SITE))
    pair.clock.now = time.time() + 60  # certificates that a test makes later are valid already
    built_in = made("routemox.home.arpa", 800, signed=False)
    pair.uacme = Uacme(made(PAGE))
    for r in (pair.a, pair.b):
        for end, content in zip(("crt", "key"), built_in, strict=True):
            (r.root / f"etc/routemox/tls/built-in.{end}").parent.mkdir(parents=True, exist_ok=True)
            (r.root / f"etc/routemox/tls/built-in.{end}").write_text(content)
        r.changes.run = pair.uacme
        r.changes.running.mkdir(parents=True, exist_ok=True)
        r.pem = r.root / "etc/routemox" / acme.PEM
    pair.net = Net()
    raw = with_certificate()
    secret = public_name.pack(load(raw).dns_provider, TOKEN).encode()
    pair.beat()
    pair.a.changes.propose(raw, "kim", files={public_name.SECRET: base64.b64encode(secret).decode()})
    pair.a.changes.confirm()
    pair.beat()

    def sleep(seconds):
        pair.clock.now += seconds

    pair.acme = acme.Acme(pair.a.changes, fetch=pair.net, sleep=sleep)
    pair.site = pair.a.changes.site()
    return pair


# ---- the settings, and what is made from them


@pytest.mark.parametrize(
    "raw, where, code",
    [
        (with_certificate(name=None), "web_page.https.name", "missing"),
        (with_certificate(name="router"), "web_page.https.name", "bad-hostname"),
        (with_certificate(name="*.example.com"), "web_page.https.name", "bad-hostname"),
        (with_certificate(name="a.example.com; }"), "web_page.https.name", "bad-hostname"),
        (with_certificate(terms_accepted=False), "web_page.https.terms_accepted", "accept-first"),
        (with_certificate("duckdns"), "dns_provider.service", "no-texts"),
        (with_certificate() | {"dns_provider": {}}, "dns_provider.service", "no-texts"),
        (
            with_certificate() | {"dns": {"names": [{"name": PAGE, "address": "10.10.10.9"}]}},
            "web_page.https.name",
            "repeated",
        ),
        *(
            (
                with_certificate(name=f"{n}.example.com") | {"domain": "example.com", **more},
                "web_page.https.name",
                "repeated",
            )
            for n, more in (
                ("nas", {"dns": {"names": [{"name": "nas", "address": "10.10.10.9"}]}}),
                ("server", {}),  # it is reserved
                ("routemox", {}),
                ("phone", {"wireguard": VPN}),
                ("server", {"domain": "Example.com"}),
            )
        ),
        (with_certificate() | {"public_name": {"name": PAGE}}, "web_page.https.name", "same-as-public"),
    ],
)
def test_what_is_refused(raw, where, code):
    https = raw["web_page"]["https"]
    raw["web_page"]["https"] = {k: v for k, v in https.items() if v is not None}
    assert (where, code) in problems(raw)


def test_only_its_name_gets_it_and_everything_else_the_built_in_one():
    """A browser may trust the built-in one already, and at an address no other could be right."""
    text = generate.files(load(with_certificate()), "a")["/etc/nginx/conf.d/routemox.conf"]
    first, second = text.split("server {")[1:]
    assert "443 ssl default_server;" in first and "default_server" not in second
    assert PAGE not in first and "tls/built-in.crt;" in first and "lets-encrypt" not in first
    assert f"server_name {PAGE};" in second and second.count("tls/lets-encrypt.pem;") == 2
    assert "location = /api/sign-in {" in second and "limit_req zone=sign_in " in second
    assert "lets-encrypt" not in generate.files(load(SITE), "a")["/etc/nginx/conf.d/routemox.conf"]


def test_its_name_leads_to_the_router_from_every_network_that_may_open_the_page():
    raw = with_certificate()
    raw["networks"]["guest"]["web_page"] = True
    raw["wireguard"] = {"enabled": True, "third_octet": 77, "web_page": True}
    site = load(raw)
    address = str(site.way_in.gateway)
    assert dns.own_domains(site)[PAGE] == (False, [site.way_in.gateway])
    text = firewall.table(site, "a")

    def passes(card, source, port):
        packet = Packet(iif=card, src=source, dst=address, dport=port, mac="", locals=(address,))
        return run(text, "input", packet) == "accept"

    assert passes("vlan300", "10.10.30.9", 443) and passes("vpn", "10.10.77.2", 443)
    raw["networks"]["guest"]["ssh"] = True  # SSH only at the address of its own network
    text = firewall.table(load(raw), "a")
    assert not passes("vlan300", "10.10.30.9", 22)
    assert not passes("vlan40", "10.10.40.9", 443)  # that network may not open the page


# ---- getting one


def test_first_with_the_test_server_and_then_for_both_routers(pair, made):
    seed = pair.a.pem.read_text()
    assert seed == "".join((pair.a.root / f"etc/routemox/tls/built-in.{e}").read_text() for e in ("crt", "key"))
    assert acme.about(pair.a.changes.folder, PAGE) is None
    assert not pair.acme.renew().get("problem")
    assert [(what, test) for what, test, _ in pair.uacme.asked] == [
        ("new", True),
        ("issue", True),
        ("new", False),
        ("issue", False),
    ]
    for r in (pair.a, pair.b):
        assert acme.parts(r.pem.read_text()) == made(PAGE)
        assert (r.root / "etc/routemox" / acme.ACCOUNT).read_text() == "account"
        assert acme.about(r.changes.folder, PAGE)["names"] == [PAGE]
    assert pair.uacme.reloads >= 2
    pair.b.changes.catch_up()  # the first entry of the history
    assert pair.a.changes.digest() == pair.b.changes.digest()
    assert not list(pair.a.changes.running.glob("acme-*"))  # nothing stays in memory
    # the second time, neither the test nor a new account
    pair.uacme.asked.clear()
    pair.uacme.what = 1
    assert not pair.acme.renew().get("problem")
    assert [(what, test) for what, test, _ in pair.uacme.asked] == [("issue", False)]
    assert pair.uacme.saw == {
        "private/key.pem": "account",
        f"{PAGE}/cert.pem": made(PAGE)[0],
        f"private/{PAGE}/key.pem": made(PAGE)[1],
    }


def test_the_built_in_one_is_never_taken_for_it(pair, made):
    """It can have the same name: routemox.example.com, if example.com is the domain at home."""
    pair.a.pem.write_text("".join(made(PAGE, 800, signed=False)))
    assert acme.about(pair.a.changes.folder, PAGE) is None


def test_the_other_router_goes_on_after_a_failover(pair):
    pair.acme.renew()
    pair.active(pair.b)
    pair.uacme.asked.clear()
    pair.uacme.what = 1
    assert not acme.Acme(pair.b.changes, fetch=pair.net).renew().get("problem")
    assert pair.uacme.saw["private/key.pem"] == "account"
    assert [(what, test) for what, test, _ in pair.uacme.asked] == [("issue", False)]  # no new account and no test


@pytest.mark.parametrize("days, third", [(90, 30), (45, 15), (6, 2)])
def test_a_third_of_its_life_before_the_end(pair, made, days, third):
    """The lives get shorter, so a fixed number of days would be wrong."""
    pair.uacme.what = made(PAGE, days)
    pair.acme.renew()
    pair.uacme.what = 1
    pair.acme.renew()
    words = pair.uacme.asked[-1][2]
    assert words[words.index("-d") + 1] == str(third)


def test_a_failed_test_never_reaches_the_real_server(pair):
    pair.uacme.what = 2
    assert pair.acme.renew()["problem"] == "not-issued"
    assert {test for _, test, _ in pair.uacme.asked} == {True}
    assert acme.about(pair.a.changes.folder, PAGE) is None


@pytest.mark.parametrize("case", ["another name", "ended", "another key"])
def test_what_cannot_be_used_is_not_used(pair, made, case):
    before = pair.a.pem.read_text()
    good = made(PAGE)
    pair.uacme.what = {
        "another name": made("else.example.com"),
        "ended": made(PAGE, 1),
        "another key": (good[0], made(PAGE, again=1)[1]),
    }[case]
    if case == "ended":
        pair.clock.now += 3 * 86400
        pair.beat()
    assert pair.acme.renew()["problem"] == "not-usable"
    assert pair.a.pem.read_text() == pair.b.pem.read_text() == before


def test_one_that_was_issued_is_not_lost(pair, made, monkeypatch):
    """Each one counts for the limit of the week."""
    with monkeypatch.context() as busy, pair.a.changes.lock():
        busy.setattr(change, "LOCK_SECONDS", 0.05)
        (pair.a.root / "etc/routemox" / acme.ACCOUNT).parent.mkdir(parents=True, exist_ok=True)
        (pair.a.root / "etc/routemox" / acme.ACCOUNT).write_text("account")
        state = pair.acme.renew()
    assert state["problem"] == "not-saved"
    assert not acme.due(state, pair.clock() + 59) and acme.due(state, pair.clock() + 60)
    pair.uacme.asked.clear()
    assert not pair.acme.renew().get("problem")
    assert pair.uacme.asked == [] and acme.parts(pair.b.pem.read_text()) == made(PAGE)
    assert not (pair.a.changes.kept / acme.NEW).exists()


def test_a_busy_router_asks_again_soon(pair, monkeypatch):
    """Nothing was asked for yet, and the page must not say that there is a certificate."""
    with monkeypatch.context() as busy, pair.a.changes.lock():
        busy.setattr(change, "LOCK_SECONDS", 0.05)
        state = pair.acme.renew()
    assert state["problem"] == "busy" and acme.due(state, pair.clock() + 60)
    assert ("issue", False) not in [(what, test) for what, test, _ in pair.uacme.asked]


def test_a_clock_that_is_behind_costs_no_certificate(pair):
    pair.clock.now -= 2 * 86400
    pair.beat()
    assert pair.acme.renew()["problem"] == "wrong-clock"
    assert {test for _, test, _ in pair.uacme.asked} == {True}
    # and if it goes wrong only with the real one, that one is kept
    write = pair.acme.changes.kept / acme.NEW
    write.write_text("".join(pair.uacme.what))
    pair.uacme.asked.clear()
    assert pair.acme.renew()["problem"] == "wrong-clock"
    assert write.exists() and pair.uacme.asked == []
    pair.clock.now += 2 * 86400
    assert not pair.acme.renew().get("problem") and pair.uacme.asked == []


@pytest.mark.parametrize(
    "says",
    [
        "uacme: no account associated with /run/x/private/key.pem found at x. Consider trying 'new'",
        "uacme: invalid account status (deactivated)",
    ],
)
def test_an_account_that_is_gone_is_made_anew(pair, says):
    """In the words of uacme 1.8.1, which has no code of its own for this."""
    pair.acme.renew()
    pair.uacme.what, pair.uacme.says = 2, says
    pair.acme.renew()
    pair.uacme.asked.clear()
    pair.uacme.what = 1
    pair.acme.renew()
    assert [(what, test) for what, test, _ in pair.uacme.asked] == [("new", False), ("issue", False)]


def test_a_router_that_lost_it_does_not_take_it_from_the_other_one(pair, made):
    pair.acme.renew()
    pair.b.pem.unlink()
    setup.certificate(pair.site, pair.b.root, None)
    assert acme.about(pair.b.changes.folder, PAGE) is None
    pair.active(pair.b)
    for r in (pair.b, pair.a, pair.b):
        r.changes.catch_up()
    assert acme.parts(pair.a.pem.read_text()) == acme.parts(pair.b.pem.read_text()) == made(PAGE)


def test_what_a_cut_off_attempt_left_in_memory_goes(pair):
    old = pair.a.changes.running / "acme-old"
    old.mkdir()
    (old / "key").write_text("x")
    pair.acme.renew()
    assert not old.exists()


def test_a_good_certificate_stays_when_the_router_is_set_up_again(pair):
    pair.acme.renew()
    before = pair.a.pem.read_text()
    acme.seed(pair.a.root, None)
    assert pair.a.pem.read_text() == before


def test_not_everybody_renews_at_the_same_time(pair):
    pair.uacme.what = pair.uacme.what
    times = {pair.acme.renew()["next"] - pair.clock() for _ in range(5)}
    assert len(times) == 5 and all(acme.DAY / 2 <= t <= acme.DAY for t in times)


def test_without_room_on_the_disk_nothing_is_asked_for(pair, monkeypatch):
    """It would count for the limit of the week all the same."""
    monkeypatch.setattr(acme.shutil, "disk_usage", lambda _: SimpleNamespace(free=acme.LEAST_ROOM - 1))
    assert pair.acme.renew()["problem"] == "disk-full"
    assert pair.uacme.asked == []


def test_the_other_router_takes_only_what_nginx_can_use(pair, made):
    now = int(pair.clock() * 1000) + 10**6
    before = pair.b.pem.read_text()
    for text in ("nonsense", made(PAGE)[0], made(PAGE)[0] + made(PAGE, again=1)[1]):
        with pytest.raises(ValueError, match=""):
            pair.b.changes.receive(acme.PEM, base64.b64encode(text.encode()).decode(), now)
    assert pair.b.pem.read_text() == before
    with pytest.raises(ValueError, match=""):
        pair.b.changes.receive("tls/custom.crt", "eA==", now)


def test_a_renewal_does_not_disturb_an_open_page(pair):
    before = pair.a.changes.opened()
    pair.acme.renew()
    assert pair.a.changes.opened() == before


# ---- when


def test_when_it_is_time():
    now = 1_000_000_000
    assert acme.due({"tries": 0}, now)
    assert not acme.due({"tries": 0, "next": now + 100}, now)
    assert acme.due({"tries": 0, "next": now}, now)
    assert acme.due({"tries": 0, "next": now + 10 * acme.DAY}, now)  # the clock went back
    for tries, wait in ((1, 1800), (2, 3600), (3, 21600), (4, 86400), (50, 86400)):
        failed = {"tries": tries, "tried": now, "problem": "not-issued"}
        assert not acme.due(failed, now + wait - 1) and acme.due(failed, now + wait)
    # Let's Encrypt allows five failed proofs in an hour
    waits = [0, *(sum(acme.TRY_AGAIN_SECONDS[:i]) for i in (1, 2, 3))]
    assert sum(w < 3600 for w in waits) <= 5


def test_an_attempt_that_is_cut_off_counts_too(pair, monkeypatch):
    def cut_off(*_, **__):
        raise KeyboardInterrupt

    monkeypatch.setattr(pair.acme, "issue", cut_off)
    with pytest.raises(KeyboardInterrupt):
        pair.acme.renew()
    assert not acme.due(pair.acme.state(pair.site), pair.clock())


def test_what_is_a_fault():
    found = {"since": 0, "until": 90 * acme.DAY}
    assert acme.problem({"tries": 0}, found, 60 * acme.DAY) is None
    assert acme.problem({"tries": 0}, found, 80 * acme.DAY) == "ends-soon"
    assert acme.problem({"tries": 1, "problem": "not-issued"}, None, 0) is None  # it is tried again soon
    assert acme.problem({"tries": 2, "problem": "not-issued"}, None, 0) == "not-issued"
    assert acme.problem({"tries": 1, "problem": "login"}, None, 0) == "login"
    # the idle router does not try, so what it knows of may be over long ago
    assert acme.problem({"tries": 9, "problem": "login"}, None, 0, active=False) is None
    assert acme.problem({}, found, 80 * acme.DAY, active=False) == "ends-soon"
    codes_ = {"disk-full", "no-account", "not-issued", "not-usable", "no-secret", "ends-soon", *providers.WORDS}
    codes_ |= {"wrong-clock", "not-saved", "busy", "not-visible"}
    assert codes_ <= set(acme.WORDS)


def test_the_watch_service(pair, monkeypatch):
    started = []
    monkeypatch.setattr(live, "start", lambda what, seconds: started.append(what))
    watch = SimpleNamespace(site=pair.site, changes=pair.a.changes, online=True)
    watch.certificate_problem, watch.certificate_again = None, 0

    def look(role="MASTER", waiting=False, online=True):
        pair.clock.now += live.CERTIFICATE_SECONDS + 1
        watch.online = online
        live.Watch.look_after_certificate(watch, {"role": role, "unconfirmed": waiting}, pair.clock())
        return len(started)

    assert look("BACKUP") == look(waiting=True) == look(online=False) == 0
    assert look() == 1 and started == ["renew-certificate"]
    pair.acme.renew()
    assert look() == 1 and watch.certificate_problem is None
    pair.clock.now += 80 * acme.DAY
    look("BACKUP")
    assert watch.certificate_problem == "ends-soon"  # the idle router says it too
    watch.site = load(SITE)
    look()
    assert watch.certificate_problem is None and "look_after_certificate" in live.Watch.step.__code__.co_names
    log = timeline.Timeline.__new__(timeline.Timeline)
    log.state = {}
    for now in (100, 100 + timeline.FAULT_SECONDS):
        told = log.faults(now, {"failed": [], "certificate": "ends-soon"})
    assert [about for *_, about in told] == [{"what": "certificate"}] and "certificate" in event_text.FAILED


# ---- the proof


class Servers:
    """The DNS servers of example.com. `behind`: how many looks until the second one has the text too."""

    def __init__(self, net, behind=0):
        self.net, self.behind, self.asked = net, behind, []

    def __call__(self, name, kind, server="127.0.0.1"):
        self.asked.append((name, kind, server))
        if kind == lookup.NS:
            return ["ns1", "ns2"] if name == "example.com" else []
        if kind == lookup.A:
            return {"ns1": ["192.0.2.1"], "ns2": ["192.0.2.2"]}[name]
        if server == "192.0.2.2" and self.behind > 0:
            self.behind -= 1
            return []
        return [r["content"].strip('"') for r in self.net.records if r["name"] == name]


@pytest.mark.parametrize("behind, ready", [(0, True), (3, True), (10**6, False)])
def test_it_is_ready_once_every_server_of_the_domain_has_the_proof(pair, behind, ready):
    pair.acme.look = Servers(pair.net, behind)
    assert pair.acme.hook("begin", "dns-01", PAGE, "proof") is ready
    made = [body for method, _, _, body in pair.net.asked if method == "POST"]
    assert [(b["name"], b["type"], b["content"]) for b in made] == [(f"_acme-challenge.{PAGE}", "TXT", '"proof"')]
    assert len(pair.net.records) == ready  # one that was refused is taken away at once: uacme does not call again
    assert not any(
        server.startswith("127.") for *_, server in pair.acme.look.asked
    )  # it may be the one for this domain
    if ready:
        assert pair.acme.hook("done", "dns-01", PAGE, "proof")
    assert pair.net.records == [] and pair.acme.noted() == []


def test_no_other_kind_of_proof_and_no_other_name(pair):
    assert not pair.acme.hook("begin", "http-01", PAGE, "x")
    assert not pair.acme.hook("begin", "dns-01", NAME, "x")
    assert pair.net.records == [] and pair.net.asked == []


def test_what_an_attempt_left_behind_is_taken_away_later(pair):
    pair.acme.look = Servers(pair.net)
    pair.acme.hook("begin", "dns-01", PAGE, "old")
    pair.net.records.append({**pair.net.records[0], "id": "theirs", "content": '"theirs"'})
    pair.acme.renew()
    assert [r["content"] for r in pair.net.records] == ['"theirs"']


@pytest.mark.parametrize("silent, ready", [({"192.0.2.2"}, True), ({"192.0.2.1", "192.0.2.2"}, False)])
def test_a_server_that_does_not_answer_is_left_out_after_a_while(pair, silent, ready):
    servers, began = Servers(pair.net), pair.clock()
    pair.acme.look = lambda name, kind, server: None if server in silent else servers(name, kind, server)
    assert pair.acme.hook("begin", "dns-01", PAGE, "proof") is ready
    assert pair.clock() - began >= acme.SILENT_SECONDS


def test_without_any_server_it_is_not_ready(pair):
    pair.acme.look = lambda *_: []
    assert not pair.acme.hook("begin", "dns-01", PAGE, "proof")


@pytest.mark.parametrize("what", ["proof", "token"])
def test_the_page_says_what_really_went_wrong(pair, what):
    """uacme says only that a proof was refused."""
    if what == "proof":
        pair.acme.look = lambda *_: []
    else:
        file = pair.a.root / "etc/routemox" / public_name.SECRET
        file.write_text(public_name.pack(pair.site.dns_provider, "wrong"))
        pair.b.up = False
    pair.uacme.proof = lambda method: pair.acme.hook(method, "dns-01", PAGE, "proof")
    assert pair.acme.renew()["problem"] == {"proof": "not-visible", "token": "login"}[what]


def test_the_whole_way_with_a_proof(pair):
    pair.acme.look = Servers(pair.net, behind=1)
    pair.uacme.proof = lambda method: pair.acme.hook(method, "dns-01", PAGE, "proof")
    assert not pair.acme.renew().get("problem")
    pair.b.changes.catch_up()  # its last report is old by now: waiting for the servers took a while
    assert pair.net.records == [] and acme.about(pair.b.changes.folder, PAGE)


def test_an_old_proof_that_cannot_be_taken_away_stops_nothing(pair):
    ours = public_name.bound(pair.site.dns_provider)
    old = {"at": "_acme-challenge.gone.example.org", "value": "x"}
    pair.acme.note([{**old, "of": "desec - -"}, {**old, "of": ours}])
    assert not pair.acme.renew().get("problem")
    assert [one["of"] for one in pair.acme.noted()] == [ours]
    pair.uacme.what = 1
    for _ in range(acme.TIDY_TRIES - 1):
        pair.acme.renew()
    assert pair.acme.noted() == []


def test_the_token_is_not_told_to_uacme(pair):
    pair.acme.renew()
    assert not any(TOKEN in word for *_, words in pair.uacme.asked for word in words)
    hook = pair.a.changes.kept / acme.HOOK
    assert TOKEN not in hook.read_text() and hook.stat().st_mode & 0o777 == 0o700
    assert hook.read_text().splitlines()[-1].endswith(' acme-hook -- "$@"')


# ---- the page and the commands


def test_on_the_page(pair, monkeypatch):
    service, started = Service(pair), []
    monkeypatch.setattr(live, "start", lambda what, seconds: started.append(what))
    assert service.ask("settings")["ok"]["lets_encrypt"] == {"there": False, "problem": None, "text": None}
    assert codes(service.ask("renew-now", "viewer")) == {"not-allowed"}
    assert codes(service.ask("renew-now", at=service.b)) == {"not-active"}
    assert service.ask("renew-now") == {"ok": None} and started == ["renew-certificate"]
    pair.a.changes.propose(pair.a.raw | {"domain": "other.example"}, "kim")
    assert codes(service.ask("renew-now")) == {"waiting"}
    pair.a.changes.cancel()
    pair.beat()
    pair.uacme.what = 2
    pair.acme.renew()
    assert codes(service.ask("renew-now")) == {"renew-wait"}
    assert service.ask("settings")["ok"]["lets_encrypt"]["problem"] == "not-issued"
    raw = pair.a.raw | {"web_page": {}}
    version = service.ask("state")["ok"]["version"]
    pair.beat()
    assert "ok" in service.ask("change", settings=raw, version=version, password=PASSWORD)
    service.wait()
    service.ask("confirm")
    assert codes(service.ask("renew-now")) == {"no-page-name"}
    assert not {acme.PEM, acme.ACCOUNT} & set(pair.a.changes.private())  # an older version may not know these files


def test_the_certificate_in_use_is_the_one_of_the_name(pair):
    service = Service(pair)
    pair.acme.renew()
    assert service.ask("settings")["ok"]["certificate"]["names"] == [PAGE]


def test_it_needs_a_token(tmp_path):
    pair = Pair(tmp_path, copy.deepcopy(SITE))
    with pytest.raises(change.Refused) as error:
        pair.a.changes.propose(with_certificate(), "kim")
    assert {r.code for r in error.value.refusals} == {"missing-file"}


def test_the_commands(pair, monkeypatch):
    monkeypatch.setattr(__main__, "this_router", lambda: "a")
    monkeypatch.setattr(__main__.change, "Changes", lambda router: pair.a.changes)
    monkeypatch.setattr(acme.Acme, "renew", lambda self: {"problem": "login"})
    assert __main__.main(["renew-certificate"]) == 1
    monkeypatch.setattr(acme.Acme, "renew", lambda self: {})
    assert __main__.main(["renew-certificate"]) == 0
    seen = []
    monkeypatch.setattr(acme.Acme, "hook", lambda self, *words: seen.append(words) or len(seen) == 1)
    given = ["begin", "dns-01", PAGE, "token", "-proof_"]  # it is base64url (RFC 8555, section 8.4)
    assert [__main__.main(["acme-hook", "--", *given]) for _ in range(2)] == [0, 1]
    assert seen[0] == ("begin", "dns-01", PAGE, "-proof_")
