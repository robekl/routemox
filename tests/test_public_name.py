"""Dynamic DNS: what each provider is asked, when, and what is done with its answer."""

import base64
import copy
import json
import socketserver
import threading
from http.server import BaseHTTPRequestHandler
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from conftest import SITE, load, problems
from test_change import Pair
from test_control import PASSWORD, Service, codes

from routemox import __main__, change, event_text, live, providers, public_name, timeline
from routemox.public_name import PublicName

NAME, TOKEN = "home.example.com", "t0ken-with-a-secret"
A, B, SIX = "198.51.100.7", "198.51.100.8", "2001:db8:1::1"


@pytest.fixture(autouse=True)
def documentation_counts_as_public(monkeypatch):
    """The addresses that are free to use in examples are not global ones."""
    real = providers.reachable
    monkeypatch.setattr(providers, "reachable", lambda a: a.startswith(("198.51.100.", "2001:db8:")) or real(a))


def with_name(service="cloudflare", name=NAME, update=True, **more):
    raw = copy.deepcopy(SITE)
    raw["dns_provider"] = {"service": service, **more}
    raw["public_name"] = {"name": name, "update": update}
    return raw


class Net:
    """Every provider, as its documentation describes it."""

    def __init__(self):
        self.asked, self.records, self.says, self.next = [], [], None, 0

    def __call__(self, url, headers=None, body=None, method=None):
        method = method or ("GET" if body is None else "POST")
        self.asked.append((method, url, headers or {}, body))
        if self.says:
            return self.says
        parts = urlsplit(url)
        query = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        act = {"api.cloudflare.com": self.cloudflare, "update.dedyn.io": self.dedyn, "desec.io": self.desec}
        status, answer = act.get(parts.netloc, self.plain)(method, parts.path, query, headers or {}, body)
        return status, answer if isinstance(answer, bytes) else json.dumps(answer).encode(), {}

    def cloudflare(self, method, path, query, headers, body):
        if headers["Authorization"] != f"Bearer {TOKEN}":
            return 403, {"success": False, "errors": [{"code": 9109}], "result": None}
        parts = path.removeprefix("/client/v4").strip("/").split("/")
        if parts == ["zones"]:
            return 200, {"success": True, "result": [{"id": "z1"}] if query["name"] == "example.com" else []}
        if len(parts) == 3 and method == "GET":
            found = [r for r in self.records if r["type"] == query["type"] and r["name"] == query["name"]]
            return 200, {"success": True, "result": found}
        if method == "POST":
            self.next += 1
            self.records.append({"proxied": False, **body, "id": str(self.next)})
        else:
            [record] = [r for r in self.records if r["id"] == parts[3]]
            if method == "DELETE":
                self.records.remove(record)
            else:
                assert method == "PATCH"
                record.update(body)
        return 200, {"success": True, "result": {}}

    def dedyn(self, method, path, query, headers, body):
        if headers["Authorization"] != f"Token {TOKEN}":
            return 401, b"badauth"
        assert {"myipv4", "myipv6"} <= set(query)
        return 200, b"good"

    def desec(self, method, path, query, headers, body):
        if path == "/api/v1/domains/":
            return 200, [{"name": "example.com"}] if query["owns_qname"].endswith("example.com") else []
        there = [r["content"] for r in self.records]
        if method == "GET":
            return (200, {"records": there}) if there else (404, {})
        assert method == "PUT"
        self.records = [{"content": c} for c in body["records"]]
        return 200, body

    def plain(self, method, path, query, headers, body):
        return 200, b"OK" if path == "/update" else b"good 198.51.100.7"


@pytest.fixture
def net():
    return Net()


def provider(service, net, secret=TOKEN, **access):
    given = SimpleNamespace(service=service, server=None, user=None, **{})
    vars(given).update(access)
    return providers.PROVIDERS[service](given, secret, net)


def failure(act, *given):
    with pytest.raises(providers.Failed) as error:
        act(*given)
    return error.value.code


# ---- each provider


def test_cloudflare_makes_changes_and_leaves_records(net):
    one = provider("cloudflare", net)
    one.set_addresses(NAME, {"A": A})
    one.set_addresses(NAME, {"A": A}, {"A": [A]})  # nothing is different
    assert [m for m, *_ in net.asked].count("POST") == 1 and "PATCH" not in [m for m, *_ in net.asked]
    net.records[0]["proxied"] = True
    one.set_addresses(NAME, {"A": B, "AAAA": SIX}, {"A": [A]})
    assert [(r["type"], r["content"], r["proxied"]) for r in net.records] == [("A", B, True), ("AAAA", SIX, False)]
    one.set_addresses(NAME, {"A": B, "AAAA": None}, {"A": [B], "AAAA": [SIX]})
    assert [r["type"] for r in net.records] == ["A"]
    assert failure(one.set_addresses, "home.elsewhere.org", {"A": A}) == "no-name"
    assert failure(provider("cloudflare", net, "wrong").set_addresses, NAME, {"A": A}) == "login"


def record(kind, content, id):
    return {"type": kind, "name": NAME, "content": content, "id": id, "proxied": False}


def test_somebodys_own_records_are_never_deleted_or_changed(net):
    """Such as the addresses of their website, if they entered its name."""
    one = provider("cloudflare", net)
    net.records = [record("A", "192.0.2.1", "x"), record("A", "192.0.2.2", "y"), record("AAAA", "2001:db8:9::1", "z")]
    before = copy.deepcopy(net.records)
    assert failure(one.set_addresses, NAME, {"A": A}) == "several"
    assert failure(lambda: one.set_addresses(NAME, {"A": A}, replace={"A": "192.0.2.1"})) == "several"
    one.set_addresses(NAME, {"AAAA": None}, {"AAAA": [SIX]})  # that one is not ours
    assert net.records == before
    del net.records[1]
    with pytest.raises(providers.Failed) as error:
        one.set_addresses(NAME, {"A": A, "AAAA": SIX}, {"A": [B]})
    seen = {"A": "192.0.2.1", "AAAA": "2001:db8:9::1"}
    assert (error.value.code, error.value.taken) == ("taken", seen)
    assert net.records == [before[0], before[2]]
    # only what somebody has seen is replaced
    for given in ({"A": "192.0.2.1"}, {"A": "192.0.2.9", "AAAA": seen["AAAA"]}):
        assert failure(lambda given=given: one.set_addresses(NAME, {"A": A, "AAAA": SIX}, replace=given)) == "taken"
        assert net.records == [before[0], before[2]]
    one.set_addresses(NAME, {"A": A, "AAAA": SIX}, replace=seen)
    assert [r["content"] for r in net.records] == [A, SIX]
    net.records[0]["content"] = "<b>no address</b>"
    with pytest.raises(providers.Failed) as error:
        one.set_addresses(NAME, {"A": B})
    assert "<" not in json.dumps(error.value.taken)


def test_the_most_exact_domain_in_the_account_counts(net):
    asked = []

    def fetch(url, *_):
        asked.append(parse_qs(urlsplit(url).query)["name"][0])
        return 200, json.dumps({"success": True, "result": [{"id": "z"}]}).encode(), {}

    assert providers.Cloudflare(None, TOKEN, fetch).zone("a.home.example.com") == "z"
    assert asked == ["a.home.example.com"]


@pytest.mark.parametrize("service", ["cloudflare", "desec"])
def test_a_text_is_added_beside_others_and_only_ours_is_removed(net, service):
    one, at = provider(service, net), f"_acme-challenge.{NAME}"
    for value in ("theirs", "ours", "ours"):
        one.set_text(at, value)
    assert [r["content"] for r in net.records] == ['"theirs"', '"ours"']
    for _ in range(2):
        one.remove_text(at, "ours")
    assert [r["content"] for r in net.records] == ['"theirs"']


def test_desec_always_hears_of_both_kinds(net):
    """If one were missing, it would take the address that the request comes from."""
    one = provider("desec", net)
    for given, ours, wanted in (
        ({"A": A}, None, (A, "preserve")),
        ({"A": A, "AAAA": SIX}, None, (A, SIX)),
        ({"A": A, "AAAA": None}, {"A": [A], "AAAA": [SIX]}, (A, "")),
        ({"A": A, "AAAA": None}, {"A": [A]}, (A, "preserve")),  # an empty one would delete somebody's own record
        ({"A": None, "AAAA": SIX}, {}, ("preserve", SIX)),
    ):
        one.set_addresses(NAME, given, ours)
        query = parse_qs(urlsplit(net.asked[-1][1]).query, keep_blank_values=True)
        assert (query["hostname"], query["myipv4"], query["myipv6"]) == ([NAME], [wanted[0]], [wanted[1]])
    assert failure(provider("desec", net, "wrong").set_addresses, NAME, {"A": A}) == "login"


@pytest.mark.parametrize("answer", [b"<html>", b"", b"goodbye"])
def test_desec_must_say_good(net, answer):
    net.says = 200, answer, {}
    assert failure(provider("desec", net).set_addresses, NAME, {"A": A}) == "strange"


def test_the_texts_of_the_domain_itself_are_at_the_at_sign(net):
    provider("desec", net).set_text("example.com", "x")
    assert net.asked[-1][1].endswith("/domains/example.com/rrsets/@/TXT/") and net.asked[-1][3]["subname"] == ""
    assert failure(provider("desec", net).set_text, "home.elsewhere.org", "x") == "no-name"


def test_duckdns(net):
    one = provider("duckdns", net)

    def told(addresses, ours=None):
        net.asked.clear()
        one.set_addresses("me.duckdns.org", addresses, ours)
        found = [parse_qs(urlsplit(url).query) for _, url, *_ in net.asked]
        assert all((q.pop("domains"), q.pop("token")) == (["me"], [TOKEN]) for q in found)
        return found

    assert told({"A": A, "AAAA": SIX}) == [{"ip": [A], "ipv6": [SIX]}]
    assert told({"A": A, "AAAA": None}, {"A": [A], "AAAA": [SIX]}) == [{"clear": ["true"]}, {"ip": [A]}]
    assert told({"A": A, "AAAA": None}, {"A": [A]}) == [{"ip": [A]}]
    assert failure(told, {"AAAA": None}, {"AAAA": [SIX]}) == "no-answer"  # it would take the other one too
    assert net.asked == []
    assert told({"AAAA": SIX}) == [{"ip": [SIX]}]  # without "ip" it would take the address of the sender
    for answer, code in ((b"KO", "login"), (b"<html>", "strange"), (b"", "strange")):
        net.says = 200, answer, {}
        assert failure(one.set_addresses, "me.duckdns.org", {"A": A}) == code
    net.says = None
    for name in (NAME, "a.me.duckdns.org"):
        assert failure(one.set_addresses, name, {"A": A}) == "no-name"


@pytest.mark.parametrize(
    "answer, code",
    [
        ("good 198.51.100.7", None),
        ("nochg 198.51.100.7", None),
        ("GOOD", None),
        ("badauth", "login"),
        ("nohost", "no-name"),
        ("notfqdn", "no-name"),
        ("abuse", "stopped"),
        ("!donator", "stopped"),
        ("good 127.0.0.1", "strange"),
        ("numhost", "stopped"),
        ("911", "wait"),
        ("dnserr", "wait"),
        ("<html>", "strange"),
        ("", "strange"),
    ],
)
def test_dyndns2(net, answer, code):
    one = provider("dyndns2", net, server="update.example.com", user="me")
    net.says = 200, answer.encode(), {}
    if code:
        assert failure(one.set_addresses, NAME, {"A": A}) == code
        assert code in providers.WORDS
    else:
        one.set_addresses(NAME, {"A": A})
    _, url, headers, _ = net.asked[0]
    assert url == f"https://update.example.com/nic/update?hostname={NAME}&myip={A}"
    assert base64.b64decode(headers["Authorization"].split()[1]).decode() == f"me:{TOKEN}"


@pytest.mark.parametrize("service", providers.PROVIDERS)
@pytest.mark.parametrize(
    "status, code", [(401, "login"), (403, "login"), (429, "wait"), (500, "no-answer"), (302, None)]
)
def test_what_a_status_means(net, service, status, code):
    one = provider(service, net, server="update.example.com", user="me")
    net.says = status, b"{}", {"Retry-After": "77"}
    with pytest.raises(providers.Failed) as error:
        one.set_addresses("me.duckdns.org", {"A": A})
    half_an_hour = status == 500 and service == "dyndns2"  # as No-IP asks
    assert error.value.code == ("wait" if half_an_hour else code or "strange")
    if code:
        assert error.value.after == {429: 77}.get(status, 1800 if half_an_hour else 0)


# ---- the request itself


@pytest.fixture
def server(monkeypatch):
    """A web server that says what `answer` says. Requests to https://any.name end there."""
    here = SimpleNamespace(seen=[], answer=(200, {}, b"ok"))

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            here.seen.append((self.path, dict(self.headers)))
            status, headers, body = here.answer
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler) as listening:
        threading.Thread(target=listening.serve_forever, daemon=True).start()
        real, port = providers.opener(), listening.server_address[1]

        def plain(request, timeout):
            request.full_url = request.full_url.replace("https://any.name", f"http://127.0.0.1:{port}")
            return real.open(request, timeout=timeout)

        monkeypatch.setattr(providers, "opener", lambda: SimpleNamespace(open=plain))
        yield here
        listening.shutdown()


def test_the_token_does_not_follow_a_redirect(server):
    server.answer = 302, {"Location": "/elsewhere"}, b""
    assert providers.fetch("https://any.name/x", {"Authorization": "Token x"})[0] == 302
    assert [path for path, _ in server.seen] == ["/x"]


def test_only_https(server):
    with pytest.raises(ValueError, match=""):
        providers.fetch("http://any.name/x")
    assert server.seen == []


def test_an_endless_answer_is_cut_and_an_error_has_its_status(server, monkeypatch):
    monkeypatch.setattr(providers, "LONGEST", 10)
    for wanted in (200, 404):
        server.answer = wanted, {}, b"x" * 1000
        status, content, _ = providers.fetch("https://any.name/x")
        assert (status, len(content)) == (wanted, 10)


def test_after_911_it_waits_half_an_hour(net):
    net.says = 200, b"911", {}
    with pytest.raises(providers.Failed) as error:
        provider("dyndns2", net, server="update.example.com", user="me").set_addresses(NAME, {"A": A})
    assert error.value.after == 1800


@pytest.mark.parametrize("asked, waits", [("60", 60), ("999999", 86400), ("-5", 0), ("tomorrow", 0), (None, 0)])
def test_nobody_can_make_it_wait_longer_than_a_day(asked, waits):
    with pytest.raises(providers.Failed) as error:
        providers.common(429, {"Retry-After": asked})
    assert error.value.after == waits


def test_no_proxy_of_the_environment_gets_the_token(monkeypatch):
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:9")
    providers.opener.cache_clear()
    assert not any(getattr(h, "proxies", None) for h in providers.opener().handlers)


def test_no_server_is_no_answer():
    assert failure(providers.fetch, "https://127.0.0.1:1/") == "no-answer"


# ---- the settings

NO_IPV6 = {"connections": {"main": {**SITE["connections"]["main"], "ipv6": {"enabled": False}}}}


@pytest.mark.parametrize(
    "raw, where, code",
    [
        (with_name("nobody"), "dns_provider.service", "unknown-choice"),
        (with_name("dyndns2"), "dns_provider.server", "missing"),
        (with_name("dyndns2", server="update.example.com"), "dns_provider.user", "missing"),
        *(
            (with_name("dyndns2", server=s, user="x"), "dns_provider.server", "bad-hostname")
            for s in ("10.0.0.1", "localhost", "a b.example.com", "example.com/x", "example.com:81", "u@example.com")
        ),
        (with_name("dyndns2", server="a.example.com", user="a:b"), "dns_provider.user", "bad-format"),
        (with_name("dyndns2", server="a.example.com", user="a\nb"), "dns_provider.user", "bad-format"),
        (with_name("desec", server="a.example.com"), "dns_provider.server", "only-for-dyndns2"),
        (with_name("duckdns"), "public_name.name", "not-duckdns"),
        (with_name(name="home"), "public_name.name", "bad-hostname"),
        (with_name(name="*.example.com"), "public_name.name", "bad-hostname"),
        (
            with_name() | {"public_name": {"name": NAME, "update": True, "ipv6": True}} | NO_IPV6,
            "public_name.ipv6",
            "ipv6-is-off",
        ),
        (
            with_name("dyndns2", server="a.example.com", user="x")
            | {"public_name": {"name": NAME, "update": True, "ipv6": True}},
            "public_name.ipv6",
            "not-with-dyndns2",
        ),
        ({**SITE, "public_name": {"update": True}}, "public_name.name", "missing"),
        ({**SITE, "public_name": {"update": True, "name": NAME}}, "dns_provider.service", "missing"),
    ],
)
def test_what_is_refused(raw, where, code):
    assert (where, code) in problems(raw)


def test_a_name_without_updates_needs_no_provider():
    site = load({**SITE, "public_name": {"name": "Home.Example.com"}})
    assert site.public_name.name == NAME and site.dns_provider is None


# ---- both routers


@pytest.fixture
def pair(tmp_path, net):
    pair = Pair(tmp_path, with_name())
    pair.net, pair.wan, pair.six = net, [A], []
    pair.clock.now = 1_700_000_000

    def run(*command, **_):
        found = [("inet", a) for a in pair.wan] + [("inet6", a) for a in pair.six]
        cards = [{"ifname": "wan", "addr_info": [{"family": f, "scope": "global", "local": a} for f, a in found]}]
        return SimpleNamespace(returncode=0, stdout=json.dumps(cards), stderr="")

    secret = public_name.pack(pair.a.changes.site().dns_provider, TOKEN)
    for r in (pair.a, pair.b):
        r.changes.run = run
        (r.root / "etc/routemox" / public_name.SECRET).write_text(secret)
        r.named = PublicName(r.changes, fetch=net)
    pair.beat()
    pair.due = lambda r: public_name.due(
        "cloudflare", r.named.state(r.changes.site()), public_name.addresses(r.changes.site(), run)[0], pair.clock()
    )
    return pair


def test_the_same_address_is_told_once_and_the_other_router_knows(pair):
    assert pair.due(pair.a)
    pair.a.named.send()
    assert not pair.due(pair.a)
    pair.active(pair.b)
    assert not pair.due(pair.b)
    pair.wan = [B]
    assert pair.due(pair.b)
    pair.b.named.send()
    assert [r["content"] for r in pair.net.records] == [B]
    pair.wan = []  # no internet access: nothing to tell, and the record stays
    assert not pair.due(pair.b)
    pair.b.named.send()
    assert [r["content"] for r in pair.net.records] == [B]


def test_after_a_day_it_looks_whether_the_record_is_still_right(pair):
    pair.a.named.send()
    state = pair.a.named.state(pair.a.changes.site())
    wanted, now = state["addresses"], pair.clock()
    for service, days in (("cloudflare", 1), ("dyndns2", 25)):
        assert not public_name.due(service, state, wanted, now + days * 86400 - 1)
        assert not public_name.due(service, state, {}, now + 90 * 86400)
        assert public_name.due(service, state, wanted, now + days * 86400)


def test_an_address_that_nobody_can_reach_is_not_told(pair):
    for address in ("100.64.3.4", "192.168.1.20", "10.0.0.2"):
        pair.wan = [address]
        assert not pair.due(pair.a)
        assert pair.a.named.send()["problem"] == "not-public"
    assert pair.net.asked == []
    # and if the provider begins with that, the old address goes: it belongs to somebody else now
    pair.wan = [A]
    pair.a.named.send()
    pair.wan = ["100.64.3.4"]
    assert pair.due(pair.a)
    pair.a.named.send()
    assert pair.net.records == [] and not pair.due(pair.a)


def test_with_ipv6_only_that_one_is_told(pair):
    """Many who share an IPv4 address with others can be reached through IPv6."""
    turn_ipv6(pair, True)
    pair.wan, pair.six = ["100.64.3.4"], [SIX]
    assert "problem" not in pair.a.named.send()
    assert [(r["type"], r["content"]) for r in pair.net.records] == [("AAAA", SIX)]


def turn_ipv6(pair, on):
    raw = pair.a.raw
    raw["public_name"]["ipv6"] = on
    pair.a.changes.propose(raw, "kim")
    pair.a.changes.confirm()
    pair.beat()


def test_turning_ipv6_off_takes_the_record_away(pair):
    turn_ipv6(pair, True)
    pair.six = [SIX]
    pair.a.named.send()
    assert {r["type"] for r in pair.net.records} == {"A", "AAAA"}
    turn_ipv6(pair, False)
    assert pair.due(pair.a)
    pair.a.named.send()
    assert [r["type"] for r in pair.net.records] == ["A"]
    assert not pair.due(pair.a)


def test_after_a_failover_the_later_ipv6_address_causes_no_request(pair):
    turn_ipv6(pair, True)
    pair.six = [SIX]
    pair.a.named.send()
    pair.active(pair.b)
    pair.six = []
    assert not pair.due(pair.b)
    pair.six = [SIX]
    assert not pair.due(pair.b)


@pytest.mark.parametrize("result", ['{"a":1}', "[{}]", "5", "[" * 100_000])
def test_an_answer_of_any_form_is_not_asked_for_every_few_seconds(pair, result):
    pair.net.says = 200, f'{{"success":true,"result":{result}}}'.encode(), {}
    assert pair.a.named.send()["problem"] == "strange"
    pair.clock.now += providers.STRANGE_SECONDS - 1
    assert not pair.due(pair.a)
    pair.clock.now += 1
    assert pair.due(pair.a)  # it may have been a page about maintenance
    pair.net.says = None
    assert not pair.a.named.send().get("problem")


def test_an_attempt_that_is_cut_off_counts_too(pair, monkeypatch):
    def cut_off(*_):
        raise KeyboardInterrupt

    monkeypatch.setattr(pair.a.named, "tell", cut_off)
    with pytest.raises(KeyboardInterrupt):
        pair.a.named.send()
    assert not pair.due(pair.a)
    pair.clock.now += public_name.TRY_AGAIN_SECONDS[0]
    assert pair.due(pair.a)


def test_somebody_elses_record_needs_a_word_first(pair):
    pair.net.records = [record("A", "192.0.2.1", "x")]
    state = pair.a.named.send()
    assert (state["problem"], state["taken"]) == ("taken", {"A": "192.0.2.1"})
    pair.clock.now += 90 * 86400
    assert not pair.due(pair.a)
    assert pair.a.named.send(replace={"A": "192.0.2.77"})["problem"] == "taken"  # it was another one meanwhile
    assert not pair.a.named.send(replace=state["taken"]).get("problem")
    assert [r["content"] for r in pair.net.records] == [A]
    pair.wan = [B]
    pair.a.named.send()  # from then on it is the router's
    assert [r["content"] for r in pair.net.records] == [B]


def save_token(pair, token):
    right = public_name.pack(pair.a.changes.site().dns_provider, token).encode()
    pair.a.changes.propose(pair.a.raw, "kim", files={public_name.SECRET: base64.b64encode(right).decode()})
    pair.a.changes.confirm()
    pair.beat()


def test_after_a_new_token_the_record_is_still_the_routers(pair):
    """The old one has ended, and the address changed meanwhile."""
    pair.a.named.send()
    pair.wan = [B]
    save_token(pair, "one that has ended")
    assert pair.a.named.send()["problem"] == "login"
    save_token(pair, TOKEN)
    assert pair.due(pair.a)
    assert not pair.a.named.send().get("problem")
    assert [r["content"] for r in pair.net.records] == [B]


def test_a_change_whose_answer_was_lost_is_the_routers_too(pair):
    pair.a.named.send()
    real = pair.net

    def lost(*request):
        answer = real(*request)
        if request[3:] and request[3] == "PATCH":
            raise providers.Failed("no-answer")
        return answer

    pair.a.named.fetch, pair.wan = lost, [B]
    assert pair.a.named.send()["problem"] == "no-answer"
    assert [r["content"] for r in real.records] == [B]
    pair.a.named.fetch, pair.wan = real, ["198.51.100.9"]
    assert not pair.a.named.send().get("problem")
    assert [r["content"] for r in real.records] == ["198.51.100.9"]


def test_what_was_refused_is_not_the_routers(pair):
    pair.net.records = [record("A", A, "x"), record("A", "192.0.2.1", "y")]
    assert pair.a.named.send()["problem"] == "several"
    assert not pair.a.named.state(pair.a.changes.site()).get("ours")


def test_the_newer_of_two_reports_counts(pair):
    old = pair.a.named.send()
    pair.wan, pair.clock.now = [B], pair.clock.now + 60
    new = pair.a.named.send()
    for given in (old, {**new, "for": "something else", "at": 10**12}, {}):
        pair.b.named.hear(given)
        assert pair.b.named.state(pair.b.changes.site())["addresses"] == {"A": B}


def test_another_name_starts_anew(pair):
    pair.a.named.send()
    raw = pair.a.raw
    raw["public_name"]["name"] = "other.example.com"
    pair.a.changes.propose(raw, "kim")
    pair.a.changes.confirm()
    assert pair.due(pair.a)


def test_the_token_is_in_no_other_file(pair, tmp_path):
    for says in (None, (403, TOKEN.encode(), {}), (200, TOKEN.encode(), {})):
        pair.net.says = says
        pair.wan = [B] if pair.wan == [A] else [A]
        pair.a.named.send()
    found = [f for f in tmp_path.rglob("*") if f.is_file() and TOKEN.encode() in f.read_bytes()]
    assert {f.name for f in found} == {"dns-provider"}


def test_without_a_provider_the_token_is_deleted(pair):
    raw = pair.a.raw
    del raw["dns_provider"], raw["public_name"]
    pair.a.changes.propose(raw, "kim")
    pair.a.changes.confirm()
    for r in (pair.a, pair.b):
        assert not (r.root / "etc/routemox" / public_name.SECRET).exists()


def test_a_router_that_was_off_deletes_the_token_later(pair):
    raw, pair.b.up = pair.a.raw, False
    del raw["dns_provider"], raw["public_name"]
    pair.clock.now += 60
    pair.a.report("status", {"router": "a", "role": "MASTER", "at": pair.clock()})
    pair.a.changes.propose(raw, "kim", anyway=True)
    pair.a.changes.confirm()
    pair.b.up = True
    assert (pair.b.root / "etc/routemox" / public_name.SECRET).exists()
    pair.b.changes.catch_up()
    assert not (pair.b.root / "etc/routemox" / public_name.SECRET).exists()


def test_after_a_wrong_token_nobody_tries_again_until_there_is_another(pair):
    folder = pair.a.root / "etc/routemox"
    (folder / public_name.SECRET).write_text(public_name.pack(pair.a.changes.site().dns_provider, "wrong"))
    assert pair.a.named.send()["problem"] == "login"
    pair.clock.now += 90 * 86400
    pair.wan = [B]
    assert not pair.due(pair.a)
    pair.active(pair.b)
    assert not pair.due(pair.b)
    pair.active(pair.a)
    files = {
        public_name.SECRET: base64.b64encode(json.dumps({"for": "cloudflare - -", "secret": TOKEN}).encode()).decode()
    }
    pair.a.changes.propose(pair.a.raw, "kim", files=files)
    pair.a.changes.confirm()
    assert pair.due(pair.a)
    assert not pair.a.named.send().get("problem")


def test_after_other_failures_it_waits_longer_each_time(pair):
    pair.net.says = 500, b"", {}
    for wait in (*public_name.TRY_AGAIN_SECONDS, 3600):
        assert pair.due(pair.a)
        pair.a.named.send()
        pair.clock.now += wait - 1
        assert not pair.due(pair.a)
        pair.clock.now += 1
    pair.net.says = 429, b"", {"Retry-After": "9000"}
    pair.a.named.send()
    pair.clock.now += 8999
    assert not pair.due(pair.a)
    pair.clock.now += 1
    assert pair.due(pair.a)


def test_a_token_belongs_to_one_provider_server_and_user():
    first = load(with_name("dyndns2", server="update.example.com", user="me")).dns_provider
    text = public_name.pack(first, TOKEN)
    assert public_name.unpack(text, first) == TOKEN
    for other in (
        with_name("dyndns2", server="evil.example.org", user="me"),
        with_name("dyndns2", server="update.example.com", user="you"),
        with_name(),
    ):
        assert public_name.unpack(text, load(other).dns_provider) is None
    for damaged in ("", "[]", "5", '{"for": "x"}'):
        assert public_name.unpack(damaged, first) is None


def test_with_a_full_disk_it_does_not_tell_the_same_again(pair, monkeypatch):
    write = public_name.write

    def full(file, data):
        if pair.a.changes.kept in file.parents:
            raise OSError(28, "full")
        write(file, data)

    pair.a.changes.running.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(public_name, "write", full)
    pair.a.named.send()
    assert not pair.due(pair.a)


def test_the_ipv6_address_is_the_gateways_own_in_the_providers_block(site):
    raw = with_name()
    raw["public_name"]["ipv6"] = True
    site = load(raw)

    def run(*_):
        def card(name, *found):
            return {"ifname": name, "addr_info": [{"family": f, "scope": "global", "local": a} for f, a in found]}

        inside = card(site.way_in.interface, ("inet6", "fd00::1"), ("inet6", SIX))
        return SimpleNamespace(stdout=json.dumps([card("wan", ("inet", A), ("inet6", "2001:db8:9::9")), inside]))

    assert public_name.addresses(site, run) == ({"A": A, "AAAA": SIX}, None)
    for old in ({"deprecated": True}, {"tentative": True}, {"preferred_life_time": 0}):
        card = {"family": "inet6", "scope": "global", "local": SIX, **old}
        said = json.dumps([{"ifname": site.way_in.interface, "addr_info": [card]}])
        assert public_name.addresses(site, lambda *_, said=said: SimpleNamespace(stdout=said)) == ({}, None)
    assert public_name.addresses(site, lambda *_: SimpleNamespace(stdout="")) == ({}, None)


# ---- the watch service, the page and the command


def test_the_watch_service(pair, monkeypatch):
    started, site = [], pair.a.changes.site()
    monkeypatch.setattr(live, "start", lambda what, seconds: started.append(what))
    monkeypatch.setattr(live.public_name, "addresses", lambda *_: ({"A": A}, None) if pair.wan else ({}, "not-public"))
    watch = SimpleNamespace(site=site, changes=pair.a.changes, name_again=0, name_problem=None, online=True)
    watch.private_since = None

    def look(role="MASTER", waiting=False):
        pair.clock.now += live.NAME_SECONDS + 1
        live.Watch.look_after_name(watch, {"role": role, "unconfirmed": waiting}, pair.clock())
        return len(started), watch.name_problem

    assert "look_after_name" in live.Watch.step.__code__.co_names
    assert look("BACKUP") == look(waiting=True) == (0, None)
    watch.online = False
    assert look() == (0, None)
    watch.online = True
    assert look() == (1, None)
    pair.a.named.send()
    assert look() == (1, None)
    pair.wan = []
    assert look() == (1, None)  # a modem that starts
    pair.clock.now += live.PRIVATE_SECONDS
    assert look() == (1, "not-public")
    pair.wan = [A]
    assert look() == (1, None)
    pair.net.says = 500, b"", {}
    for tries in range(1, public_name.TELL_AFTER + 1):
        pair.a.named.send()
        assert look()[1] == ("no-answer" if tries == public_name.TELL_AFTER else None)


def test_on_the_page(tmp_path):
    service = Service(Pair(tmp_path, copy.deepcopy(SITE)))
    assert codes(service.ask("name-now")) == {"no-name-yet"}
    version = service.ask("state")["ok"]["version"]
    new = with_name()
    assert codes(service.ask("change", settings=new, version=version)) == {"missing-file"}
    assert codes(service.ask("change", settings=new, version=version, dns_secret=f"{TOKEN}\n")) == {"bad-token"}
    given = {"settings": new, "version": version, "dns_secret": TOKEN}
    assert codes(service.ask("change", https=False, **given)) == {"https-for-token"}
    assert codes(service.ask("change", **given)) == {"password-first"}  # it could lead any name of the domain elsewhere
    assert "ok" in service.ask("change", **given, password=PASSWORD)
    service.wait()
    assert codes(service.ask("name-now")) == {"waiting"}
    assert "ok" in service.ask("confirm")
    seen = json.dumps([service.ask(a) for a in ("state", "settings", "backup", "history")])
    assert TOKEN not in seen and service.ask("settings")["ok"]["has"]["dns-login"] is True
    for r in (service.pair.a, service.pair.b):
        assert TOKEN in (r.root / "etc/routemox" / public_name.SECRET).read_text()
    # a browser that was left signed in cannot have the token sent elsewhere
    version = service.ask("state")["ok"]["version"]
    moved = with_name("dyndns2", server="evil.example.org", user="me")
    service.pair.beat()
    assert codes(service.ask("change", settings=moved, version=version)) == {"other-dns-login"}
    assert codes(service.ask("name-now", "viewer")) == {"not-allowed"}
    assert codes(service.ask("name-now", at=service.b)) == {"not-active"}


def test_pressing_the_button_again_and_again_sends_nothing_more(pair, monkeypatch):
    service, seen = Service(pair), []
    real = PublicName.send
    monkeypatch.setattr(PublicName, "send", lambda self, **more: (seen.append(more), real(self, **more))[1])
    monkeypatch.setattr(PublicName.__init__, "__kwdefaults__", {"run": None, "clock": None, "fetch": pair.net})
    first = service.ask("name-now")["ok"]
    assert first["addresses"] == {"A": A} and first["since"] == pair.clock.now
    for _ in range(3):
        service.ask("name-now")
    assert seen == [{"replace": None}]
    pair.clock.now += 600
    pair.beat()
    assert service.ask("name-now", replace={"A": A})["ok"]["since"] == first["since"]
    assert seen[1:] == [{"replace": {"A": A}}]


def test_off_again_it_counts_for_nothing(pair):
    assert public_name.SECRET in pair.a.changes.private()
    off = pair.a.raw | {"public_name": {"name": NAME}}
    pair.a.changes.propose(off, "kim")
    pair.a.changes.confirm()
    assert public_name.SECRET not in pair.a.changes.private()  # an older version may not know this file


def test_the_command(pair, monkeypatch):
    monkeypatch.setattr(__main__, "this_router", lambda: "a")
    monkeypatch.setattr(__main__.change, "Changes", lambda router: pair.a.changes)
    monkeypatch.setattr(providers, "fetch", pair.net)
    monkeypatch.setattr(PublicName.__init__, "__kwdefaults__", {"run": None, "clock": None, "fetch": pair.net})
    assert __main__.main(["send-name"]) == 0
    pair.net.says = 500, b"", {}
    assert __main__.main(["send-name"]) == 1
    assert change.public_name is public_name


def test_a_fault_of_it_has_words():
    assert "public-name" in event_text.FAILED
    log = timeline.Timeline.__new__(timeline.Timeline)
    log.state = {}
    for now in (100, 100 + timeline.FAULT_SECONDS):
        found = log.faults(now, {"failed": [], "public_name": "login"})
    assert [(kind, about) for _, kind, about in found] == [("fault", {"what": "public-name"})]
