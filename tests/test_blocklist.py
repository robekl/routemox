"""The DNS blacklist: which names are taken from it, when a new one is used, and what happens if it is no good."""

import contextlib
import email.message
import http.client
import io
import json
import re
import threading
import time
import urllib.error
import urllib.request
import urllib.response
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from routemox import blocklist, download, generate, health, lookup, settings
from routemox.blocklist import Blocklist, Useless
from routemox.generate import dns
from routemox.link import Unreachable

NOW = 1_800_000_000
NEVER = float("inf")
DAY = 86400
MANY = [f"ad{i}.example" for i in range(blocklist.LEAST_NAMES)]


def published(names):
    """As the real one writes it."""
    head = "; Title: made up\n$TTL 30\n@ IN SOA a.example. b.example. 1 86400 3600 604800 30\n NS localhost.\n"
    return head + "".join(f"{n} CNAME .\n*.{n} CNAME .\n" for n in names)


class Place:
    """One router with a made-up Unbound."""

    def __init__(self, root, raw):
        self.root, self.now, self.text, self.theirs = root, NOW, published(MANY), None
        self.accepts, self.asked, self.loading, self.refuses = True, [], [], "ad0.example"
        (root / "run/routemox").mkdir(parents=True)
        (root / "etc/routemox").mkdir(parents=True)
        (root / "etc/routemox/site.yaml").write_text(settings.write(raw))
        changes = SimpleNamespace(root=root, partner=self.partner, site=lambda: settings.check(raw))
        self.list = Blocklist(changes, fetch=self.fetch, run=self.run, clock=lambda: self.now)

    def fetch(self):
        if isinstance(self.text, Exception):
            raise self.text
        return self.text

    def partner(self, verb):
        assert verb == "list"
        if self.theirs is None:
            raise Unreachable
        return self.theirs

    def run(self, *command, seconds):
        self.asked.append(command)
        assert seconds >= 30  # a slow host
        self.loading.append(health.loading(time.time(), self.root / health.LOADING.lstrip("/")))
        assert self.list.state().get("id") is None  # until it is certain what is loaded
        text = self.list.file.read_text() if self.list.file.exists() else ""
        good = self.accepts or f"\n{self.refuses} " not in text
        return SimpleNamespace(returncode=0 if good else 1)

    @property
    def used(self):
        return self.list.names()


@pytest.fixture
def place(tmp_path, raw):
    return Place(tmp_path, raw)


# ---- what is taken from the list


@pytest.mark.parametrize(
    ("here", "upstream", "expected"),
    [
        ([], {"A": [("home.example", "192.168.1.5")]}, {"name": "home.example", "address": "192.168.1.5"}),
        ([], {"A": [], "AAAA": [("x.example", "fd00::5")]}, {"name": "x.example", "address": "fd00::5"}),
        (["192.0.2.1"], {"A": [("x.example", "10.0.0.5")]}, None),  # it has an address, so nobody misses one
        ([], {"A": [("x.example", "192.0.2.1")]}, None),
        ([], {"A": [("x.example", "0.0.0.0")], "AAAA": [("x.example", "::")]}, None),  # noqa: S104
        ([], {"A": [("nas.lab.example.com", "192.168.1.5")]}, None),  # allowed already (tests/data/site.yaml)
        ([], {"A": [], "AAAA": []}, None),  # a name for email only, for example
        ([], {}, None),  # no server answers
    ],
)
def test_an_address_that_the_protection_against_rebinding_took_away_is_found(raw, here, upstream, expected):
    kinds = {lookup.A: "A", lookup.AAAA: "AAAA"}

    def over_tls(name, kind, address, hostname, port):
        assert (hostname, port) == ("cloudflare-dns.com", 853)
        return upstream.get(kinds[kind]) if address == "1.0.0.1" else None  # the first one is silent

    site = replace(settings.check(raw), dns_upstream=("cloudflare",))
    assert blocklist.hidden(site, "x.example", True, NEVER, lambda *_: here, over_tls) == expected


@pytest.mark.parametrize(("before", "most"), [(5, 2), (11, 0)])
def test_nobody_waits_long_for_servers_that_are_silent(raw, before, most):
    """before: the seconds that the question to the router's own DNS server took"""
    times = iter(range(before, 1000, 3))  # each question takes 3 seconds
    asked = []
    site = replace(settings.check(raw), dns_upstream=("cloudflare", "quad9", "google"))
    over_tls, clock = lambda *a: asked.append(a), lambda: next(times)
    end = blocklist.LOOK_UP_SECONDS
    assert blocklist.hidden(site, "x.example", None, end, lambda *_: [], over_tls, clock) is None
    assert len(asked) == most


def test_a_dns_server_that_did_not_answer_is_not_asked_again(raw):
    site = replace(settings.check(raw), dns_upstream=("cloudflare",))
    here, over_tls = mock.Mock(side_effect=AssertionError), lambda *_: [("x.example", "10.0.0.5")]
    found = blocklist.hidden(site, "x.example", None, NEVER, here, over_tls)
    assert found == {"name": "x.example", "address": "10.0.0.5"}


def test_only_names_that_are_to_be_blocked_are_taken():
    """A policy zone can do more, such as sending a bank's name to another address."""
    text = published(["ads.example"]) + "\n".join(
        [
            "bank.example A 192.0.2.1",
            "bank.example CNAME evil.example.",
            "shop.example CNAME rpz-passthru.",
            "32.1.2.0.192.rpz-ip CNAME evil.example.",
            "$INCLUDE /etc/passwd",
            "UPPER.example 30 IN CNAME .",
            "com CNAME .",  # everything that ends in it
            ". CNAME .",
            "* CNAME .",
            "-a.example CNAME .",
            "8.0.0.0.10.rpz-client-ip CNAME .",  # rules about who asks, and where an answer leads
            "*.8.0.0.0.10.rpz-client-ip CNAME .",
            "32.1.2.0.192.rpz-ip CNAME .",
            "ns.example.rpz-nsdname CNAME .",
            "10.0.0.1 CNAME .",
            f"{'a' * 64}.example CNAME .",  # Unbound would refuse the whole file
            'x"y.example CNAME .',
            f"{'a' * 60}.{'b' * 60}.{'c' * 60}.{'d' * 60}.example CNAME .",
            "_dmarc.under_score.example CNAME .",
            "x\u00e4.example CNAME .",
        ]
    )
    assert blocklist.names(text) == ["_dmarc.under_score.example", "ads.example", "upper.example"]


def test_a_list_that_ends_too_early_is_noticed():
    text = published(["a.example", "b.example"])
    assert blocklist.names("; Entries: 4\n" + text) == ["a.example", "b.example"]
    with pytest.raises(Useless, match="cut-off"):
        blocklist.names("; Entries: 5\n" + text)


def test_a_name_below_another_one_is_left_out():
    found = blocklist.names(published(["a.example", "b.a.example", "c.b.a.example", "ba.example", "b.example"]))
    assert found == ["a.example", "b.example", "ba.example"]


def test_what_is_written_can_be_read_again():
    names = ["a.example", "b.example"]
    text = dns.zone(names, 5)
    assert blocklist.names(text) == names
    assert all(re.search(rf"^{re.escape(n)} CNAME \.$", text, re.M) for n in (*names, "*.a.example"))


@pytest.mark.parametrize(
    "count, before, age, problem",
    [
        (blocklist.LEAST_NAMES, {}, 0, None),
        (blocklist.LEAST_NAMES - 1, {}, 0, "too-small"),
        (50_000, {"names": 100_000}, 1, None),
        (49_999, {"names": 100_000}, 1, "shrunk"),
        (49_999, {"names": 100_000}, 15, None),  # for so long, it is meant
        (blocklist.MOST_NAMES, {"names": 10_000}, 1, None),
        (blocklist.MOST_NAMES + 1, {"names": 10_000}, 1, "too-large"),
        (49_999, {"names": 100_000}, -5, None),  # the last one is from the future: the clock was wrong
        (0, {"names": 100_000}, 15, "too-small"),
    ],
)
def test_a_list_that_cannot_be_right_is_not_used(count, before, age, problem):
    before = {**before, "at": NOW - age * DAY}
    with pytest.raises(Useless, match=problem) if problem else contextlib.nullcontext():
        blocklist.check(range(count), before, NOW)


# ---- when


@pytest.mark.parametrize(
    "state, active, online, theirs, expected",
    [
        ({}, True, True, None, True),
        ({}, True, False, None, False),
        ({"asked": NOW - 299}, True, True, None, False),
        ({"asked": NOW - 300}, True, True, None, True),
        ({"id": "x", "at": NOW - DAY + 1, "asked": NOW - DAY}, True, True, None, False),
        ({"id": "x", "at": NOW - DAY, "asked": NOW - DAY}, True, True, None, True),
        ({"id": "x", "at": NOW - 2 * DAY, "asked": NOW - 3599}, True, True, None, False),
        ({"id": "x", "at": NOW - 2 * DAY, "asked": NOW - 3600}, True, True, None, True),
        ({"id": "x", "at": NOW + 9 * DAY, "asked": 0}, True, True, None, True),  # the clock was wrong
        ({"id": None, "at": NOW, "asked": 0}, True, True, None, True),  # a load that was cut off
        ({}, False, False, None, False),
        ({}, False, False, "y", True),
        ({"id": "x", "asked": NOW - 60}, False, False, "y", True),
        ({"id": "x", "asked": NOW - 59}, False, False, "y", False),
        ({"id": "x", "at": NOW - 9 * DAY, "asked": 0}, False, False, "x", False),
    ],
)
def test_when_a_list_is_due(state, active, online, theirs, expected):
    assert blocklist.due(state, NOW, active, online, theirs) is expected


@pytest.mark.parametrize("active", [True, False])
def test_one_on_the_disk_is_read_again_without_the_internet(active):
    for state, expected in (
        ({"id": None, "asked": NOW - 300}, True),
        ({"asked": NOW - 299}, False),
        ({"id": "x"}, False),
    ):
        state = {"at": NOW, **state}
        assert blocklist.due(state, NOW, active, online=False, kept=True) is expected
        assert blocklist.due(state, NOW, active, online=False) is False


def test_what_counts_as_being_on_the_disk(place):
    assert not blocklist.kept(place.root)
    place.list.renew(active=True)
    assert blocklist.kept(place.root)
    place.list.file.replace(place.list.last)
    assert blocklist.kept(place.root)


# ---- getting it


def test_the_active_router_gets_the_list(place):
    assert place.list.renew(active=True) is None
    assert place.used == sorted(MANY)
    assert place.asked == [("unbound-control", "auth_zone_reload", dns.LIST_ZONE)]
    assert place.loading == [True]  # so that it does not look like a fault
    assert not health.loading(time.time(), place.root / health.LOADING.lstrip("/"))
    state = place.list.state()
    assert (state["names"], state["at"], state["problem"]) == (len(MANY), NOW, None)
    assert blocklist.there(place.root) == state["id"]


def test_the_same_list_is_not_loaded_again(place):
    place.list.renew(active=True)
    place.now += DAY
    assert place.list.renew(active=True) is None
    assert len(place.asked) == 1
    assert place.list.state()["at"] == NOW + DAY


@pytest.mark.parametrize(
    "text, problem",
    [
        (Useless("no-answer"), "no-answer"),
        ("<html>Sign in to this Wi-Fi</html>", "too-small"),
        (published(MANY[:10]), "too-small"),
    ],
)
def test_the_last_good_list_stays(place, text, problem):
    place.list.renew(active=True)
    before, state = place.used, place.list.state()
    place.text, place.now = text, NOW + DAY
    assert place.list.renew(active=True) == problem
    assert place.used == before
    assert len(place.asked) == 1
    after = place.list.state()
    assert after == {**state, "asked": NOW + DAY, "problem": problem}  # `at` too, so it is tried again soon


def test_a_list_that_the_dns_server_refuses_is_replaced_by_the_last_one(place):
    place.text = published([f"x{n}" for n in MANY])
    place.list.renew(active=True)
    before = place.used
    place.text, place.accepts = published(MANY), False
    assert place.list.renew(active=True) == "not-loaded"
    assert place.used == before
    assert len(place.asked) == 3  # the first one, the bad one, and the first one again
    assert place.list.state()["id"] == blocklist.identity(before)


class PowerCut(BaseException):
    pass


@pytest.fixture
def cut_after(monkeypatch):
    """Everything stops at the given step: a change on the disk, or a question to Unbound."""
    left = [None]

    def step(real):
        def count(*args, **more):
            if left[0] is not None:
                left[0] -= 1
                if left[0] < 0:
                    raise PowerCut
            return real(*args, **more)

        return count

    for holder, name in ((blocklist, "write"), (blocklist.os, "link"), (Path, "unlink"), (Path, "replace")):
        monkeypatch.setattr(holder, name, step(getattr(holder, name)))
    monkeypatch.setattr(Blocklist, "read", step(Blocklist.read))

    def start(steps):
        left[0] = steps

    return start


GOOD_ONES = sorted(f"x{n}" for n in MANY)


@pytest.mark.parametrize("accepts", [True, False])
def test_a_power_cut_at_any_step_loses_no_list(tmp_path, raw, cut_after, accepts):
    for steps in range(100):
        place = Place(tmp_path / str(steps), raw)
        place.text = published(GOOD_ONES)
        place.list.renew(active=True)
        place.text, place.accepts = published(MANY), accepts
        cut_after(steps)
        try:
            place.list.renew(active=True)
        except PowerCut:
            done = False
        else:
            done = True
        cut_after(None)
        # the power is back, and nobody has the list on the internet
        place.text = Useless("no-answer")
        place.list.renew(active=True)
        assert place.used in ((GOOD_ONES, sorted(MANY)) if accepts else (GOOD_ONES,)), steps
        assert place.list.state()["id"] == blocklist.identity(place.used), steps
        assert place.list.state()["names"] == len(place.used)
        # and the next list is one that Unbound refuses
        last, place.text = place.used, published([*MANY, "new.example"])
        place.accepts, place.refuses = False, "new.example"
        assert place.list.renew(active=True) == "not-loaded", steps
        assert (place.used, place.list.state()["id"]) == (last, blocklist.identity(last)), steps
        if done:
            break
    assert done
    assert steps > 5


def test_going_back_leaves_no_file_behind(place):
    """After a power cut right after the second name was made, both names are one file, and rename(2) does nothing."""
    place.list.renew(active=True)
    place.list.last.hardlink_to(place.list.file)
    place.list.keep(id=None)
    assert place.list.renew(active=True) is None
    assert {p.name for p in place.list.file.parent.iterdir()} <= {place.list.file.name, place.list.last.name}


def test_a_file_that_was_never_accepted_is_not_the_last_good_one(place):
    place.list.file.parent.mkdir(parents=True)
    place.list.file.write_text(published(["ad0.example"]))
    place.accepts = False
    assert place.list.renew(active=True) == "not-loaded"
    assert not place.list.file.exists()


def test_a_list_that_nobody_wrote_down_is_used_if_it_is_accepted(place):
    """The power failed after the first one was loaded. The page needs to know how many names and from when."""
    place.list.file.parent.mkdir(parents=True)
    place.list.file.write_text(published(["left.example"]))
    place.text = Useless("no-answer")
    assert place.list.renew(active=True) is None
    state = place.list.state()
    assert (state["id"], state["names"]) == (blocklist.identity(["left.example"]), 1)
    assert state["at"] > 0


def test_the_last_good_list_outlives_any_number_of_refusals(place):
    """Unbound may refuse the last one too, for example because it does not run."""
    place.text = published(GOOD_ONES)
    place.list.renew(active=True)
    run, place.text = place.list.run, published(MANY)
    place.list.run = lambda *command, seconds: SimpleNamespace(returncode=1)
    for _ in range(3):
        assert place.list.renew(active=True) == "not-loaded"
        assert place.list.state()["id"] is None  # nobody knows what Unbound has
        assert place.list.why("xad1.example")["by"] is None
        assert place.used == GOOD_ONES  # what it finds when it starts again
    place.list.run = run
    assert place.list.renew(active=True) is None  # first the one that is there, without asking the internet
    assert place.used == GOOD_ONES
    assert place.list.why("xad1.example")["by"] == "list"
    assert place.list.renew(active=True) is None
    assert place.used == sorted(MANY)
    assert not place.list.last.exists()


def test_both_reads_have_one_end(place, monkeypatch):
    """So that a real fault of the DNS server is hidden for a minute at most."""
    ends, real = [], health.dns_is_loading
    monkeypatch.setattr(health, "dns_is_loading", lambda seconds, root: ends.append(seconds) or real(seconds, root))
    place.accepts = False
    place.list.renew(active=True)
    assert (len(place.asked), place.loading, ends) == (2, [True, True], [blocklist.LOAD_SECONDS])


def test_a_full_disk_leaves_the_list_in_use(place, monkeypatch):
    place.list.renew(active=True)
    before, state, real = place.used, place.list.state(), blocklist.write

    def write(path, data):
        if path == place.list.file:
            raise OSError(28, "No space left on device")
        real(path, data)

    monkeypatch.setattr(blocklist, "write", write)
    place.text = published([f"x{n}" for n in MANY])
    assert place.list.renew(active=True) == "not-saved"
    assert (place.used, place.list.state()["id"]) == (before, state["id"])

    def nothing(path, data):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(blocklist, "write", nothing)
    assert place.list.renew(active=True) == "not-saved"


def test_two_at_once_do_not_get_in_each_others_way(place):
    def fetch():
        assert place.list.renew(active=True) == "busy"
        return published(MANY)

    place.list.fetch = fetch
    assert place.list.renew(active=True) is None


def test_a_list_file_that_is_gone_is_written_again(place):
    place.list.renew(active=True)
    place.list.file.unlink()
    assert place.list.renew(active=True) is None
    assert place.used == sorted(MANY)


def test_the_first_list_may_be_refused_too(place):
    place.accepts = False
    place.run_before = place.list.run
    place.list.run = lambda *command, seconds: SimpleNamespace(returncode=1)
    assert place.list.renew(active=True) == "not-loaded"
    assert not place.list.file.exists()
    assert place.list.state().get("id") is None


def test_the_other_router_copies_it(place, tmp_path, raw):
    place.list.renew(active=True)
    other = Place(tmp_path / "other", raw)
    other.theirs, other.now = json.loads(json.dumps(place.list.give())), NOW + 5
    assert other.list.renew(active=False) is None
    assert other.used == place.used
    assert other.list.state()["id"] == place.list.state()["id"]
    assert other.list.state()["at"] == NOW  # when it was made, not when it was copied
    other.theirs["at"] = NOW + 9 * DAY  # its clock is wrong
    other.list.renew(active=False)
    assert other.list.state()["at"] == other.now


GOOD = blocklist.pack(sorted(MANY))


@pytest.mark.parametrize(
    "names, problem",
    [
        (blocklist.pack([*MANY, "b.example CNAME evil."]), "damaged"),
        (blocklist.pack([*MANY, "$INCLUDE"]), "damaged"),
        (blocklist.pack([*MANY, "A.example"]), "damaged"),
        (blocklist.pack([]), "damaged"),
        (blocklist.pack(MANY[:-1]), "too-small"),
        ("?", "damaged"),
        ("aGk=", "damaged"),
        (GOOD[: len(GOOD) // 8 * 4], "damaged"),
        (GOOD, None),
    ],
    # a packed list has the time in it
    ids=["record", "include", "capitals", "empty", "small", "no-base64", "no-gzip", "cut", "good"],
)
def test_a_copy_that_is_damaged_is_not_used(place, names, problem):
    place.theirs = {"names": names, "at": NOW}
    assert place.list.renew(active=False) == problem
    assert place.list.file.exists() is (problem is None)


@pytest.mark.parametrize(
    "theirs, problem",
    [
        (None, "no-answer"),
        ({}, "damaged"),
        ([], "damaged"),
        ({"at": 1}, "damaged"),
        ({"names": GOOD}, "damaged"),
        ({"names": GOOD, "at": "1 3600\ncom CNAME ."}, "damaged"),  # it is written into the zone
        ({"names": GOOD, "at": True}, "damaged"),
        ({"names": GOOD, "at": -1}, "damaged"),
    ],
)
def test_without_a_good_copy_nothing_changes(place, theirs, problem):
    place.theirs = theirs
    assert place.list.renew(active=False) == problem
    assert place.asked == []


def test_a_copy_cannot_fill_the_memory(place, monkeypatch):
    monkeypatch.setattr(blocklist, "LARGEST", 1000)
    place.theirs = {"names": GOOD, "at": NOW}
    assert place.list.renew(active=False) == "damaged"


class Answer(io.BytesIO):
    url = settings.LIST_URL

    def __init__(self, data, length=None):
        super().__init__(data)
        self.headers = {"Content-Length": str(length)} if length else {}


class Breaks(Answer):
    def read1(self, _):
        raise http.client.IncompleteRead(b"")


@pytest.mark.parametrize(
    "answer, problem",
    [
        (Answer(b"a CNAME ."), None),
        (Answer(b"a CNAME .", 9), None),
        (Answer(b"a CNAME .", 18), "cut-off"),
        (Answer(b"a CNAME .", "many"), "cut-off"),
        (Answer(b"x" * 101), "too-large"),
        (Breaks(b""), "no-answer"),
        (urllib.error.URLError("no way there"), "no-answer"),
        (urllib.error.HTTPError(settings.LIST_URL, 500, "", {}, None), "no-answer"),
        (TimeoutError(), "no-answer"),
    ],
)
def test_downloading(monkeypatch, answer, problem):
    def opened(request):
        assert request.full_url == settings.LIST_URL
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(blocklist, "LARGEST", 100)
    monkeypatch.setattr(download, "opened", opened)
    with pytest.raises(Useless, match=problem) if problem else contextlib.nullcontext():
        assert blocklist.fetch() == "a CNAME ."


def test_a_file_that_is_not_text_arrives_unchanged(monkeypatch):
    data = bytes(range(256))
    monkeypatch.setattr(download, "opened", lambda *_, **__: Answer(data))
    assert download.fetch_bytes(settings.LIST_URL, 256) == data


def test_a_server_that_never_ends_is_given_up(monkeypatch):
    times = iter([0, 1, download.FETCH_SECONDS + 1])
    monkeypatch.setattr(download, "opened", lambda *_, **__: Answer(b"x" * 200_000))
    with pytest.raises(Useless, match="no-answer"):
        download.fetch("https://list.example", 10**9, clock=lambda: next(times))


def test_a_server_that_is_very_slow_is_given_up(monkeypatch):
    """A real one on this computer. It sends one byte at a time, and would need years."""
    done = threading.Event()

    class Slow(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            with contextlib.suppress(OSError):
                while not done.wait(0.01):
                    self.wfile.write(b";")

        def log_message(self, *_):
            pass

    def opened(_):
        return urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}", timeout=5)

    monkeypatch.setattr(download, "opened", opened)
    monkeypatch.setattr(download, "FETCH_SECONDS", 0.2)
    with HTTPServer(("127.0.0.1", 0), Slow) as server:
        threading.Thread(target=server.handle_request, daemon=True).start()
        stop = threading.Timer(5, done.set)  # so that a wrong program fails here and does not hang
        stop.start()
        began = time.monotonic()
        with pytest.raises(Useless, match="no-answer"):
            blocklist.fetch()
        took = time.monotonic() - began
        stop.cancel()
        done.set()
    assert took < 4


@pytest.mark.parametrize("scheme, problem", [("https", None), ("http", "not-private"), ("ftp", "not-private")])
def test_a_list_can_be_sent_elsewhere_but_only_over_https(monkeypatch, scheme, problem):
    """A place in between without HTTPS is enough to be sent anywhere, so not even that one is asked."""
    asked = []

    def says(request, status, content, **headers):
        about = email.message.Message()
        for name, value in headers.items():
            about[name] = value
        answer = urllib.response.addinfourl(io.BytesIO(content), about, request.full_url, status)
        answer.msg = ""
        return answer

    def sent_on(self, request):
        asked.append(request.full_url)
        if request.full_url != settings.LIST_URL:
            return says(request, 200, b"a CNAME .")
        return says(request, 302, b"", Location=f"{scheme}://small.example/list")

    class Handler(urllib.request.HTTPSHandler):
        https_open = sent_on

    monkeypatch.setattr(download, "handler", lambda: Handler)
    monkeypatch.setattr(urllib.request.HTTPHandler, "http_open", sent_on)
    with pytest.raises(Useless, match=problem) if problem else contextlib.nullcontext():
        assert blocklist.fetch() == "a CNAME ."
    assert asked == [settings.LIST_URL, *([] if problem else ["https://small.example/list"])]


def test_a_list_without_https_is_not_asked_for(monkeypatch):
    monkeypatch.setattr(download, "opened", lambda _: pytest.fail("asked"))
    with pytest.raises(Useless, match="not-private"):
        download.fetch("http://list.example", 100)


# ---- who decides about a name


def test_who_decides(tmp_path, raw):
    raw["dns"]["blocking"] = {"allow": ["good.ad1.example"], "block": ["mine.example", "ad3.example"]}
    place = Place(tmp_path, raw)
    place.list.renew(active=True)
    found = {
        "ad1.example": ("list", "ad1.example"),
        "x.y.ad1.example": ("list", "ad1.example"),
        "good.ad1.example": ("allow", "good.ad1.example"),
        "a.good.ad1.example": ("allow", "good.ad1.example"),
        "www.mine.example": ("block", "mine.example"),
        "ad3.example": ("block", "ad3.example"),
        "notmine.example": (None, None),
        "example": (None, None),
        "small.oisd.nl": ("always", "small.oisd.nl"),
        "9.10.10.10.in-addr.arpa": ("always", "10.10.10.in-addr.arpa"),
        f"tv.{settings.check(raw).domain}": ("always", settings.check(raw).domain),
    }
    assert {name: tuple(place.list.why(name).values()) for name in found} == found


@pytest.mark.parametrize("on", [True, False])
def test_a_local_record_comes_before_all_lists(tmp_path, raw, on):
    raw["dns"]["blocking"] = {"enabled": on, "block": ["mine.example"]}
    raw["dns"]["names"] = [{"name": "*.a.mine.example", "address": "10.10.10.9"}]
    assert Place(tmp_path, raw).list.why("x.a.mine.example") == {"by": "record", "name": "*.a.mine.example"}


def test_what_the_router_needs_from_the_internet_is_never_blocked(tmp_path, raw):
    """A list may name anything, also by mistake."""
    raw["dns"]["blocking"] = {"block": ["deb.debian.org"]}
    raw["dns_provider"] = {"service": "cloudflare"}
    raw["attackers"] = {"link": "https://list.example.com/all.txt", "dshield": False}
    raw["time"] = {"servers": ["ntp.example.com"]}
    raw["email"] = {"enabled": True, "provider": "smtp.example.com:587"}
    place = Place(tmp_path, raw)
    hosts = ["deb.debian.org", "api.cloudflare.com", "list.example.com", "www.spamhaus.org", "ntp.example.com"]
    hosts.append("smtp.example.com")
    assert {place.list.why(name)["by"] for name in hosts} == {"always"}
    assert place.list.why("feeds.dshield.org")["by"] is None  # it is not asked
    allowed = generate.files(settings.check(raw), "a")[dns.ALLOW_FILE]
    assert all(f"\n{name} CNAME rpz-passthru.\n" in allowed for name in hosts)


def test_a_host_without_a_dot_does_not_allow_everything_below_its_name(raw):
    raw["email"] = {"enabled": True, "provider": "cloud:587"}
    assert "cloud" not in dns.always_allowed(settings.check(raw))


def test_without_the_list_only_the_names_of_ones_own_are_blocked(tmp_path, raw):
    raw["dns"]["blocking"] = {"enabled": False, "allow": ["good.mine.example"], "block": ["mine.example"]}
    place = Place(tmp_path, raw)
    found = {name: place.list.why(name)["by"] for name in ("www.mine.example", "good.mine.example", "ad1.example")}
    assert found == {"www.mine.example": "block", "good.mine.example": "allow", "ad1.example": None}
    files = generate.files(settings.check(raw), "a")
    assert set(dns.ZONES) <= set(files)
    conf = files["/etc/unbound/unbound.conf.d/routemox.conf"]
    assert re.findall(r"^  name: (\S+-?)$", conf.split("\nrpz:\n", 1)[1], re.M) == [dns.ALLOW_ZONE, dns.BLOCK_ZONE]
    assert dns.LIST_FILE not in conf


def test_nothing_is_blocked_when_it_is_off(tmp_path, raw):
    raw["dns"]["blocking"] = {"enabled": False, "allow": ["mine.example"]}
    place = Place(tmp_path, raw)
    assert place.list.why("mine.example") == {"by": None, "name": None}
    files = generate.files(settings.check(raw), "a")
    assert not set(dns.ZONES) & set(files)
    assert "rpz" not in files["/etc/unbound/unbound.conf.d/routemox.conf"]


def test_the_zones_are_asked_in_order_and_can_only_block(raw):
    """The first one that fits counts. An allowed name ends the search."""
    raw["dns"]["blocking"] = {"allow": ["Good.example"], "block": ["mine.example"]}
    site = settings.check(raw)
    files = generate.files(site, "a")
    policies = files["/etc/unbound/unbound.conf.d/routemox.conf"].split("\nrpz:\n")[1:]
    assert [re.search(r"name: (\S+)", p)[1] for p in policies] == [dns.ALLOW_ZONE, dns.BLOCK_ZONE, dns.LIST_ZONE]
    assert [re.search(r"override: (\S+)", p) is not None for p in policies] == [False, True, True]
    allowed = files[dns.ALLOW_FILE]
    for name in (site.domain, "10.10.10.in-addr.arpa", "small.oisd.nl", "good.example", "*.good.example"):
        assert f"\n{name} CNAME rpz-passthru.\n" in allowed
    assert blocklist.names(files[dns.BLOCK_FILE]) == ["mine.example"]


def test_a_name_counts_for_everything_below_it_also_with_a_deeper_one(raw):
    """In a zone, "*.a" says nothing about what is below "b.a" if that is there too (RFC 4592, section 2.2.1)."""
    names = ["big.example", "deep.sub.big.example", "other.example"]
    raw["dns"]["blocking"] = {"allow": names, "block": ["x.example", "a.b.x.example"]}
    files = generate.files(settings.check(raw), "a")
    assert "deep.sub.big.example" not in files[dns.ALLOW_FILE]
    assert "\n*.big.example CNAME" in files[dns.ALLOW_FILE]
    assert "a.b.x.example" not in files[dns.BLOCK_FILE]
