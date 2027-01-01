"""Email about what happened, with a small mail server on this machine."""

import contextlib
import email
import email.policy
import json
import re
import socketserver
import ssl
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import load

from routemox import alerts, change, event_text, settings, timeline

NOW = 1_800_000_000
ON = {"enabled": True, "to": ["me@example.com", "you@example.com"]}


# ---- a mail server


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    folder = tmp_path_factory.mktemp("tls")
    new = ("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2")
    about = ("-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost")
    files = ("-keyout", "mail.key", "-out", "mail.crt")
    subprocess.run(("openssl", *new, *about, *files), cwd=folder, check=True, capture_output=True)  # noqa: S603, S607
    return folder


class Provider(socketserver.ThreadingTCPServer):
    """answers: what it says instead of the usual, by the first word of what the client says. "cut": it hangs up."""

    daemon_threads = allow_reuse_address = True

    def __init__(self, folder, encrypted=False):
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(folder / "mail.crt", folder / "mail.key")
        self.encrypted, self.answers, self.mails, self.clear = encrypted, {}, [], []
        self.quiet, self.refuses, self.slow, self.raw = threading.Event(), None, 0, []
        self.offers = ["STARTTLS", "AUTH PLAIN"]
        super().__init__(("127.0.0.1", 0), Session)


class Session(socketserver.StreamRequestHandler):
    def handle(self):
        self.secret = self.server.encrypted
        if self.secret:
            self.encrypt()
        self.say("220 here")
        while said := self.rfile.readline().decode().strip():
            word = said.split(" ")[0].upper()
            if not self.secret:
                self.server.clear.append(word)
            answer = self.server.answers.get("EHLO2" if word == "EHLO" and self.secret else word)
            if isinstance(answer, list):  # one after the other
                answer = answer.pop(0)
            if answer == "cut":
                return
            if answer == "silent":
                self.server.quiet.wait(5)
                return
            if answer:
                self.say(answer)
            elif word == "EHLO":
                offers = [o for o in self.server.offers if o != "STARTTLS" or not self.secret]
                self.say("\r\n".join([f"250-{o}" for o in ["here", *offers]] + ["250 8BITMIME"]))
            elif word == "STARTTLS":
                self.say("220 go")
                self.encrypt()
                self.secret = True
            elif word == "RCPT" and self.server.refuses and self.server.refuses in said:
                self.say("550 nobody")
            elif word == "DATA":
                self.say("354 go")
                data = b"".join(iter(self.rfile.readline, b".\r\n"))
                self.server.raw.append(data)
                data = re.sub(rb"(?m)^\.", b"", data)  # RFC 5321, section 4.5.2
                self.server.mails.append(email.message_from_bytes(data, policy=email.policy.default))
                time.sleep(self.server.slow)
                if self.server.answers.get("END") == "cut":
                    return
                self.say(self.server.answers.get("END", "250 taken"))
            else:
                self.say({"AUTH": "235 welcome", "QUIT": "221 bye"}.get(word, "250 fine"))

    def say(self, words):
        self.wfile.write(words.encode() + b"\r\n")

    def encrypt(self):
        self.connection = self.server.tls.wrap_socket(self.connection, server_side=True)
        self.rfile, self.wfile = self.connection.makefile("rb"), self.connection.makefile("wb", 0)

    def finish(self):
        self.connection.close()


@pytest.fixture
def provider(certificate, monkeypatch):
    real = ssl.create_default_context
    monkeypatch.setattr(alerts.ssl, "create_default_context", lambda: real(cafile=certificate / "mail.crt"))
    made = []

    def start(encrypted=False):
        server = Provider(certificate, encrypted)
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        made.append(server)
        return server

    yield start
    for server in made:
        server.quiet.set()
        server.shutdown()
        server.server_close()


@pytest.fixture
def account(provider, raw, tmp_path):
    """A site whose provider is that server, and the folder with the login."""

    def make(encrypted=False, user="routers@example.com", **more):
        server = provider(encrypted)
        site = load({**raw, "email": {"provider": "localhost:587", "alerts": {**ON, **more}}})
        port = server.server_address[1]
        site = SimpleNamespace(alerts=site.alerts, domain=site.domain, email_provider=("localhost", port))
        (tmp_path / "secrets").mkdir()
        (tmp_path / change.EMAIL_LOGIN).write_text(f"[localhost]:{port} {user}:pass:word\n")
        return server, site, tmp_path

    return make


def letter(site, text="x"):
    return lambda sender: alerts.message(site, "a", sender, text, [text], "1")


def trouble(site, folder):
    with pytest.raises(alerts.Trouble) as caught:
        alerts.test(site, "a", folder)
    assert caught.value.code in alerts.WORDS
    return caught.value


def test_a_mail_arrives_encrypted_and_signed_in(account):
    server, site, folder = account()
    alerts.test(site, "a", folder)
    [mail] = server.mails
    assert (mail["To"], mail["From"].addresses[0].addr_spec) == (", ".join(ON["to"]), "routers@example.com")
    assert mail["Auto-Submitted"] == "auto-generated"
    assert mail["Date"].datetime.tzinfo
    assert set(server.clear) == {"EHLO", "STARTTLS"}


def from_the_start(site, folder, monkeypatch):
    real, port = alerts.smtplib.SMTP_SSL, site.email_provider[1]
    monkeypatch.setattr(alerts.smtplib, "SMTP_SSL", lambda host, _, me, **more: real(host, port, me, **more))
    site.email_provider = ("localhost", 465)
    (folder / change.EMAIL_LOGIN).write_text("[localhost]:465 me:x\n")


def test_with_tls_from_the_start(account, monkeypatch):
    server, site, folder = account(encrypted=True)
    from_the_start(site, folder, monkeypatch)
    alerts.test(site, "a", folder)
    assert (len(server.mails), server.clear) == (1, [])


@pytest.mark.parametrize(
    ("user", "sender", "used"),
    [
        ("apikey", None, "me@example.com"),
        ("a@example.com", None, "a@example.com"),
        ("x", "b@example.com", "b@example.com"),
    ],
)
def test_whose_address_is_the_sender(account, user, sender, used):
    server, site, folder = account(user=user, **({"sender": sender} if sender else {}))
    alerts.test(site, "a", folder)
    assert server.mails[0]["From"].addresses[0].addr_spec == used


@pytest.mark.parametrize(
    ("answers", "code", "wait"),
    [
        ({"AUTH": "535 no"}, "login-refused", alerts.REFUSED_SECONDS),
        ({"AUTH": "454 later"}, "login-refused", alerts.LATER_SECONDS),
        ({"MAIL": "553 not yours"}, "sender-refused", alerts.REFUSED_SECONDS),
        ({"RCPT": "550 nobody"}, "recipient-refused", alerts.REFUSED_SECONDS),
        ({"RCPT": "450 greylisted"}, "recipient-refused", alerts.LATER_SECONDS),
        ({"DATA": "554 no"}, "mail-refused", alerts.REFUSED_SECONDS),
        ({"END": "554 spam"}, "mail-refused", alerts.REFUSED_SECONDS),
        ({"END": "451 later"}, "mail-refused", alerts.LATER_SECONDS),
        ({"END": "cut"}, "no-answer", alerts.AGAIN_SECONDS),
        ({"END": "what?"}, "no-answer", alerts.AGAIN_SECONDS),  # the provider may have the mail
        ({"END": "354 go"}, "no-answer", alerts.AGAIN_SECONDS),
        ({"DATA": "250 fine"}, "mail-refused", alerts.REFUSED_SECONDS),  # it never got the text
        ({"AUTH": "cut"}, "login-refused", alerts.REFUSED_SECONDS),  # some hang up after a wrong password
        ({"EHLO": "cut"}, "no-answer", alerts.AGAIN_SECONDS),
        ({"STARTTLS": "454 not now"}, "no-tls", alerts.LATER_SECONDS),
    ],
)
def test_what_can_go_wrong(account, answers, code, wait):
    server, site, folder = account()
    server.answers = answers
    found = trouble(site, folder)
    assert (found.code, found.wait) == (code, wait)
    if code != "no-answer" and "cut" not in answers.values():
        assert [found.said] == list(answers.values())  # the provider's own words


def test_the_addresses_that_were_refused(account):
    server, site, folder = account()
    server.refuses = "you@example.com"
    assert alerts.test(site, "a", folder) == ["you@example.com"]
    assert len(server.mails) == 1


def test_a_test_ends_before_the_page_gives_up(account, monkeypatch):
    server, site, folder = account()
    page = (Path(alerts.__file__).parent / "web/static/server.js").read_text()
    waits = int(re.search(r"AbortSignal\.timeout\((\d+)\)", page)[1]) / 1000
    assert alerts.TEST_SECONDS <= waits - 5
    monkeypatch.setattr(alerts, "TEST_SECONDS", 0.2)
    server.answers = {"EHLO": "silent"}
    began = time.monotonic()
    assert trouble(site, folder).code == "no-answer"
    assert time.monotonic() - began < 2


def test_only_the_answer_that_a_mail_was_taken_may_take_minutes(account, monkeypatch):
    server, site, folder = account()
    monkeypatch.setattr(alerts, "TIMEOUT_SECONDS", 0.3)
    server.answers, began = {"EHLO": "silent"}, time.monotonic()
    with pytest.raises(alerts.Trouble):
        alerts.deliver(site, "a", folder, letter(site))
    assert time.monotonic() - began < 2
    server.answers, server.slow = {}, 0.6
    alerts.deliver(site, "a", folder, letter(site))
    assert len(server.mails) == 1
    with pytest.raises(alerts.Trouble):
        alerts.deliver(site, "a", folder, letter(site), patience=0.1)
    assert alerts.TAKEN_SECONDS >= 600


@pytest.mark.parametrize("answer", ["cut", "554 no"])
@pytest.mark.parametrize("word", ["MAIL", "RCPT", "DATA"])
def test_a_mail_whose_text_was_not_sent_yet_did_not_begin(account, word, answer):
    server, site, folder = account()
    server.answers, told = {word: answer}, []
    with pytest.raises(alerts.Trouble) as caught:
        alerts.deliver(site, "a", folder, letter(site), before=lambda: told.append(1))
    assert (caught.value.code == "no-answer", told) == (answer == "cut", [])


@pytest.mark.parametrize("word", ["RCPT", "QUIT"])
def test_no_other_answer_may_take_so_long(account, monkeypatch, word):
    server, site, folder = account()
    monkeypatch.setattr(alerts, "TIMEOUT_SECONDS", 0.3)
    server.answers, began = {word: "silent"}, time.monotonic()
    with contextlib.suppress(alerts.Trouble):
        alerts.deliver(site, "a", folder, letter(site), patience=600)
    assert time.monotonic() - began < 2


@pytest.mark.parametrize("words", [{"AUTH": "silent"}, {"EHLO2": "cut"}])
def test_silence_during_the_login_is_not_a_wrong_password(account, monkeypatch, words):
    server, site, folder = account()
    monkeypatch.setattr(alerts, "TIMEOUT_SECONDS", 0.3)
    server.answers = words
    assert trouble(site, folder).code == "no-answer"


@pytest.mark.parametrize(("first", "wait"), [("535 no", alerts.REFUSED_SECONDS), ("454 later", alerts.LATER_SECONDS)])
@pytest.mark.parametrize("then", ["silent", "cut"])
def test_a_refused_login_counts_though_the_next_method_gets_no_answer(account, monkeypatch, first, wait, then):
    server, site, folder = account()
    monkeypatch.setattr(alerts, "TIMEOUT_SECONDS", 0.3)
    server.offers = ["STARTTLS", "AUTH PLAIN LOGIN"]
    server.answers = {"AUTH": [first, then]}
    found = trouble(site, folder)
    assert (found.code, found.wait, found.said) == ("login-refused", wait, first)


def test_the_second_method_may_be_the_one_that_works(account):
    server, site, folder = account()
    server.offers = ["STARTTLS", "AUTH PLAIN LOGIN"]
    server.answers = {"AUTH": ["504 not this one", "235 welcome"]}
    assert alerts.test(site, "a", folder) == []


@pytest.mark.parametrize("answers", [{"MAIL": "259 x"}, {"RCPT": "251 forwarded"}, {"END": "251 x"}])
def test_every_code_that_starts_with_a_2_is_a_yes(account, answers):
    server, site, folder = account()
    server.answers = answers
    assert alerts.test(site, "a", folder) == []
    assert len(server.mails) == 1


def test_each_line_ends_the_way_mail_needs(account):
    server, site, folder = account()
    alerts.deliver(site, "a", folder, letter(site))
    [raw] = server.raw
    assert raw.count(b"\n") == raw.count(b"\r") == raw.count(b"\r\n") > 5  # RFC 5321, section 2.3.8


def test_a_line_that_is_a_period_does_not_end_the_text(account):
    server, site, folder = account()
    make = lambda sender: alerts.message(site, "a", sender, "x", ["one", ".", "..two", "three"], "1")  # noqa: E731
    alerts.deliver(site, "a", folder, make)
    [mail] = server.mails
    assert mail.get_content().splitlines()[:4] == ["one", ".", "..two", "three"]


def test_what_is_told_about_a_mail_on_its_way(account):
    server, site, folder = account()
    told = []
    more = {
        "before": lambda: told.append(len(server.mails)),
        "taken": lambda missing: told.append((len(server.mails), missing)),
    }
    alerts.deliver(site, "a", folder, letter(site), **more)
    assert told == [0, (1, {})]
    server.answers = {"END": "cut"}
    with pytest.raises(alerts.Trouble):
        alerts.deliver(site, "a", folder, letter(site), **more)
    assert told[2:] == [1]


def test_only_ascii_goes_out_whatever_a_name_has(account):
    server, site, folder = account()
    alerts.deliver(site, "a", folder, letter(site, "Zoë’s phone " * 200))
    [mail] = server.mails
    assert "Zoë’s" in mail.get_content()
    assert mail["Content-Transfer-Encoding"] == "quoted-printable"
    assert len(mail["Subject"]) <= alerts.SUBJECT_LENGTH


@pytest.mark.parametrize("password", ["päss", "x"])
def test_a_mistake_of_our_own_does_not_show_the_password(account, capsys, monkeypatch, password):
    server, site, folder = account()
    port = site.email_provider[1]
    (folder / change.EMAIL_LOGIN).write_text(f"[localhost]:{port} me:{password}\n")
    if password == "x":  # noqa: S105
        monkeypatch.setattr(alerts, "message", lambda *_: 1 / 0)
    assert trouble(site, folder).code == "failed"
    assert "\\x" not in capsys.readouterr().out


def test_a_mail_that_was_taken_counts_whatever_comes_after_it(account):
    server, site, folder = account()
    server.answers = {"QUIT": "cut"}
    alerts.test(site, "a", folder)
    assert len(server.mails) == 1


def test_the_password_is_never_sent_in_the_clear(account, provider):
    server, site, folder = account()
    server.offers.remove("STARTTLS")
    assert trouble(site, folder).code == "no-tls"
    assert "AUTH" not in server.clear


@pytest.mark.parametrize("encrypted", [False, True])
def test_a_server_that_cannot_prove_its_name_gets_nothing(account, monkeypatch, encrypted):
    server, site, folder = account(encrypted=encrypted)
    if encrypted:
        from_the_start(site, folder, monkeypatch)
    real = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # that knows no certificates
    monkeypatch.setattr(alerts.ssl, "create_default_context", lambda: real)
    assert trouble(site, folder).code == "bad-certificate"
    assert set(server.clear) == (set() if encrypted else {"EHLO", "STARTTLS"})


def test_nobody_there(account, provider):
    server, site, folder = account()
    server.shutdown()
    server.server_close()
    assert trouble(site, folder).code == "no-answer"


@pytest.mark.parametrize("text", [None, "[other.example]:587 me:x\n"])
def test_without_a_login_for_this_provider(account, text):
    server, site, folder = account()
    (folder / change.EMAIL_LOGIN).unlink()
    if text:
        (folder / change.EMAIL_LOGIN).write_text(text)
    assert trouble(site, folder).code == "no-login"
    assert server.clear == []


# ---- what is mailed, and when


class Post:
    """Alerts of one router. `took`: the numbers of the events in each mail that the provider took."""

    def __init__(self, folder, **more):
        self.folder, self.now, self.took, self.ids, self.fails = folder, NOW, [], [], None
        self.sent = []
        self.missing, self.dies, self.lasts = [], None, 0
        self.site = SimpleNamespace(
            domain="home.arpa", alerts=settings.Alerts(("me@example.com",), None, ("failover", "fault"))
        )
        self.log = timeline.Log(folder / "events/a.jsonl")
        self.start(**more)

    def start(self, **more):
        if more:
            self.site.alerts = settings.Alerts(**{**vars(self.site.alerts), **more})
        self.alerts = alerts.Alerts("a", self.site, self.folder, self.folder, self.deliver, lambda: self.now)
        self.wait(0)
        return self

    def happens(self, kind="active", **more):
        n = max(self.now * 1000, self.log.newest + 1)
        self.log.add({"n": n, "at": n, "kind": kind, **more})
        return n

    def deliver(self, site, router, folder, make, before, taken):
        mail = make("me@example.com")
        if self.fails and not self.fails.late:
            raise self.fails
        before()
        self.ids.append(mail["Message-ID"])
        self.sent.append(self.now)
        self.now += self.lasts
        if self.fails:
            raise self.fails
        self.took.append(mail)
        taken(self.missing)
        if self.dies:
            raise self.dies

    def wait(self, seconds):
        for _ in range(0, seconds + 1, alerts.LOOK_SECONDS):
            self.alerts.step(self.now)
            self.now += alerts.LOOK_SECONDS if seconds else 0
        return len(self.took)


def fails(code, wait, late=False):
    made = alerts.Trouble(code, "", wait)
    made.late = late
    return made


@pytest.fixture
def post(tmp_path):
    (tmp_path / "events").mkdir()
    return Post(tmp_path)


def test_what_happens_together_comes_in_one_mail(post):
    post.happens("active")
    assert post.wait(30) == 0
    post.happens("fault", what="dns")
    assert post.wait(40) == 1
    assert post.wait(4000) == 1


def test_a_mail_has_every_event_and_a_subject_on_one_line(post):
    for _ in range(3):
        post.happens("fault", what="dns")
    post.wait(100)
    [mail] = post.took
    lines = mail.get_content().splitlines()
    assert len([one for one in lines if event_text.text({"kind": "fault", "what": "dns", "router": "a"}) in one]) == 3
    assert "\n" not in mail["Subject"]


def test_what_was_not_chosen_is_not_mailed_also_not_later(post):
    post.happens("internet-down", route=True)
    assert post.wait(100) == 0
    post.start(events=("internet",))
    assert post.wait(100) == 0
    post.happens("internet-back", seconds=100)
    assert post.wait(100) == 1


def test_of_devices_only_new_ones(post):
    post.start(events=("device",))
    for kind in ("device-gone", "device-back"):
        post.happens(kind, mac="02:00:00:00:00:01")
    assert post.wait(100) == 0
    post.happens("device-new", mac="02:00:00:00:00:02", name="Zoë\u2019s phone", address="10.0.0.9", network="home")
    assert post.wait(100) == 1


def test_a_used_recovery_code_is_mailed_with_what_happens_to_accounts(post):
    post.start(events=("account",))
    for kind in ("signed-in", "own-password", "recovery-new"):  # as often as somebody likes
        post.happens(kind, name="sam")
    assert post.wait(100) == 0
    post.happens("recovery-used", name="sam")
    assert post.wait(100) == 1


def test_nothing_old_is_mailed_when_alerts_are_turned_on(post):
    for _ in range(2):  # at first, and after they were off
        post.site.alerts = None
        post.alerts.step(post.now)
        post.happens()
        post.wait(100)
        post.site.alerts = settings.Alerts(("me@example.com",), None, ("failover",))
        assert post.start().wait(200) == 0
    post.happens()
    assert post.wait(100) == 1


def test_a_restart_repeats_nothing_and_loses_nothing(post):
    post.happens()
    post.wait(100)
    post.start()
    assert post.wait(200) == 1
    post.happens()
    post.start()
    assert post.wait(200) == 2


def test_at_most_so_many_an_hour_and_the_rest_in_the_next_one(post):
    events = 0
    for _ in range(3600 // 100):
        events += 1
        post.happens()
        post.wait(95)
    assert len(post.took) == alerts.MOST_PER_HOUR
    post.wait(3700)
    mailed = sum(len(re.findall(r"became active", m.get_content())) for m in post.took)
    assert mailed == events
    assert len(post.took) <= 2 * alerts.MOST_PER_HOUR


def test_without_an_answer_it_tries_again_soon_and_says_so_after_a_while(post):
    post.fails = fails("no-answer", alerts.AGAIN_SECONDS)
    post.happens()
    post.wait(300)
    assert post.alerts.problem is None  # an outage, probably
    post.wait(alerts.SILENT_SECONDS)
    assert post.alerts.problem == "no-answer"
    post.fails = None
    assert post.wait(alerts.AGAIN_SECONDS + 5) == 1
    assert post.alerts.problem is None


def test_a_wrong_login_is_not_tried_again_and_again(post, monkeypatch):
    tried = []
    post.fails = fails("login-refused", alerts.REFUSED_SECONDS)
    real = post.deliver
    post.alerts.deliver = lambda *given, **named: (tried.append(post.now), real(*given, **named))
    post.happens()
    post.wait(3000)
    assert (len(tried), post.alerts.problem) == (1, "login-refused")
    (post.folder / "secrets").mkdir()
    (post.folder / change.EMAIL_LOGIN).write_text("a new one")
    post.fails = None
    assert post.wait(5) == 1  # at once
    assert post.alerts.problem is None


def test_a_mistake_of_our_own_is_not_repeated_every_few_seconds(post):
    tried = []

    def broken(*_, **__):
        tried.append(1)
        raise ValueError

    post.alerts.deliver = broken
    post.happens()
    for _ in range(100):
        post.now += alerts.LOOK_SECONDS
        try:
            post.alerts.step(post.now)
        except ValueError:
            continue
    assert (len(tried), post.alerts.problem) == (1, "failed")


@pytest.mark.parametrize("restart", [True, False])
def test_a_mail_that_may_have_arrived_is_sent_again_as_the_same_one(post, restart):
    post.fails = fails("no-answer", alerts.AGAIN_SECONDS, late=True)
    post.happens()
    post.wait(100)
    post.happens()
    if restart:
        post.start()
    post.fails = None
    post.wait(alerts.LATER_SECONDS + 100)
    assert len(post.took) == 2
    assert len(set(post.ids[:-1])) == 1
    assert post.ids[-1] not in post.ids[:-1]


def test_a_mail_that_nobody_confirms_is_not_sent_for_ever(post):
    post.fails = fails("no-answer", alerts.AGAIN_SECONDS, late=True)
    post.happens()
    post.wait(4000)
    assert len(post.ids) == alerts.MOST_UNSURE
    assert len(set(post.ids)) == 1
    assert post.alerts.problem == "unconfirmed"
    post.fails = None
    post.happens()
    post.wait(100)
    assert (len(post.took), post.alerts.problem) == (1, None)


def test_mails_that_nobody_confirms_count_for_the_most_in_an_hour(post):
    post.fails = fails("no-answer", alerts.AGAIN_SECONDS, late=True)
    for _ in range(3600 // 100):
        post.happens()
        post.wait(95)
    assert len(post.ids) == alerts.MOST_PER_HOUR


@pytest.mark.parametrize("code", ["no-tls", "login-refused", "mail-refused"])
def test_a_later_refusal_does_not_make_an_unsure_mail_a_new_one(post, code):
    post.fails = fails("no-answer", alerts.AGAIN_SECONDS, late=True)
    post.happens()
    post.wait(70)
    post.fails = fails(code, alerts.LATER_SECONDS, late=code == "mail-refused")
    post.happens()
    post.wait(700)
    post.fails = None
    post.wait(700)
    [first, *rest] = post.ids
    assert first in rest
    assert post.took[0]["Message-ID"] == first
    assert len(set(post.ids)) == 2  # the second event has a mail of its own


def test_an_unsure_mail_that_is_refused_for_good_goes_out_with_what_came_after_it(post):
    post.fails = fails("no-answer", alerts.AGAIN_SECONDS, late=True)
    post.happens()
    post.wait(70)
    post.fails = fails("mail-refused", alerts.REFUSED_SECONDS, late=True)
    post.happens()
    post.wait(400)
    post.fails = None
    post.wait(alerts.REFUSED_SECONDS + 100)
    assert len(post.took) == 1


def test_copies_have_their_distance_also_when_each_one_took_minutes(post):
    post.fails, post.lasts = fails("no-answer", alerts.AGAIN_SECONDS, late=True), alerts.TAKEN_SECONDS
    post.happens()
    post.wait(4000)
    assert len(post.sent) == alerts.MOST_UNSURE
    waits = [b - a - post.lasts for a, b in zip(post.sent, post.sent[1:], strict=False)]
    assert min(waits) >= alerts.LATER_SECONDS


def test_copies_are_counted_across_restarts_in_the_middle_of_one(post):
    post.happens()
    post.fails = SystemExit()
    post.fails.late = True
    for _ in range(10):
        post.start()
        with contextlib.suppress(SystemExit):
            post.wait(100)
        post.now += alerts.LATER_SECONDS
    assert len(post.ids) == alerts.MOST_UNSURE
    assert post.alerts.problem == "unconfirmed"


def test_a_mail_whose_text_was_never_sent_is_not_given_up(post):
    post.fails = fails("no-answer", alerts.AGAIN_SECONDS)
    post.happens()
    post.wait(4000)
    post.fails = None
    assert post.wait(alerts.AGAIN_SECONDS + 5) == 1


def test_a_missing_answer_long_after_a_mail_was_given_up_is_no_problem_yet(post):
    post.fails = fails("no-answer", alerts.AGAIN_SECONDS, late=True)
    post.happens()
    post.wait(4000)
    assert post.alerts.problem == "unconfirmed"
    post.now += 86400
    post.fails = fails("no-answer", alerts.AGAIN_SECONDS)
    post.happens()
    post.wait(100)
    assert post.alerts.problem == "unconfirmed"  # of the mail before, and not "no-answer"


def test_a_lasting_problem_is_still_known_after_a_restart(post):
    post.missing = ["you@example.com"]
    post.happens()
    post.wait(100)
    post.start()
    assert post.alerts.problem == "some-refused"


def test_what_breaks_after_a_mail_was_taken_does_not_matter(post):
    for error in (fails("no-answer", alerts.AGAIN_SECONDS), ValueError()):
        post.dies = error
        post.happens()
        post.wait(100)
        assert post.alerts.problem is None
        assert post.alerts.again is None
    assert len(post.took) == len(set(post.ids)) == 2


def test_a_mail_counts_as_soon_as_the_provider_has_it(post):
    post.dies = SystemExit()  # while it says goodbye
    post.happens()
    with pytest.raises(SystemExit):
        post.wait(100)
    post.dies = None
    post.start()
    assert post.wait(200) == 1


def test_an_address_that_was_refused_is_a_problem_until_the_next_mail(post):
    post.missing = ["you@example.com"]
    post.happens()
    post.wait(300)
    assert (len(post.took), post.alerts.problem) == (1, "some-refused")
    post.missing = []
    post.happens()
    post.wait(100)
    assert post.alerts.problem is None


@pytest.mark.parametrize("ahead", [-4000, 4000])
def test_events_are_collected_also_when_a_clock_was_changed(post, ahead):
    post.wait(5)
    n = max(post.now + ahead, NOW + 1) * 1000
    for i in range(3):
        post.log.add({"n": n + i, "at": n + i, "kind": "active"})
        post.wait(10)
    assert post.wait(100) == 1


@pytest.mark.parametrize(
    "more",
    [
        {"name": "a\u2028b\x00\ud800"},
        {"at": 10**30},
        {"kind": "started", "off": float("inf")},
        {"at": None},
        {"at": "x"},
    ],
)
def test_an_odd_event_does_not_hold_up_the_others(post, more):
    post.start(events=("device",))
    n = post.happens("device-new", mac="02:00:00:00:00:01") + 1
    post.start(events=("device", "router"))
    post.log.add({"n": n, "at": n, "kind": "device-new", "mac": "02:00:00:00:00:02", **more})
    assert post.wait(100) == 1
    post.took[0].as_bytes()


def test_each_installation_has_numbers_of_its_own(tmp_path):
    ids = set()
    for name in "xy":
        (tmp_path / name / "events").mkdir(parents=True)
        one = Post(tmp_path / name)
        one.happens()
        one.wait(100)
        ids |= set(one.ids)
    assert len(ids) == 2


def test_the_thread_goes_on_after_a_mistake_and_does_not_hold_up_the_end(monkeypatch):
    looked, enough = [], threading.Event()

    class Broken:
        def step(self, now):
            looked.append(now)
            if len(looked) == 3:
                enough.set()
                threading.Event().wait()
            raise ValueError("secret")

        def say(self, words):
            assert "secret" not in words

    monkeypatch.setattr(alerts, "LOOK_SECONDS", 0.01)
    sender = alerts.Sender(Broken())
    assert sender.daemon
    sender.start()
    assert enough.wait(5)


def test_a_mail_that_was_refused_goes_out_with_what_came_after_it(post):
    post.fails = fails("mail-refused", alerts.LATER_SECONDS, late=True)
    post.happens()
    post.wait(100)
    post.happens()
    post.fails = None
    post.wait(alerts.LATER_SECONDS + 100)
    assert len(post.took) == 1


def test_a_full_disk_does_not_send_a_mail_again_and_again(post, monkeypatch):
    def full(*_):
        raise OSError

    monkeypatch.setattr(alerts, "write", full)
    post.happens()
    assert post.wait(4000) == 1


@pytest.mark.parametrize("text", ["", "[]", "5", "{}", '{"done": "x"}'])
def test_a_damaged_file_starts_anew(post, text):
    post.happens()
    (post.folder / alerts.STATE).write_text(text)
    post.start()
    assert post.wait(100) == 0
    post.happens()
    assert post.wait(100) == 1


@pytest.mark.parametrize("more", [{}, {"sent": 5}, {"sent": ["x"], "sending": "y", "id": 7}])
def test_a_partly_damaged_file_loses_no_event(post, more):
    post.happens()
    state = json.loads((post.folder / alerts.STATE).read_text())
    (post.folder / alerts.STATE).write_text(json.dumps({"done": state["done"], **more}))
    post.start()
    assert post.wait(100) == 1


def test_a_thousand_events_make_one_readable_mail(post):
    for _ in range(900):
        post.happens()
    assert post.wait(100) == 1
    assert len(post.took[0].get_content().splitlines()) < alerts.LISTED + 10


# ---- words


def test_everything_that_can_happen_has_words():
    about = {"router": "a", "seconds": 30, "names": ["one"], "count": 2, "what": "dns", "name": "phone", "which": "b"}
    about |= {
        "number": 1,
        "by": "sam",
        "label": "",
        "change": "undo",
        "of": None,
        "address": "10.0.0.9",
        "to": "192.0.2.7",
        "times": 5,
    }
    for kind in timeline.GROUP:
        said = event_text.text({**about, "kind": kind})
        assert said != kind
        assert "None" not in said
    plain = len(event_text.text({**about, "kind": "active"}))
    assert {"asked", "internet", "fault", "silent", "started"} == set(event_text.WHY)
    for why in event_text.WHY:
        assert len(event_text.text({**about, "kind": "active", "why": why})) > plain


@pytest.mark.parametrize("event", [{"kind": "from-later"}, {"kind": "updated"}, {"kind": "fixed", "router": 5}])
def test_an_event_without_words_is_shown_all_the_same(event):
    assert event_text.text({"router": "a", **event}) == event["kind"]


def test_every_group_that_can_be_chosen_is_one_of_the_timeline():
    assert set(settings.ALERT_EVENTS) == set(timeline.GROUPS) - {"settings", "block", *timeline.ADMINS_ONLY}
    assert set(settings.DEFAULTS["email.alerts.events"]) <= set(settings.ALERT_EVENTS)
    for group, kinds in alerts.ONLY.items():
        assert set(kinds) <= set(timeline.GROUPS[group])
    assert set(alerts.ALSO.values()) <= set(settings.ALERT_EVENTS)


def test_the_page_gets_the_words_with_each_event():
    events = [{"n": 1, "at": 1, "kind": kind, "router": "a"} for kind in ("active", "from-later")]
    assert all(e["text"] for e in timeline.choose(events, {})["events"])
