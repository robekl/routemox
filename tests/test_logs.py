"""Sending the journal to a syslog server: what one message looks like, and that none is lost or sent for ever."""

import contextlib
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest
from conftest import load, problems

from routemox import apply, certificate, faults, generate, live, logs, settings, setup
from routemox.logs import Journal, Sender, Trouble, packed

AT = 1_800_000_000_123_456
CONFIG = {"server": "127.0.0.1", "protocol": "tls", "certificate": None, "least": "info", "leave_out": ["kea"]}
CONFIG |= {"framing": "length", "host": "routemox-a.home.arpa"}


def entry(n=1, **more):
    base = {"__CURSOR": f"c={n}", "__REALTIME_TIMESTAMP": str(AT + n), "MESSAGE": f"text {n}", "PRIORITY": "6"}
    return {**base, "SYSLOG_IDENTIFIER": "unbound", "_COMM": "unbound", "_PID": "17", "SYSLOG_FACILITY": "3", **more}


def split(data):
    """Messages with their length before them (RFC 5425, section 4.3)"""
    found = []
    while data:
        size, _, rest = data.partition(b" ")
        assert int(size) <= logs.LONGEST and len(rest) >= int(size)
        found.append(rest[: int(size)].decode())
        data = rest[int(size) :]
    return found


# ---- one message


def test_a_message_as_the_standard_says():
    """RFC 5424, section 6"""
    assert packed(entry(0), "routemox-a.home.arpa") == (
        b"84 <30>1 2027-01-15T08:00:00.123456Z routemox-a.home.arpa unbound 17 - - text 0"
    ).replace(b"84", b"%d" % 76)


def test_the_length_counts_bytes_and_a_long_message_is_cut_where_a_letter_begins():
    [text] = split(packed(entry(MESSAGE="é" * 9000), "h"))
    assert set(text[-100:]) == {"é"}
    assert logs.LONGEST - 1 <= len(text.encode()) <= logs.LONGEST


@pytest.mark.parametrize(
    ("given", "text"),
    [
        ("two\nlines\r\n<13>1 x", "two lines  <13>1 x"),
        ("\x1b[31mred\x00", "[31mred"),
        ([104, 105, 255], "hi\ufffd"),
        (["one", "two"], "one two"),
        ("", ""),
        ("\u202egnp.exe", "gnp.exe"),
    ],
)
def test_whatever_a_program_writes_is_one_line(given, text):
    data = packed(entry(MESSAGE=given), "h", by_length=False)
    assert data.count(b"\n") == 1 and data.endswith(b"\n")
    assert data.decode().partition(" - - ")[2].rstrip("\n") == text


def test_a_message_that_the_journal_did_not_give_is_still_one():
    """journalctl leaves out the text if it is too long."""
    assert len(split(packed(entry(MESSAGE=None), "h"))) == 1
    broken = {k: v for k, v in entry().items() if k != "MESSAGE"}
    assert len(split(packed(broken, "h"))) == 1


def test_parts_that_are_missing_or_strange():
    strange = {"PRIORITY": "99", "SYSLOG_FACILITY": "x", "SYSLOG_IDENTIFIER": "a b\n" + "c" * 60, "_PID": None}
    head = split(packed(entry(**strange), "h"))[0].split(" ")
    assert head[0] == "<30>1" and head[3] == ("a_b_" + "c" * 60)[:48] and head[4] == "-"
    nobody = {k: v for k, v in entry().items() if k not in ("SYSLOG_IDENTIFIER", "_COMM", "PRIORITY")}
    assert split(packed(nobody, "h"))[0].split(" ")[3] == "-"


# ---- the journal


def child(text, wait=True):
    """Stands in for journalctl --follow."""
    code = f"import sys, time; sys.stdout.write({text!r}); sys.stdout.flush(); time.sleep({60 if wait else 0})"
    return lambda *_, **__: subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE)  # noqa: S603


def taken(journal, count, seconds=5):
    found, end = [], time.monotonic() + seconds
    while len(found) < count and time.monotonic() < end:
        found += journal.take(50)
        time.sleep(0.01)
    return [e["__CURSOR"] for e in found]


@pytest.fixture
def journal():
    opened = []

    def make(place, lines, **more):
        text = "".join(x if isinstance(x, str) else json.dumps(x) + "\n" for x in lines)
        opened.append(Journal(place, child(text, **more)))
        return opened[-1]

    yield make
    for one in opened:
        one.close()


def test_it_goes_on_after_the_last_one_that_was_sent(journal):
    j = journal("c=1", [entry(1), entry(2), entry(3)])
    assert taken(j, 2) == ["c=2", "c=3"]
    assert not j.gap


def test_it_notices_that_the_place_is_gone(journal):
    """Then journalctl begins with the next one that is still there (systemd 257.13)."""
    j = journal("c=1", [entry(5), entry(6)])
    assert taken(j, 2) == ["c=5", "c=6"]
    assert j.gap


def test_damaged_lines_are_left_out(journal):
    lines = ["\n", "no json\n", "[]\n", "{}\n", '{"__CURSOR": 5}\n', '{"__CURSOR": "x"}\n', entry(2)]
    assert taken(journal(None, lines), 1) == ["c=2"]


def test_the_end_of_journalctl_is_a_trouble(journal):
    j, found = journal(None, [entry(1)], wait=False), []
    with pytest.raises(Trouble) as error:
        while True:
            found += j.take(50)
    assert error.value.code == "no-journal"
    assert [e["__CURSOR"] for e in found] == ["c=1"]  # what it said before still counts


def test_without_a_place_nothing_old_is_sent():
    assert "--merge" in logs.command("c=5")  # or it shows nothing from before the last start of the router
    assert "--lines=0" in logs.command(None) and "--no-tail" not in logs.command(None)
    assert {"--cursor=c=5", "--no-tail"} <= set(logs.command("c=5"))
    assert not any("CMDLINE" in word for word in logs.command(None))  # it can have a password in it
    said = SimpleNamespace(stdout="-- No entries --\n-- cursor: s=1;i=2\n")
    assert logs.newest(lambda *_, **__: said) == "s=1;i=2"
    assert logs.newest(lambda *_, **__: SimpleNamespace(stdout="")) is None


# ---- certificates and servers


def made(folder, name, *more, days="30"):
    key, crt = folder / f"{name}.key", folder / f"{name}.crt"
    command = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    command += ["-subj", f"/CN={name}", "-days", days, "-keyout", str(key), "-out", str(crt), *more]
    subprocess.run(command, check=True, capture_output=True)  # noqa: S603
    return SimpleNamespace(key=key, crt=crt, text=crt.read_text())


@pytest.fixture(scope="module")
def certificates(tmp_path_factory):
    folder = tmp_path_factory.mktemp("certificates")
    here = ("-addext", "subjectAltName=IP:127.0.0.1")
    return SimpleNamespace(
        good=made(folder, "good", *here), other=made(folder, "other", *here), elsewhere=made(folder, "elsewhere")
    )


def hang_up(one):
    """On Linux, close() alone does not end what another thread waits for on this socket, and shutdown() does."""
    for end in (lambda: one.shutdown(socket.SHUT_RDWR), one.close):
        with contextlib.suppress(OSError):  # a Mac does not shut down a socket that only listens
            end()


class Server:
    """Takes messages. crt: with TLS. stop: after so many bytes it closes the connection."""

    def __init__(self, crt=None, read=True, stop=None):
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.port, self.data, self.visits = self.socket.getsockname()[1], b"", 0
        self.read, self.stop, self.open = read, stop, []
        self.context = None
        if crt:
            self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.context.load_cert_chain(crt.crt, crt.key)
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                plain, _ = self.socket.accept()
                self.visits += 1
                connection = self.context.wrap_socket(plain, server_side=True) if self.context else plain
                self.open.append(connection)
                while self.read and (data := connection.recv(65536)):
                    self.data += data
                    if self.stop and len(self.data) >= self.stop:
                        self.stop = None
                        connection.close()
                        break
            except OSError:
                if self.socket.fileno() < 0:
                    return

    def close(self):
        for one in (self.socket, *self.open):
            hang_up(one)


@pytest.fixture
def server():
    made = []

    def make(*args, **more):
        made.append(Server(*args, **more))
        return made[-1]

    yield make
    for one in made:
        one.close()


def code(*args, **more):
    try:
        logs.connect(*args, seconds=3, **more).close()
    except Trouble as trouble:
        return trouble.code
    return "fine"


def test_which_certificates_are_accepted(server, certificates):
    good, other, elsewhere = certificates.good, certificates.other, certificates.elsewhere
    port = server(good).port
    assert code("127.0.0.1", port) == "wrong-certificate"  # the system does not know it
    assert code("127.0.0.1", port, certificate=good.text) == "fine"
    assert code("127.0.0.1", port, certificate=other.text) == "wrong-certificate"
    assert code("localhost", port, certificate=good.text) == "fine"  # another name, but the very one that was compared
    assert code("127.0.0.1", server(elsewhere).port, certificate=elsewhere.text) == "fine"


def test_another_certificate_of_the_same_authority_needs_the_right_name(server, tmp_path):
    """Or any machine with a certificate from there could pose as the syslog server."""
    authority = made(tmp_path, "authority")
    signed = []
    for name, more in (("right", "subjectAltName=IP:127.0.0.1"), ("wrong", "subjectAltName=DNS:printer.lan")):
        by = ("-CA", str(authority.crt), "-CAkey", str(authority.key))
        signed.append(made(tmp_path, name, *by, "-addext", more, "-addext", "basicConstraints=critical,CA:FALSE"))
    right, wrong = signed
    assert code("127.0.0.1", server(right).port, certificate=authority.text) == "fine"
    assert code("127.0.0.1", server(wrong).port, certificate=authority.text) == "wrong-certificate"


def test_what_is_wrong_with_a_server(server, certificates):
    gone = server()
    gone.close()
    assert code("127.0.0.1", gone.port) == "no-answer"
    assert code("there-is-none.invalid", 6514) == "no-name"
    assert code("127.0.0.1", server().port, tls=False) == "fine"

    class Talks(Server):
        def run(self):
            plain, _ = self.socket.accept()
            plain.sendall(b"220 mail.example ESMTP\r\n")
            self.open.append(plain)

    talks = Talks()
    assert code("127.0.0.1", talks.port) == "no-tls"
    talks.close()


def test_what_is_wrong_with_a_certificate_is_said(server, tmp_path):
    expired = made(tmp_path, "expired", "-not_before", "20200101000000Z", "-not_after", "20200102000000Z")
    with pytest.raises(Trouble) as found:
        logs.connect("127.0.0.1", server(expired).port, certificate=expired.text, seconds=3)
    assert found.value.code == "wrong-certificate" and found.value.said


def test_every_trouble_has_words():
    for name in (
        "failed",
        "no-answer",
        "no-name",
        "no-tls",
        "wrong-certificate",
        "closed",
        "stuck",
        "no-journal",
        "not-running",
    ):
        assert logs.WORDS[name]


def test_the_certificate_that_a_server_shows(server, certificates):
    shown, trusted = logs.shown("127.0.0.1", server(certificates.good).port, 3)
    assert ssl.PEM_cert_to_DER_cert(shown) == ssl.PEM_cert_to_DER_cert(certificates.good.text)
    assert trusted is False
    with pytest.raises(Trouble):
        logs.shown("127.0.0.1", server().port, 0.3)


# ---- sending


@pytest.fixture
def sender(tmp_path, monkeypatch):
    """A sender whose journal is a list, and the file with its place."""
    there = SimpleNamespace(entries=[], folder=tmp_path, now=1000.0, passes=0, lost=False)

    def start(place):
        """What is there from this place on, as journalctl gives it"""
        every = [*([] if there.lost else [entry(0)]), *there.entries]
        found = [e for e in every if not place or int(e["__CURSOR"][2:]) >= int(place[2:])]
        file = tmp_path / "journal"  # too much for a command line
        file.write_text("".join(json.dumps(e) + "\n" for e in found))
        command = ["sh", "-c", 'cat "$0"; exec sleep 60', str(file)]
        return Journal(place, lambda *_, **__: subprocess.Popen(command, stdout=subprocess.PIPE))  # noqa: S603

    monkeypatch.setattr(logs, "Journal", start)
    if sys.platform == "darwin":  # a Mac has SO_NWRITE for this (setsockopt(2))
        monkeypatch.setattr(logs, "waiting", lambda c: c.getsockopt(socket.SOL_SOCKET, 0x1024))
    for name, seconds in (("SAY_SECONDS", 0.1), ("REFUSED_SECONDS", 0.02), ("TRIAL_SECONDS", 0.2)):
        monkeypatch.setattr(logs, name, seconds)
    (tmp_path / "place").write_text("c=0")

    def clock():
        there.now += there.passes
        return there.now

    def make(server, **more):
        config = CONFIG | {"port": server.port, "protocol": "tcp"} | more
        return Sender(config, tmp_path / "place", tmp_path / "state.json", clock)

    there.make = make
    there.place = lambda: (tmp_path / "place").read_text()
    there.state = lambda: json.loads((tmp_path / "state.json").read_text())
    return there


def until(true, seconds=8):
    end = time.monotonic() + seconds
    while not (found := true()) and time.monotonic() < end:
        time.sleep(0.02)
    return found


def while_it_runs(one, true, seconds=8):
    """Runs one session until something is true, and returns what ended it."""
    ended = []

    def run():
        try:
            one.once()
        except (Trouble, OSError) as error:
            ended.append(error)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return until(true, seconds), thread, ended


def test_everything_arrives_once_and_the_place_moves_on(sender, server):
    sender.entries = [entry(n) for n in range(1, 501)]
    there = server()
    one = sender.make(there)
    good, thread, _ = while_it_runs(one, lambda: sender.place() == "c=500")
    assert good
    there.close()
    assert [m.rpartition(" ")[2] for m in split(there.data)] == [str(n) for n in range(1, 501)]
    thread.join(5)
    assert not thread.is_alive()


def test_over_tls_too(sender, server, certificates):
    sender.entries, sender.passes = [entry(n) for n in range(1, 30)], 1
    there = server(certificates.good)
    one = sender.make(there, protocol="tls", certificate=certificates.good.text)
    assert while_it_runs(one, lambda: sender.place() == "c=29")[0]
    assert len(split(there.data)) == 29
    assert until(lambda: sender.state()["sent"])
    assert sender.state()["problem"] is None


def test_what_is_left_out_is_not_sent_again_and_again(sender, server):
    sender.entries = [entry(1), entry(2, SYSLOG_IDENTIFIER="kea"), entry(3, PRIORITY="7"), entry(4, PRIORITY="3")]
    sender.entries += [entry(5, PRIORITY="5"), entry(6, SYSLOG_IDENTIFIER="kea")]
    there = server()
    assert while_it_runs(sender.make(there, least="warning"), lambda: sender.place() == "c=6")[0]
    assert [m.rpartition(" ")[2] for m in split(there.data)] == ["4"]


def test_after_a_broken_connection_nothing_is_missing(sender, server):
    sender.entries = [entry(n, MESSAGE=f"{'x' * 900} {n}") for n in range(1, 1001)]
    there = server(stop=300_000)
    good, thread, ended = while_it_runs(sender.make(there), lambda: there.visits and there.stop is None)
    thread.join(10)
    assert good and ended and sender.place() != "c=1000"
    arrived, there.data = there.data, b""
    assert while_it_runs(sender.make(there), lambda: sender.place() == "c=1000")[0]
    numbers = [int(m.rpartition(" ")[2]) for m in split(there.data)]
    assert numbers == list(range(numbers[0], 1001))
    assert numbers[0] == 1 or b"x %d" % (numbers[0] - 1) in arrived  # some may come twice, but none is missing


def test_the_place_waits_for_a_server_that_takes_nothing(sender, server, monkeypatch):
    """And it is a trouble, instead of a program that hangs."""
    monkeypatch.setattr(logs, "ANSWER_SECONDS", 0.3)
    monkeypatch.setattr(logs, "waiting", lambda _: 5)
    sender.entries = [entry(1)]
    good, _, ended = while_it_runs(sender.make(server(read=False)), lambda: False, 2)
    assert not good and sender.place() == "c=0"
    assert [e.code for e in ended] == ["stuck"]


def test_the_server_closes_the_connection(sender, server):
    there = server()
    good, thread, ended = while_it_runs(sender.make(there), lambda: there.open)
    assert good
    for one in there.open:
        hang_up(one)
    thread.join(5)
    assert [e.code for e in ended] == ["closed"]


def test_messages_that_the_journal_lost_are_mentioned(sender, server):
    sender.entries, sender.lost = [entry(7)], True
    there = server()
    assert while_it_runs(sender.make(there), lambda: sender.place() == "c=7")[0]
    assert [m.split(" ")[3] for m in split(there.data)] == [logs.UNIT, "unbound"]


def test_a_server_that_takes_a_connection_and_closes_it_is_no_success(sender, server, capsys):
    """One that wants a certificate from the router does that with TLS 1.3, and so does a proxy without a server."""
    there = server(stop=1)
    sender.entries, one = [entry(1)], sender.make(there)
    there.close()

    class Closes(Server):
        def run(self):
            while True:
                try:
                    self.socket.accept()[0].close()
                except OSError:
                    return

    closes, sleeps = Closes(), []
    one.config |= {"port": closes.port}

    class Enough(Exception):
        pass

    def sleep(seconds):
        sender.now += seconds
        sleeps.append(seconds)
        if len(sleeps) > 40:
            raise Enough

    with pytest.raises(Enough):
        one.forever(sleep)
    closes.close()
    state = sender.state()
    assert state["problem"] == "closed"
    assert state["at"] - state["since"] >= 0.5 * sum(sleeps)  # it lasts since the first time
    assert len(capsys.readouterr().out.splitlines()) == 1


class Refuses(Server):
    """Takes the connection and what comes with it, and closes it a moment later: a proxy without its server."""

    seconds = 0.1

    def run(self):
        while True:
            try:
                plain, _ = self.socket.accept()
                self.visits += 1
                end = time.monotonic() + self.seconds
                plain.settimeout(0.02)
                while time.monotonic() < end:
                    with contextlib.suppress(TimeoutError):
                        self.data += plain.recv(65536)
                plain.close()
            except OSError:
                return


def test_what_a_server_took_before_it_refused_does_not_count(sender, monkeypatch, capsys):
    """Its kernel has confirmed the messages. Nobody has read them."""
    there = Refuses()
    sender.entries = [entry(n) for n in range(1, 50)]
    one = sender.make(there)

    def pause(seconds, _):
        sender.now += seconds
        if there.visits >= 8:
            raise KeyboardInterrupt

    monkeypatch.setattr(one, "pause", pause)
    with pytest.raises(KeyboardInterrupt):
        one.forever()
    there.close()
    assert len(split(there.data)) >= 49  # it did get them
    assert sender.place() == "c=0"
    state = sender.state()
    assert (state["problem"], state["sent"]) == ("closed", None)
    assert state["at"] - state["since"] > 60
    assert len(capsys.readouterr().out.splitlines()) == 1


def test_a_server_that_wants_a_certificate_from_the_router_loses_nothing(sender, certificates, tmp_path):
    """With TLS 1.3, it says so only after the connection was made."""
    there = Server(certificates.good)
    there.context.verify_mode = ssl.CERT_REQUIRED
    there.context.load_verify_locations(certificates.other.crt)
    sender.entries = [entry(n) for n in range(1, 50)]
    one = sender.make(there, protocol="tls", certificate=certificates.good.text)
    for _ in range(3):
        with pytest.raises((Trouble, OSError)):
            one.once()
    there.close()
    assert sender.place() == "c=0" and not there.data


def test_a_server_that_closes_quiet_connections_is_no_trouble(sender, monkeypatch, capsys):
    """Many do that after a while. Only if there is no new connection, something is wrong."""
    monkeypatch.setattr(logs, "STEADY_SECONDS", 0.05)
    monkeypatch.setattr(logs, "SAY_SECONDS", 0.02)
    there = Refuses()
    there.seconds = 0.3
    one, pauses = sender.make(there), []

    def pause(*_):
        pauses.append(there.visits)
        raise KeyboardInterrupt

    monkeypatch.setattr(one, "pause", pause)

    def leave():
        until(lambda: there.visits >= 4)
        there.close()  # in any case, or a sender that comes too seldom would never end

    threading.Thread(target=leave, daemon=True).start()
    with pytest.raises(KeyboardInterrupt):
        one.forever()
    assert pauses[0] >= 4  # it waited only once the server was gone
    assert len(capsys.readouterr().out.splitlines()) == 1


@pytest.mark.parametrize("more", [[], [entry(2, PRIORITY="7")]])  # the second one is read, but not sent
def test_a_server_that_closes_quiet_connections_soon_is_no_trouble_either(sender, server, monkeypatch, capsys, more):
    """Otherwise the line about it would be the next message, and the line after that one too, for ever."""
    first, there, pauses = server(), Refuses(), []
    sender.entries, one = [entry(1)], sender.make(first)
    assert while_it_runs(one, lambda: one.about["sent"])[0]
    sender.entries, one.worked, one.config["port"] = [entry(1), *more], False, there.port
    first.close()

    def pause(seconds, _):
        pauses.append(seconds)
        if len(pauses) >= 4:
            raise KeyboardInterrupt

    def once(real=one.once):
        assert there.visits <= 5  # without a pause, this would never end
        real()

    monkeypatch.setattr(one, "pause", pause)
    monkeypatch.setattr(one, "once", once)
    with pytest.raises(KeyboardInterrupt):
        one.forever()
    there.close()
    assert pauses == [logs.WAITS[0]] * 4
    assert sender.state()["problem"] is None
    assert not capsys.readouterr().out


def test_a_quiet_connection_that_lasts_is_a_good_one(sender, server, monkeypatch):
    monkeypatch.setattr(logs, "STEADY_SECONDS", 0.2)
    sender.passes, one = 1, sender.make(server())
    one.trouble(Trouble("closed"))
    assert while_it_runs(one, lambda: sender.state()["problem"] is None)[0]
    assert sender.state()["sent"] is None


def test_a_slow_server_has_time_as_long_as_it_takes_something(sender, server, monkeypatch):
    """Or it would get the same messages again and again."""
    monkeypatch.setattr(logs, "ANSWER_SECONDS", 0.3)
    left = iter(range(40, 0, -1))  # 40 looks, 20 ms apart
    monkeypatch.setattr(logs, "waiting", lambda _: next(left, 0))
    sender.entries = [entry(1)]
    assert while_it_runs(sender.make(server()), lambda: sender.place() == "c=1")[0]


@pytest.mark.parametrize("text", [b"\0\0\0\0", b"", b"nonsense", b"c=1\nc=2", b"--output=export", b"c=1;" * 200])
def test_a_damaged_place_is_mentioned_and_then_it_begins_now(sender, server, monkeypatch, text):
    (sender.folder / "place").write_bytes(text)
    monkeypatch.setattr(logs, "newest", lambda: "c=5")
    sender.entries = [entry(n) for n in range(1, 8)]
    there = server()
    one = sender.make(there)
    monkeypatch.setattr(one, "pause", lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))

    def run():
        with contextlib.suppress(KeyboardInterrupt):
            one.forever()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    assert until(lambda: sender.place() == "c=7")
    there.close()
    thread.join(5)
    assert [m.split(" ")[3] for m in split(there.data)] == [logs.UNIT, "unbound", "unbound"]


def test_whatever_happens_it_goes_on(sender, server, monkeypatch, capsys):
    one, tries = sender.make(server()), []
    monkeypatch.setattr(one, "once", lambda: tries.append(1) or 1 / 0)

    def pause(*_):
        if len(tries) == 3:
            raise KeyboardInterrupt

    monkeypatch.setattr(one, "pause", pause)
    with pytest.raises(KeyboardInterrupt):
        one.forever()
    assert sender.state()["problem"] == "failed"
    assert len(capsys.readouterr().out.splitlines()) == 2  # the first time only, and one of them says where


def test_a_trouble_is_written_once_and_the_page_hears_since_when(sender, server, capsys):
    """What it writes is sent later too."""
    there = server()
    one = sender.make(there)
    for _ in range(3):
        sender.now += 60
        one.trouble(Trouble("no-answer", "refused"))
    assert len(capsys.readouterr().out.splitlines()) == 1
    assert sender.state() == {"problem": "no-answer", "said": "refused", "since": 1060.0, "sent": None, "at": 1180.0}
    one.trouble(Trouble("closed"))
    assert sender.state()["problem"] == "closed" and sender.state()["since"] == 1060.0  # since the first trouble
    one.good()
    one.good()
    assert len(capsys.readouterr().out.splitlines()) == 1
    assert (sender.state()["problem"], sender.state()["since"]) == (None, 1180.0)


STATE = {"problem": None, "said": "", "since": 5, "sent": None, "at": 9}


def test_only_what_has_the_right_form_is_heard(tmp_path):
    """The watch service, which decides about failovers, reads what a program without rights wrote."""
    file = tmp_path / "state.json"
    wrong = [[], 5, {}, {**STATE, "at": "x"}, {**STATE, "at": None}, {**STATE, "problem": "made-up"}]
    wrong += [{**STATE, "problem": []}, {**STATE, "problem": "closed", "since": None}, {**STATE, "said": "x" * 10**5}]
    for value in wrong:
        file.write_text(json.dumps(value))
        assert logs.heard(file) is None, value
    file.write_text(json.dumps({**STATE, "problem": "closed", "said": "a\nb" + "x" * 999, "more": 1}))
    found = logs.heard(file)
    assert found.keys() == STATE.keys() and len(found["said"]) == 200 and "\n" not in found["said"]
    file.write_text(json.dumps(STATE))
    assert logs.heard(file) == STATE


def test_a_pipe_or_a_link_in_its_place_is_not_read(tmp_path):
    """Reading a pipe would wait for ever."""
    real, file = tmp_path / "real.json", tmp_path / "state.json"
    real.write_text(json.dumps(STATE))
    file.symlink_to(real)
    assert logs.heard(file) is None
    file.unlink()
    os.mkfifo(file)
    assert logs.heard(file) is None
    file.unlink()
    file.mkdir()
    assert logs.heard(file) is None


def test_it_tries_for_ever_with_longer_waits(sender, server):
    gone = server()
    gone.close()
    waits = []

    class Enough(Exception):
        pass

    def sleep(seconds):
        waits.append(seconds)
        if len(waits) > 2000:
            raise Enough

    with pytest.raises(Enough):
        sender.make(gone).forever(sleep)
    assert max(waits) <= logs.SAY_SECONDS  # so that what it says about itself stays fresh
    assert sender.state()["problem"] == "no-answer"


def test_a_full_disk_stops_nothing(sender, server):
    sender.entries = [entry(1)]
    there = server()
    one = sender.make(there)
    one.file = one.state = sender.folder / "no-such-folder" / "x"
    assert while_it_runs(one, lambda: len(split(there.data)) == 1)[0]


@pytest.mark.parametrize("text", ["", "\n", None])
def test_without_a_place_it_begins_now(sender, server, monkeypatch, text):
    file = sender.folder / "place"
    file.write_text(text) if text is not None else file.unlink()
    monkeypatch.setattr(logs, "newest", lambda: "c=5")
    monkeypatch.setattr(Sender, "once", lambda _: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        sender.make(server()).forever()
    assert sender.place() == "c=5"


# ---- settings, services and faults


def on(raw, **more):
    raw["logs"] = {"enabled": True, "server": "logs.home.arpa", **more}
    return raw


def test_off_after_the_installation(raw):
    del raw["logs"]
    site = load(raw)
    assert site.logs is None
    assert str(logs.CONFIG) not in generate.files(site, "a")
    assert f"{logs.UNIT}.service" in setup.services(site)[1]


def test_each_router_says_its_own_name(raw):
    site = load(on(raw, leave_out=["kea-dhcp4"]))
    found = [json.loads(generate.files(site, r)[str(logs.CONFIG)]) for r in "ab"]
    assert [f["host"].split(".")[0] for f in found] == ["routemox-a", "routemox-b"]
    for f in found:
        assert {"server", "port", "protocol", "certificate", "least", "leave_out", "framing", "host"} == f.keys()
        assert (f["port"], f["protocol"], f["framing"]) == (6514, "tls", "length")
    assert f"{logs.UNIT}.service" in setup.services(site)[0]


NO_PEM = "logs.certificate", "not-a-certificate"


@pytest.mark.parametrize(
    ("more", "where", "what"),
    [
        ({"server": None}, "logs.server", "missing"),
        ({"server": "https://x"}, "logs.server", "bad-hostname"),
        ({"protocol": "udp"}, "logs.protocol", "unknown-choice"),
        ({"protocol": "tcp"}, "logs.server", "plain-needs-address"),
        ({"protocol": "tcp", "server": "203.0.113.5"}, "logs.server", "plain-needs-address"),
        ({"protocol": "tcp", "server": "2001:db8::5"}, "logs.server", "plain-needs-address"),
        ({"protocol": "tcp", "server": "10.10.50.9"}, "logs.server", "plain-needs-address"),  # private, not here
        ({"protocol": "tcp", "server": "fd12:3456:789a:b::9"}, "logs.server", "plain-needs-address"),
        ({"port": 0}, "logs.port", "out-of-range"),
        ({"certificate": "x"}, "logs.certificate", "not-a-certificate"),
        ({"certificate": ssl.DER_cert_to_PEM_cert(b"nonsense")}, "logs.certificate", "not-a-certificate"),
        ({"certificate": ssl.DER_cert_to_PEM_cert(b"x").replace("BEGIN CERT", "BEGIN X509 CERT")}, *NO_PEM),
        ({"certificate": "é" + ssl.DER_cert_to_PEM_cert(b"x")}, *NO_PEM),
        ({"least": "loud"}, "logs.least", "unknown-choice"),
        ({"framing": "x"}, "logs.framing", "unknown-choice"),
        ({"leave_out": ["a b"]}, "logs.leave_out", "bad-program"),
        ({"leave_out": [5]}, "logs.leave_out", "bad-program"),
        ({"leave_out": ["x"] * 51}, "logs.leave_out", "too-many"),
        ({"password": "x"}, "logs.password", "unknown-setting"),
    ],
)
def test_settings_that_cannot_work(raw, more, where, what):
    assert problems(on(raw, **more)) == {(where, what)}


@pytest.mark.parametrize("server", ["10.10.10.60", "10.10.22.5", "fd12:3456:789a:a::5"])
def test_without_tls_only_to_an_address_at_home(raw, server):
    assert load(on(raw, protocol="tcp", server=server)).logs.server == server


def test_turned_off_the_server_may_be_anywhere(raw):
    """Or a network could not be changed because of a function that is off."""
    assert load(on(raw, protocol="tcp", server="10.10.50.9", enabled=False)).logs is None


def test_a_compared_certificate_is_part_of_the_settings(raw, certificates):
    site = load(on(raw, certificate=f"subject=CN=Küche\n\n{certificates.good.text}\n"))
    assert site.logs.certificate == certificates.good.text  # without the lines that openssl writes before it
    assert ":" in certificate.fingerprint(site.logs.certificate)
    assert problems(on(raw, certificate=certificates.good.text * 2)) == {NO_PEM}  # which one was compared?
    site = load(on(raw, certificate=certificates.good.text))
    assert (
        settings.read(settings.write(settings.trim(raw)))["logs"]["certificate"].strip()
        == certificates.good.text.strip()
    )


def steps(before, after):
    was, now = load(before), load(after)
    return [" ".join(s) for s in apply.steps(generate.files(was, "a"), generate.files(now, "a"), was, now, True, "a")]


def test_a_change_restarts_only_the_program_that_sends(raw):
    off, one, two = ({**raw, "logs": x} for x in ({}, on({})["logs"], on({}, least="error")["logs"]))
    assert f"systemctl restart {logs.UNIT}" in steps(one, two)
    assert not any("nginx" in s or "unbound" in s for s in steps(one, two))
    assert any(s.startswith("systemctl enable --now") and logs.UNIT in s for s in steps(off, one))
    gone = steps(one, off)
    assert any(s.startswith("systemctl disable --now") and logs.UNIT in s for s in gone)
    assert gone.index("ACTION forget-logs") > next(i for i, s in enumerate(gone) if "disable" in s and logs.UNIT in s)


def test_a_fault_in_it_keeps_nobody_from_changing_the_settings():
    assert f"{logs.UNIT}.service" in setup.NOT_NEEDED


def test_turned_off_it_forgets_its_place(raw, tmp_path):
    place = tmp_path / str(logs.PLACE).lstrip("/")
    place.parent.mkdir(parents=True)
    place.write_text("c=5")
    place.with_name("place.new").write_text("c")
    for _ in range(2):
        apply.Applier("a", tmp_path, lambda *_, **__: None).act("forget-logs", {}, load(raw))
        assert not list(place.parent.iterdir())


def test_a_fault_only_if_it_lasts(raw, monkeypatch, tmp_path):
    """A server at home restarts too."""
    monkeypatch.setattr(logs, "STATE", tmp_path / "state.json")
    watch = SimpleNamespace(site=load(on(raw)), logs_silent_since=None)

    def told(now, **about):
        if about:
            logs.STATE.write_text(
                json.dumps({"problem": None, "said": "", "since": 0, "sent": None, "at": now} | about)
            )
        return live.Watch.sending_logs(watch, now)

    assert told(1000, since=900)["logs"] is None
    assert told(1000, problem="closed", since=900)["logs"] is None
    lasting = told(2000, problem="closed", since=900)
    assert lasting["logs"] == "closed" and lasting["sending"]["problem"] == "closed"
    assert faults.current({"failed": [], **lasting}) == ["logs"]
    silent = 2000 + live.LOGS_SECONDS + 1
    assert told(silent) == {"sending": None, "logs": None}  # it may just be starting
    assert told(silent + live.LOGS_SECONDS)["sending"]["problem"] == "not-running"
    assert told(silent + live.LOGS_FAULT_SECONDS)["logs"] == "not-running"
    assert told(5000, since=4900)["logs"] is None
    watch.site = load({k: v for k, v in raw.items() if k != "logs"})
    assert told(9999) == {}
